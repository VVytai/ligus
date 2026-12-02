//! Revoke everywhere and the device-name policy, on real folded logs.

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use ligus_core::presence::PresenceAssertion;
use ligus_core::{workspace_config_session_id, SessionEvent, WorkspaceMember, WorkspaceRole};
use uuid::Uuid;

use super::DeviceStanding;
use crate::chat_service::{PresenceProvider, PresenceRequest};
use crate::{ChatService, EventStore, FileKeyVault, IdentityStore};

/// A passkey the test can make the person cancel.
struct Passkey {
    account: Uuid,
    refuse: Arc<AtomicBool>,
}

impl PresenceProvider for Passkey {
    fn assert(&self, req: &PresenceRequest) -> Result<PresenceAssertion, String> {
        if self.refuse.load(Ordering::SeqCst) {
            return Err("the passkey sheet was cancelled".into());
        }
        Ok(ligus_core::testkit::test_recovery_key(self.account).assert(&req.challenge))
    }
}

/// Ana's desktop, founding `rooms`, each with her passkey.
fn desktop(dir: &Path, rooms: &[&str]) -> (ChatService, Arc<AtomicBool>, Vec<Uuid>) {
    std::fs::create_dir_all(dir).unwrap();
    let ids = IdentityStore::new(dir, FileKeyVault::new(dir));
    let me = ids.bootstrap("Ana", "ana", "This device").unwrap();
    let mut svc = ChatService::new(
        EventStore::open(dir.join("ligus.db")).unwrap(),
        ids.device_keypair(me.device.id).unwrap(),
        ids.account_keypair(me.account.id).unwrap(),
        me.account.actor(),
    );
    svc.enable_test_presence();
    let refuse = Arc::new(AtomicBool::new(false));
    let acct = svc.author().account_id.unwrap();
    let mut out = Vec::new();
    for room in rooms {
        let ws = ligus_core::room_workspace_id(room);
        svc.ensure_self_member(workspace_config_session_id(ws), ws).unwrap();
        let key = ligus_core::testkit::test_recovery_key(acct);
        svc.register_passkey(ws, key.credential(acct, "MacBook Touch ID"), &|req| Ok(key.assert(&req.challenge))).unwrap();
        out.push(ws);
    }
    svc.set_presence_provider(Some(Arc::new(Passkey { account: acct, refuse: refuse.clone() })));
    (svc, refuse, out)
}

/// Another member's copy of `ws`'s log: every config event Ana's desktop
/// holds, folded from scratch under the founder's pin.
fn peer_fold_revoked(desk: &ChatService, ws: Uuid, device: Uuid) -> bool {
    let tmp = tempfile::tempdir().unwrap();
    let mut store = EventStore::open(tmp.path().join("peer.db")).unwrap();
    for env in desk.store().config_envelopes(ws).unwrap() {
        store.ingest(&env).unwrap();
    }
    let founder = desk.author().id.clone();
    let (_, timeline) = store.load_config(ws, Some(&founder), None).unwrap();
    timeline.current().devices.get(&device).is_some_and(|d| d.revoked)
}

/// A person in three workspaces revokes a lost phone once: every one of
/// the three logs cuts it, as a fresh peer folds them, and the phone can't
/// draft anything in any of them.
#[test]
fn a_lost_phone_is_revoked_in_all_three_workspaces() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut desk, _, wss) = desktop(&tmp.path().join("mac"), &["acme", "beta", "gamma"]);
    let phone = ligus_core::testkit::Phone::new();
    let mut chats = Vec::new();
    for ws in &wss {
        desk.certify_phone(*ws, phone.device_id, &phone.public_key()).unwrap();
        assert_eq!(desk.device_standing_in(*ws, phone.device_id), DeviceStanding::Active);
        let chat = desk.create_chat("t", *ws, "rt").unwrap().id;
        let post = ligus_core::phone_action::PhoneAction::Post { chat_id: chat, text: "from the phone".into() };
        assert!(desk.draft_phone_action(*ws, phone.device_id, &post).is_ok(), "the phone acts in {ws} before");
        chats.push(chat);
    }
    // The sheet's plan: active in all three.
    let plan = desk.device_across(phone.device_id, &wss);
    assert!(plan.iter().all(|(_, s)| *s == DeviceStanding::Active), "{plan:?}");
    // One passkey per workspace, in turn.
    for ws in &wss {
        assert!(desk.revoke_own_device_in(*ws, phone.device_id).unwrap(), "revoked in {ws}");
    }
    for (ws, chat) in wss.iter().zip(&chats) {
        assert_eq!(desk.device_standing_in(*ws, phone.device_id), DeviceStanding::Revoked);
        assert!(peer_fold_revoked(&desk, *ws, phone.device_id), "a peer's fold of {ws} treats the phone as revoked");
        let drafted = desk.draft_phone_action(*ws, phone.device_id, &ligus_core::phone_action::PhoneAction::Post { chat_id: *chat, text: "still here?".into() });
        assert!(drafted.is_err(), "the revoked phone can't act in {ws}");
        // Exactly one DeviceRevoked: the event a single revoke writes.
        let n = desk
            .store()
            .config_envelopes(*ws)
            .unwrap()
            .iter()
            .filter(|e| matches!(&e.payload, SessionEvent::DeviceRevoked { device_id, .. } if *device_id == phone.device_id))
            .count();
        assert_eq!(n, 1);
    }
    // Again: nothing more to do, nothing written.
    assert!(!desk.revoke_own_device_in(wss[0], phone.device_id).unwrap());
    assert!(desk.partly_revoked_devices(&wss).is_empty());
}

/// A passkey cancelled in one workspace leaves the phone active there and
/// revoked in the rest; any desktop of the person sees the revocation to
/// finish, and finishing it clears that.
#[test]
fn a_revocation_cut_short_shows_where_to_finish_it() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut desk, refuse, wss) = desktop(&tmp.path().join("mac"), &["acme", "beta", "gamma"]);
    let phone = ligus_core::testkit::Phone::new();
    for ws in &wss {
        desk.certify_phone(*ws, phone.device_id, &phone.public_key()).unwrap();
    }
    desk.revoke_own_device_in(wss[0], phone.device_id).unwrap();
    refuse.store(true, Ordering::SeqCst);
    assert!(desk.revoke_own_device_in(wss[1], phone.device_id).is_err(), "the passkey was cancelled");
    refuse.store(false, Ordering::SeqCst);
    assert_eq!(desk.device_standing_in(wss[1], phone.device_id), DeviceStanding::Active, "nothing written where the passkey was cancelled");

    let partly = desk.partly_revoked_devices(&wss);
    assert_eq!(partly.len(), 1);
    assert_eq!(partly[0].device_id, phone.device_id);
    assert_eq!(partly[0].revoked_in, vec![wss[0]]);
    assert_eq!(partly[0].active_in, vec![wss[1], wss[2]]);

    for ws in &partly[0].active_in {
        desk.revoke_own_device_in(*ws, phone.device_id).unwrap();
    }
    assert!(desk.partly_revoked_devices(&wss).is_empty());
    // This desktop itself is never offered, and can't be revoked from itself.
    let here = desk.device_id();
    assert!(desk.revoke_own_device_in(wss[0], here).is_err());
}

/// A device that isn't yours in a workspace is left alone there.
#[test]
fn a_workspace_where_the_device_isnt_yours_is_not_touched() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut desk, _, wss) = desktop(&tmp.path().join("mac"), &["acme", "beta"]);
    let phone = ligus_core::testkit::Phone::new();
    desk.certify_phone(wss[0], phone.device_id, &phone.public_key()).unwrap();
    let plan = desk.device_across(phone.device_id, &wss);
    assert_eq!(plan, vec![(wss[0], DeviceStanding::Active), (wss[1], DeviceStanding::NotHere)]);
    assert!(desk.revoke_own_device_in(wss[1], phone.device_id).is_err());
    assert!(desk.store().config_envelopes(wss[1]).unwrap().iter().all(|e| !matches!(e.payload, SessionEvent::DeviceRevoked { .. })));
}

fn label_on_log(desk: &ChatService, ws: Uuid, device: Uuid) -> Option<String> {
    desk.device_label_of(ws, device, desk.author().account_id.unwrap())
}

fn add_teammate(desk: &mut ChatService, ws: Uuid) {
    let account = Uuid::new_v4();
    let mut ben = ligus_core::ActorIdentity::new(account.to_string(), "Ben", ligus_core::ActorKind::Human);
    ben.account_id = Some(account);
    let member = WorkspaceMember { id: account.to_string(), actor: ben, role: WorkspaceRole::Contributor, title: String::new(), index: 1, joined_at: ligus_core::Timestamp::now() };
    desk.add_member(workspace_config_session_id(ws), ws, member).unwrap();
}

/// Alone in a workspace, your device names go on its log; once anyone
/// else is in it, they don't (the log gets an empty label, so others see
/// "one of Ana's devices"), and the name stays on this device. The first
/// reconcile after someone joins clears the names already there.
#[test]
fn names_show_while_alone_and_hide_once_someone_joins() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut desk, _, wss) = desktop(&tmp.path().join("mac"), &["solo", "team"]);
    let (solo, team) = (wss[0], wss[1]);
    add_teammate(&mut desk, team);
    let phone = ligus_core::testkit::Phone::new();
    for ws in &wss {
        desk.certify_phone(*ws, phone.device_id, &phone.public_key()).unwrap();
    }
    assert!(desk.alone_in(solo) && !desk.alone_in(team));
    assert!(desk.device_names_shown(solo) && !desk.device_names_shown(team));

    assert!(desk.set_device_label(solo, phone.device_id, "Ana's iPhone 16").unwrap());
    assert_eq!(label_on_log(&desk, solo, phone.device_id).as_deref(), Some("Ana's iPhone 16"));
    assert!(!desk.set_device_label(team, phone.device_id, "Ana's iPhone 16").unwrap(), "nothing on the team's log");
    assert_eq!(label_on_log(&desk, team, phone.device_id), None);
    assert_eq!(desk.own_device_name(team, phone.device_id).as_deref(), Some("Ana's iPhone 16"), "kept on this device");

    // Someone joins the solo workspace: the next reconcile clears the name.
    desk.reconcile_device_names(solo).unwrap();
    add_teammate(&mut desk, solo);
    assert_eq!(desk.reconcile_device_names(solo).unwrap(), 1);
    assert_eq!(label_on_log(&desk, solo, phone.device_id), None, "cleared");
    assert_eq!(desk.reconcile_device_names(solo).unwrap(), 0, "once per change");
    assert_eq!(desk.own_device_name(solo, phone.device_id).as_deref(), Some("Ana's iPhone 16"));

    // The person turns names on for the team: they go on its log.
    assert_eq!(desk.set_device_names_shown(team, Some(true)).unwrap(), 1);
    assert_eq!(label_on_log(&desk, team, phone.device_id).as_deref(), Some("Ana's iPhone 16"));
    assert_eq!(desk.device_names_choice(team), Some(true));
    // And off again: cleared.
    desk.set_device_names_shown(team, Some(false)).unwrap();
    assert_eq!(label_on_log(&desk, team, phone.device_id), None, "cleared");
}

/// Labels are render-only: the same log with and without the names folds
/// to the same devices, revocations and roles.
#[test]
fn names_change_no_decision() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut desk, _, wss) = desktop(&tmp.path().join("mac"), &["acme"]);
    let ws = wss[0];
    let phone = ligus_core::testkit::Phone::new();
    desk.certify_phone(ws, phone.device_id, &phone.public_key()).unwrap();
    let founder = desk.author().id.clone();
    let fold = |envs: &[ligus_core::SessionEventEnvelope]| {
        let tmp = tempfile::tempdir().unwrap();
        let mut store = EventStore::open(tmp.path().join("p.db")).unwrap();
        for e in envs {
            store.ingest(e).unwrap();
        }
        let (_, t) = store.load_config(ws, Some(&founder), None).unwrap();
        let r = t.current().clone();
        (r.devices.iter().map(|(d, s)| (*d, s.revoked, s.phone)).collect::<Vec<_>>(), r.members.keys().cloned().collect::<Vec<_>>())
    };
    let before = fold(&desk.store().config_envelopes(ws).unwrap());
    desk.set_device_label(ws, phone.device_id, "Ana's iPhone").unwrap();
    desk.publish_device_label(ws, phone.device_id, "", false).unwrap();
    let after = fold(&desk.store().config_envelopes(ws).unwrap());
    assert_eq!(before, after);
}

/// Passkey labels ("MacBook Touch ID") never reach a shared log.
#[test]
fn passkey_labels_stay_off_the_log() {
    let tmp = tempfile::tempdir().unwrap();
    let (desk, _, wss) = desktop(&tmp.path().join("mac"), &["acme"]);
    let labels: Vec<String> = desk
        .store()
        .config_envelopes(wss[0])
        .unwrap()
        .into_iter()
        .filter_map(|e| match e.payload {
            SessionEvent::PasskeyRegistered { credential } => Some(credential.label),
            _ => None,
        })
        .collect();
    assert!(!labels.is_empty());
    assert!(labels.iter().all(|l| l.is_empty()), "{labels:?}");
}
