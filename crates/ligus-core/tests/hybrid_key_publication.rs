//! `DeviceHybridKeyPublished` in the fold (`docs/design/hybrid-key-seal.md`
//! 2.2): a device publishes its own hybrid key, on the config log, for the
//! X25519 key it already published, with a valid ML-KEM-768 key. Anything
//! else leaves the roster without a hybrid key for that device, so rotations
//! keep sealing to it with X25519 alone.

use ligus_core::testkit::SignedWorld;
use ligus_core::{KeyAgreementKeypair, SessionEvent, Verdict, WorkspaceRole};

fn world() -> SignedWorld {
    let mut w = SignedWorld::genesis(&["owner", "mara"], None);
    w.admit("owner", "mara", WorkspaceRole::Contributor);
    w
}

fn keys() -> (Vec<u8>, Vec<u8>) {
    let ka = KeyAgreementKeypair::generate().unwrap();
    (ka.public_key_bytes().to_vec(), ka.mlkem_public_key_bytes().unwrap().to_vec())
}

fn publish_ka(w: &mut SignedWorld, who: &str, ka: &[u8]) {
    let device_id = w.people[who].device_id;
    w.push_bare(who, SessionEvent::DeviceKeyAgreementPublished { device_id, ka_public: ka.to_vec() });
}

fn hybrid(device_id: uuid::Uuid, ka: &[u8], mlkem: &[u8]) -> SessionEvent {
    SessionEvent::DeviceHybridKeyPublished { device_id, ka_public: ka.to_vec(), mlkem_public: mlkem.to_vec() }
}

#[test]
fn a_device_publishes_its_own_hybrid_key() {
    let mut w = world();
    let (ka, mlkem) = keys();
    publish_ka(&mut w, "mara", &ka);
    let d = w.people["mara"].device_id;
    w.push_bare("mara", hybrid(d, &ka, &mlkem));
    assert_eq!(w.roster().hybrid_key(&d), Some(mlkem.as_slice()));
}

#[test]
fn another_device_cannot_publish_it() {
    let mut w = world();
    let (ka, mlkem) = keys();
    publish_ka(&mut w, "mara", &ka);
    let d = w.people["mara"].device_id;
    // The owner (an Admin) publishes a hybrid key in Mara's device's name.
    w.push_bare("owner", hybrid(d, &ka, &mlkem));
    assert_eq!(w.roster().hybrid_key(&d), None);
}

#[test]
fn it_must_name_the_current_x25519_key() {
    let mut w = world();
    let (ka, mlkem) = keys();
    let (other_ka, _) = keys();
    publish_ka(&mut w, "mara", &ka);
    let d = w.people["mara"].device_id;
    w.push_bare("mara", hybrid(d, &other_ka, &mlkem));
    assert_eq!(w.roster().hybrid_key(&d), None);
}

#[test]
fn it_needs_an_x25519_key_first() {
    let mut w = world();
    let (ka, mlkem) = keys();
    let d = w.people["mara"].device_id;
    w.push_bare("mara", hybrid(d, &ka, &mlkem));
    publish_ka(&mut w, "mara", &ka);
    assert_eq!(w.roster().hybrid_key(&d), None, "published before the key it names");
}

#[test]
fn malformed_ml_kem_keys_are_refused() {
    let (ka, mlkem) = keys();
    let mut bad = mlkem.clone();
    bad[0] = 0xff;
    bad[1] |= 0x0f;
    for m in [mlkem[..1183].to_vec(), [&mlkem[..], &[0]].concat(), bad, vec![]] {
        let mut w = world();
        publish_ka(&mut w, "mara", &ka);
        let d = w.people["mara"].device_id;
        w.push_bare("mara", hybrid(d, &ka, &m));
        assert_eq!(w.roster().hybrid_key(&d), None, "a {}-byte key was accepted", m.len());
    }
}

#[test]
fn it_belongs_on_the_config_log() {
    let mut w = world();
    let (ka, mlkem) = keys();
    publish_ka(&mut w, "mara", &ka);
    let d = w.people["mara"].device_id;
    let chat = w.chat("owner", "general");
    w.say(chat, "mara", hybrid(d, &ka, &mlkem));
    assert_eq!(w.roster().hybrid_key(&d), None);
}

/// A device that later publishes a new X25519 key has no hybrid key until it
/// publishes one for the new key: the old ML-KEM half is never paired with it.
#[test]
fn a_new_x25519_key_retires_the_old_hybrid_key() {
    let mut w = world();
    let (ka, mlkem) = keys();
    publish_ka(&mut w, "mara", &ka);
    let d = w.people["mara"].device_id;
    w.push_bare("mara", hybrid(d, &ka, &mlkem));
    let (ka2, mlkem2) = keys();
    publish_ka(&mut w, "mara", &ka2);
    assert_eq!(w.roster().hybrid_key(&d), None);
    w.push_bare("mara", hybrid(d, &ka2, &mlkem2));
    assert_eq!(w.roster().hybrid_key(&d), Some(mlkem2.as_slice()));
}

// ── PostQuantumSealsRequired (design 2.5) ──────────────────────────────────

/// Both devices publish X25519 keys; `hybrid` names who also publishes a
/// hybrid key.
fn keyed(with_hybrid: &[&str]) -> SignedWorld {
    let mut w = world();
    for who in ["owner", "mara"] {
        let (ka, mlkem) = keys();
        publish_ka(&mut w, who, &ka);
        if with_hybrid.contains(&who) {
            let d = w.people[who].device_id;
            w.push_bare(who, hybrid(d, &ka, &mlkem));
        }
    }
    w
}

/// The owner's next rotation, sealed hybrid to every device (or X25519
/// alone, as an older build seals). The fold doesn't open the copies, so
/// fresh recipient keys serve.
fn rotate(w: &mut SignedWorld, hybrid: bool) -> uuid::Uuid {
    let head = w.roster().key_epochs.head_version();
    let key = [7u8; 32];
    let sealed = ["owner", "mara"]
        .iter()
        .map(|who| {
            let ka = KeyAgreementKeypair::generate().unwrap();
            let m = ka.mlkem_public_key_bytes().unwrap();
            let blob = ligus_core::e2ee::seal_for(&ka.public_key_bytes(), hybrid.then_some(&m[..]), &key).unwrap();
            (w.people[*who].device_id.to_string(), blob)
        })
        .collect();
    let rotation = ligus_core::keys::SignedRotation {
        version: head + 1,
        prev_version: head,
        sealed,
        key_commitment: ligus_core::keys::key_commitment(w.wid, head + 1, &key),
    };
    w.push("owner", SessionEvent::WorkspaceKeyRotated { rotation })
}

const ON: SessionEvent = SessionEvent::PostQuantumSealsRequired { on: true };
const OFF: SessionEvent = SessionEvent::PostQuantumSealsRequired { on: false };

#[test]
fn requiring_it_waits_for_every_device_to_have_a_hybrid_key() {
    let mut w = keyed(&["owner"]);
    assert_eq!(w.roster().pq_gaps(), vec![w.people["mara"].device_id]);
    let early = w.push("owner", ON);
    assert_eq!(w.verdict(early), Verdict::Denied, "Mara's device has no hybrid key");
    assert!(!w.roster().pq_required);
    let (ka, mlkem) = keys();
    publish_ka(&mut w, "mara", &ka);
    let d = w.people["mara"].device_id;
    w.push_bare("mara", hybrid(d, &ka, &mlkem));
    assert!(w.roster().pq_gaps().is_empty());
    let no_rotation = w.push("owner", ON);
    assert_eq!(w.verdict(no_rotation), Verdict::Denied, "it starts with a hybrid rotation");
    let r = rotate(&mut w, true);
    assert_eq!(w.verdict(r), Verdict::Allowed);
    let ok = w.push("owner", ON);
    assert_eq!(w.verdict(ok), Verdict::Allowed);
    assert!(w.roster().pq_required);
    // The early refusal stands: it was judged at its own position.
    assert_eq!(w.verdict(early), Verdict::Denied);
}

#[test]
fn it_is_an_admins_with_presence_on_the_config_log() {
    let mut w = keyed(&["owner", "mara"]);
    let by_contributor = w.push("mara", ON);
    let bare = w.push_bare("owner", ON);
    let chat = w.chat("owner", "general");
    let on_chat = w.say(chat, "owner", ON);
    assert_eq!(
        [w.verdict(by_contributor), w.verdict(bare), w.verdict(on_chat)],
        [Verdict::Denied, Verdict::Denied, Verdict::Denied]
    );
    assert!(!w.roster().pq_required);
    rotate(&mut w, true);
    let ok = w.push("owner", ON);
    assert_eq!(w.verdict(ok), Verdict::Allowed);
    // Turning it off needs no readiness, but still an Admin's presence.
    let bare_off = w.push_bare("owner", OFF);
    assert_eq!(w.verdict(bare_off), Verdict::Denied);
    assert!(w.roster().pq_required);
    let off = w.push("owner", OFF);
    assert_eq!(w.verdict(off), Verdict::Allowed);
    assert!(!w.roster().pq_required);
}

/// A device that later publishes a new X25519 key without a hybrid key is
/// a gap again (its old hybrid key is retired), so the setting can't be
/// turned on until it publishes one.
#[test]
fn a_new_x25519_key_without_a_hybrid_key_is_a_gap() {
    let mut w = keyed(&["owner", "mara"]);
    let (ka2, _) = keys();
    publish_ka(&mut w, "mara", &ka2);
    assert_eq!(w.roster().pq_gaps(), vec![w.people["mara"].device_id]);
    let e = w.push("owner", ON);
    assert_eq!(w.verdict(e), Verdict::Denied);
}

/// A rotation an older build sealed with X25519 alone, landing between the
/// hybrid rotation and the setting, leaves the setting off: it would
/// otherwise be "required" over a harvestable head key.
#[test]
fn the_setting_needs_the_head_key_sealed_hybrid() {
    let mut w = keyed(&["owner", "mara"]);
    rotate(&mut w, true);
    let classical = rotate(&mut w, false);
    assert_eq!(w.verdict(classical), Verdict::Allowed, "not required yet");
    let on = w.push("owner", ON);
    assert_eq!(w.verdict(on), Verdict::Denied);
    assert!(!w.roster().pq_required);
    rotate(&mut w, true);
    let on = w.push("owner", ON);
    assert_eq!(w.verdict(on), Verdict::Allowed);
}
