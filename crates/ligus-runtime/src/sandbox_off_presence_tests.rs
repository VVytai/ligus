//! The off-switch's presence from a terminal (`ligus sandbox off`): the
//! assertion must be this device's own person's, over this very challenge.

use std::path::Path;

use ligus_core::workspace_config_session_id;
use uuid::Uuid;

use crate::sandbox_off::{presence_challenge, OffOptions};
use crate::{ChatService, EventStore, FileKeyVault, IdentityStore, RelayClient, SyncEngine};

const PASSPHRASE: &str = "off switch presence passphrase";

async fn spawn_relay() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, crate::test_relay::router()).await.unwrap() });
    format!("http://{addr}")
}

struct Dev {
    svc: ChatService,
    dir: std::path::PathBuf,
    engine: SyncEngine,
}

impl Dev {
    fn open(dir: &Path, name: &str, relay: &str, ws: Uuid) -> Self {
        std::fs::create_dir_all(dir).unwrap();
        let ids = IdentityStore::new(dir, FileKeyVault::new(dir));
        let me = ids.bootstrap(name, &name.to_lowercase(), name).unwrap();
        let svc = ChatService::new(
            EventStore::open(dir.join("ligus.db")).unwrap(),
            ids.device_keypair(me.device.id).unwrap(),
            ids.account_keypair(me.account.id).unwrap(),
            me.account.actor(),
        );
        let key = ligus_core::derive_workspace_key(PASSPHRASE);
        let engine = SyncEngine::new(RelayClient::new(relay), ws.to_string()).with_room_workspace(ws).with_key(key);
        Self { svc, dir: dir.to_path_buf(), engine }
    }

    async fn sync(&mut self) {
        let mut store = EventStore::open(self.dir.join("ligus.db")).unwrap();
        self.engine.push_new(&store).await.unwrap();
        self.engine.pull(&mut store).await.unwrap();
    }

    fn recovery_key(&mut self, ws: Uuid) {
        let acct = self.svc.author().account_id.unwrap();
        let key = ligus_core::testkit::test_recovery_key(acct);
        self.svc.register_passkey(ws, key.credential(acct, "Test recovery key"), &|req| Ok(key.assert(&req.challenge))).unwrap();
    }

    fn key(&self) -> ligus_core::presence::RecoveryKey {
        ligus_core::testkit::test_recovery_key(self.svc.author().account_id.unwrap())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_this_devices_person_turns_the_sandbox_off_from_a_terminal() {
    let relay = spawn_relay().await;
    let tmp = tempfile::tempdir().unwrap();
    let ws = ligus_core::room_workspace_id("offswitch");
    let cfg = workspace_config_session_id(ws);
    let mut mac = Dev::open(&tmp.path().join("mac"), "Alex", &relay, ws);
    mac.svc.ensure_self_member(cfg, ws).unwrap();
    mac.recovery_key(ws);
    mac.sync().await;
    let mut taylor = Dev::open(&tmp.path().join("taylor"), "Taylor", &relay, ws);
    let invite = mac.svc.issue_invite(ws).unwrap();
    mac.sync().await;
    taylor.sync().await;
    taylor.svc.store().set_join_invite(ws, invite).unwrap();
    taylor.svc.store().set_join_redeem(ws, mac.svc.take_invite_redeem_seed(ws, invite).unwrap().as_ref()).unwrap();
    taylor.svc.ensure_self_member(cfg, ws).unwrap();
    taylor.svc.publish_identity(cfg, ws).unwrap();
    taylor.recovery_key(ws);
    taylor.sync().await;
    mac.sync().await;

    let dev = mac.svc.device_id();
    let opts = OffOptions { keep: false, shared_workspaces: true };
    let c = presence_challenge(dev, opts, &[3u8; 16]);
    // This device's person, over this challenge.
    let me = mac.svc.verify_local_presence(&c, &mac.key().assert(&c)).unwrap();
    assert_eq!((me.via, Some(me.account)), ("recovery-key", mac.svc.author().account_id));
    // Over another challenge (other options, another nonce): refused.
    let other = presence_challenge(dev, OffOptions { keep: true, shared_workspaces: true }, &[3u8; 16]);
    assert!(mac.svc.verify_local_presence(&c, &mac.key().assert(&other)).is_err());
    // A teammate's registered key: a real credential, not this person's.
    let err = mac.svc.verify_local_presence(&c, &taylor.key().assert(&c)).unwrap_err().to_string();
    assert!(err.contains("isn't this device's person's"), "{err}");
    // A key no workspace here knows.
    let stranger = ligus_core::testkit::test_recovery_key(Uuid::new_v4());
    assert!(mac.svc.verify_local_presence(&c, &stranger.assert(&c)).is_err());

    // A box (a service member) has no person: the switch there is for
    // whichever member proves their presence at its terminal.
    let mut store = EventStore::open(tmp.path().join("box.db")).unwrap();
    let mut engine = SyncEngine::new(RelayClient::new(&relay), ws.to_string()).with_room_workspace(ws).with_key(ligus_core::derive_workspace_key(PASSPHRASE));
    engine.pull(&mut store).await.unwrap();
    let a_box = ChatService::new(
        store,
        ligus_core::crypto::SigningKeypair::generate().unwrap(),
        ligus_core::crypto::SigningKeypair::generate().unwrap(),
        ligus_core::ActorIdentity::new("box-1", "build-1", ligus_core::ActorKind::Service),
    );
    let t = a_box.verify_local_presence(&c, &taylor.key().assert(&c)).unwrap();
    assert_eq!(Some(t.account), taylor.svc.author().account_id);
    assert_eq!(a_box.member_of_account(ws, t.account).as_deref(), Some(taylor.svc.author().id.as_str()));
    assert!(a_box.verify_local_presence(&c, &stranger.assert(&c)).is_err());
    drop(a_box);
    // A member who was removed is nobody at the box, even though their
    // passkey stays on the log.
    struct Key(Uuid);
    impl crate::chat_service::PresenceProvider for Key {
        fn assert(&self, req: &crate::chat_service::PresenceRequest) -> Result<ligus_core::presence::PresenceAssertion, String> {
            Ok(ligus_core::testkit::test_recovery_key(self.0).assert(&req.challenge))
        }
    }
    mac.svc.set_presence_provider(Some(std::sync::Arc::new(Key(mac.svc.author().account_id.unwrap()))));
    let taylor_id = taylor.svc.author().id.clone();
    mac.svc.remove_member(cfg, ws, taylor_id).unwrap();
    mac.sync().await;
    let mut store = EventStore::open(tmp.path().join("box.db")).unwrap();
    engine.pull(&mut store).await.unwrap();
    let a_box = ChatService::new(
        store,
        ligus_core::crypto::SigningKeypair::generate().unwrap(),
        ligus_core::crypto::SigningKeypair::generate().unwrap(),
        ligus_core::ActorIdentity::new("box-1", "build-1", ligus_core::ActorKind::Service),
    );
    let err = a_box.verify_local_presence(&c, &taylor.key().assert(&c)).unwrap_err().to_string();
    assert!(err.contains("isn't a current member's"), "{err}");
}
