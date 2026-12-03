//! `DeviceHybridKeyPublished` in the fold (`docs/design/hybrid-key-seal.md`
//! 2.2): a device publishes its own hybrid key, on the config log, for the
//! X25519 key it already published, with a valid ML-KEM-768 key. Anything
//! else leaves the roster without a hybrid key for that device, so rotations
//! keep sealing to it with X25519 alone.

use ligus_core::testkit::SignedWorld;
use ligus_core::{KeyAgreementKeypair, SessionEvent, WorkspaceRole};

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
