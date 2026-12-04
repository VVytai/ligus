//! Phase 3 of `docs/design/hybrid-key-seal.md`: the one-shot channels that
//! carry a workspace key (box admission codes, computer link grants) seal
//! hybrid to a recipient that offers an ML-KEM key, X25519-only
//! to one that doesn't (an older build), and refuse an ML-KEM key that isn't
//! bound to the device that offers it.

use base64::Engine as _;
use ligus_core::crypto::{device_id_for, SigAlg, SigningKeypair};
use ligus_core::{ActorIdentity, ActorKind, KeyAgreementKeypair, SealedBlob};
use uuid::Uuid;

use crate::box_admission::{open_admission, JoinRequest, SEALED_PREFIX};
use crate::computer_link::{Grant, LinkError, LinkRequest, GRANT_PREFIX};

const INVITE: &str = "hivews1:eyJyb29tIjoiaHlicmlkIn0";

fn b64(s: &str) -> Vec<u8> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s).unwrap()
}

fn blob_of(code: &str, prefix: &str) -> SealedBlob {
    serde_json::from_slice(&b64(code.strip_prefix(prefix).unwrap())).unwrap()
}

/// A code's base64url JSON body, edited, re-encoded.
fn edit_json(code: &str, prefix: &str, f: impl FnOnce(&mut serde_json::Map<String, serde_json::Value>)) -> String {
    let mut v: serde_json::Value = serde_json::from_slice(&b64(code.strip_prefix(prefix).unwrap())).unwrap();
    f(v.as_object_mut().unwrap());
    format!("{prefix}{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(serde_json::to_vec(&v).unwrap()))
}

fn a_box() -> (SigningKeypair, KeyAgreementKeypair, JoinRequest) {
    let d = SigningKeypair::generate().unwrap();
    let ka = KeyAgreementKeypair::generate().unwrap();
    let id = device_id_for(SigAlg::Ed25519, &d.public_key_bytes());
    let r = JoinRequest::new(Uuid::new_v4(), id, &d.public_key_bytes(), &ka.public_key_bytes(), "build-1");
    (d, ka, r)
}

// ── Box admission ──────────────────────────────────────────────────────────

#[test]
fn a_box_with_an_ml_kem_key_gets_a_hybrid_admission_code() {
    let (d, ka, r) = a_box();
    let plain_fp = r.fingerprint();
    let r = r.with_mlkem(&d, ka.mlkem_public_key_bytes());
    assert_eq!(r.fingerprint(), plain_fp, "the fingerprint is the same across versions");
    let r = JoinRequest::decode(&r.encode()).unwrap();
    let code = r.seal(INVITE).unwrap();
    assert!(blob_of(&code, SEALED_PREFIX).is_hybrid());
    assert_eq!(open_admission(&code, &ka).unwrap(), INVITE);
    // The box's X25519 half alone doesn't open it.
    let x_only = KeyAgreementKeypair::from_seed(&ka.seed_bytes()).unwrap();
    assert!(open_admission(&code, &x_only).is_err());
}

#[test]
fn an_older_box_gets_an_x25519_code_it_can_open() {
    let (_, ka, r) = a_box();
    let encoded = r.encode();
    assert!(!encoded.contains("mlkem"), "no new fields on an older request");
    let r = JoinRequest::decode(&encoded).unwrap();
    let code = r.seal(INVITE).unwrap();
    assert!(!blob_of(&code, SEALED_PREFIX).is_hybrid());
    let x_only = KeyAgreementKeypair::from_seed(&ka.seed_bytes()).unwrap();
    assert_eq!(open_admission(&code, &x_only).unwrap(), INVITE);
}

#[test]
fn a_join_request_refuses_an_unbound_ml_kem_key() {
    let (d, ka, r) = a_box();
    let good = r.clone().with_mlkem(&d, ka.mlkem_public_key_bytes()).encode();
    let mallory = KeyAgreementKeypair::generate().unwrap().mlkem_public_key_bytes().unwrap();
    let mal = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(mallory);
    // Swapped in transit, the box's signature kept.
    let swapped = edit_json(&good, crate::box_admission::JOIN_PREFIX, |o| {
        o.insert("mlkemPublic".into(), mal.clone().into());
    });
    assert!(JoinRequest::decode(&swapped).is_err());
    // Signed by someone else's device key.
    let other = SigningKeypair::generate().unwrap();
    let forged = r.clone().with_mlkem(&other, Some(mallory)).encode();
    assert!(JoinRequest::decode(&forged).is_err());
    // A key without a signature, a signature without a key.
    let unsigned = edit_json(&good, crate::box_admission::JOIN_PREFIX, |o| {
        o.remove("mlkemSignature");
    });
    assert!(JoinRequest::decode(&unsigned).is_err());
    let keyless = edit_json(&good, crate::box_admission::JOIN_PREFIX, |o| {
        o.remove("mlkemPublic");
    });
    assert!(JoinRequest::decode(&keyless).is_err());
    // Both stripped: an older-looking request, sealed X25519-only (what a
    // workspace requiring quantum-safe delivery will refuse, phase 4).
    let stripped = edit_json(&good, crate::box_admission::JOIN_PREFIX, |o| {
        o.remove("mlkemPublic");
        o.remove("mlkemSignature");
    });
    assert!(JoinRequest::decode(&stripped).unwrap().mlkem_public.is_none());
}

// ── Computer link ──────────────────────────────────────────────────────────

fn conn() -> String {
    crate::workspace_invite::encode_workspace_invite(&crate::workspace_invite::WorkspaceConn {
        name: "Acme".into(),
        relay_url: "https://relay.example".into(),
        room: "acme".into(),
        key: Some("k".into()),
        icon: None,
        dm_account: None,
        founder_actor_id: None,
        fk: None,
        inv: None,
        ek: Vec::new(),
        sig: None,
    })
}

fn grant_for(r: &LinkRequest) -> String {
    let approver = SigningKeypair::generate().unwrap();
    let approver_id = device_id_for(SigAlg::Ed25519, &approver.public_key_bytes());
    let acct = Uuid::new_v4();
    let mut person = ActorIdentity::new(acct.to_string(), "Alex", ActorKind::Human);
    person.account_id = Some(acct);
    Grant::seal(r, ligus_core::room_workspace_id("acme"), &conn(), &person, approver_id, &approver, i64::MAX).unwrap()
}

#[test]
fn a_computer_with_an_ml_kem_key_gets_a_hybrid_grant() {
    let d = SigningKeypair::generate().unwrap();
    let ka = KeyAgreementKeypair::generate().unwrap();
    let r = LinkRequest::new(&d, &ka.public_key_bytes(), "lt", 5, None).with_mlkem(&d, ka.mlkem_public_key_bytes());
    let digest = r.digest();
    let r = LinkRequest::decode(&r.encode()).unwrap();
    assert_eq!(r.digest(), digest, "the request's digest doesn't depend on the new fields");
    let code = grant_for(&r);
    assert!(blob_of(&code, GRANT_PREFIX).is_hybrid());
    assert_eq!(Grant::open(&code, &ka).unwrap().request, digest);
    let x_only = KeyAgreementKeypair::from_seed(&ka.seed_bytes()).unwrap();
    assert_eq!(Grant::open(&code, &x_only).unwrap_err(), LinkError::NotForThisDevice);
}

#[test]
fn a_link_request_refuses_an_unbound_ml_kem_key_and_old_ones_still_work() {
    let d = SigningKeypair::generate().unwrap();
    let ka = KeyAgreementKeypair::generate().unwrap();
    let base = LinkRequest::new(&d, &ka.public_key_bytes(), "lt", 5, None);
    let old = base.encode();
    assert!(!old.contains("mlkem"));
    let r = LinkRequest::decode(&old).unwrap();
    assert!(!blob_of(&grant_for(&r), GRANT_PREFIX).is_hybrid());
    let mallory = KeyAgreementKeypair::generate().unwrap().mlkem_public_key_bytes().unwrap();
    let forged = base.clone().with_mlkem(&SigningKeypair::generate().unwrap(), Some(mallory));
    assert_eq!(LinkRequest::decode(&forged.encode()).unwrap_err(), LinkError::Malformed);
    let mut swapped = base.with_mlkem(&d, ka.mlkem_public_key_bytes());
    swapped.mlkem_public = Some(mallory.to_vec());
    assert_eq!(LinkRequest::decode(&swapped.encode()).unwrap_err(), LinkError::Malformed);
}

/// The approval mailbox carries extra grants in a compact form; a hybrid
/// grant goes through it and comes back as exactly the same text.
#[test]
fn hybrid_grants_survive_the_mailbox_compact_form() {
    let d = SigningKeypair::generate().unwrap();
    let ka = KeyAgreementKeypair::generate().unwrap();
    for with_pq in [true, false] {
        let mut r = LinkRequest::new(&d, &ka.public_key_bytes(), "lt", 5, None);
        if with_pq {
            r = r.with_mlkem(&d, ka.mlkem_public_key_bytes());
        }
        let grant = grant_for(&r);
        let c = crate::approval_mailbox::more::compact(&grant).expect("compacts");
        assert_eq!(c.starts_with("2."), with_pq);
        assert_eq!(crate::approval_mailbox::more::expand(&c).as_deref(), Some(grant.as_str()));
        assert!(Grant::open(&crate::approval_mailbox::more::expand(&c).unwrap(), &ka).is_ok());
    }
}

// ── Seal plans ────────────────────────────────────────────────────────────

/// A seal plan carries no ML-KEM key it can't vouch for: `signed` vouches
/// for X25519 keys only.
#[test]
fn a_seal_plan_drops_unchecked_ml_kem_keys() {
    let ka = KeyAgreementKeypair::generate().unwrap();
    let mallory = KeyAgreementKeypair::generate().unwrap().mlkem_public_key_bytes().unwrap();
    let r = crate::directory_trust::Recipient { device_id: "d".into(), ka_public: ka.public_key_bytes(), mlkem_public: Some(mallory.to_vec()) };
    let signed = std::collections::BTreeSet::from([ka.public_key_bytes()]);
    let p = crate::directory_trust::plan(&[r], &signed, false).unwrap();
    assert!(p.verified && p.recipients[0].mlkem_public.is_none());
}
