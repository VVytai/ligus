//! The relayed slots under the workspace keyring (the offer, request and
//! answer themselves are tested in `ligus_core::phone_enroll_qr`).

use super::*;
use crate::phone_enroll::PhoneCode;
use ligus_core::testkit::Phone;
use ligus_core::SigningKeypair;
use uuid::Uuid;

const NOW_MS: i64 = 1_800_000_000_000;
const NOW: u64 = 1_800_000_000;

fn phone_code(p: &Phone, label: &str) -> PhoneCode {
    PhoneCode::new(p.device_id, p, label)
}

fn signer(p: &Phone) -> impl FnOnce(&[u8]) -> [u8; 64] + '_ {
    |m| ligus_core::crypto::sign_p256(&p.key, m)
}

fn offer_with(secret: u8, exp: u64) -> Offer {
    Offer {
        workspace_id: Uuid::from_u128(0xa1),
        desktop_device_id: Uuid::from_u128(0xd1),
        secret: EnrollSecret::from_bytes([secret; 32]),
        exp,
    }
}

fn desk(secret: u8) -> DesktopOffer {
    DesktopOffer::from_offer(offer_with(secret, NOW + OFFER_TTL_SECS))
}

fn req_text(offer: &Offer, p: &Phone, label: &str) -> String {
    EnrollRequest::build(offer, &phone_code(p, label), signer(p)).encode()
}

fn ring(s: &str) -> KeyringEngine {
    KeyringEngine::passphrase(Uuid::nil(), ligus_core::derive_workspace_key(s))
}

/// T2 and §5.5: request slots are sealed, bound to their slot, fresh, and
/// signed by a service member's device; a person's device is refused.
#[test]
fn request_slots_are_sealed_bound_fresh_and_box_signed() {
    let p = Phone::new();
    let d = desk(20);
    let k = ring("room");
    let (bx, person) = (Uuid::from_u128(0xb0), Uuid::from_u128(0xc0));
    let (bkp, pkp) = (
        SigningKeypair::generate().unwrap(),
        SigningKeypair::generate().unwrap(),
    );
    let service_key = |id: Uuid| (id == bx).then(|| bkp.public_key_bytes().to_vec());
    let text = req_text(d.offer(), &p, "x");
    let r = RelayedRequest::new(&text, bx, NOW_MS).sign(&bkp);
    let slot = request_slot(d.rid(), bx, p.device_id);
    assert!(slot.starts_with(&d.request_slot_prefix()));
    assert_eq!(
        check_relayed_request(&slot, &r, NOW_MS, service_key),
        Ok(d.rid())
    );
    // Sealed: the relay sees no request.
    let mut blobs = HashMap::new();
    blobs.insert(slot.clone(), seal_relayed_request(&k, &r).unwrap());
    assert!(
        !serde_json::to_string(&blobs)
            .unwrap()
            .contains(&text[text.len() - 40..]),
        "the relay sees no request"
    );
    blobs.insert("host:box".into(), serde_json::json!({ "hostBeat": 1 }));
    blobs.insert(
        answer_slot(d.rid()),
        seal_relayed_answer(
            &k,
            &RelayedAnswer::new(
                &d.answer(Outcome::Declined, p.device_id),
                d.offer().desktop_device_id,
                NOW_MS,
            ),
        )
        .unwrap(),
    );
    blobs.insert(
        request_slot(d.rid(), person, p.device_id),
        seal_relayed_request(&ring("other"), &r).unwrap(),
    );
    assert_eq!(
        open_relayed_requests(&blobs, &k),
        vec![(slot.clone(), r.clone())]
    );
    // Wrong slot: another box's name, another rid's.
    assert_eq!(
        check_relayed_request(
            &request_slot(d.rid(), person, p.device_id),
            &r,
            NOW_MS,
            service_key
        ),
        Err(EnrollError::WrongSlot)
    );
    assert_eq!(
        check_relayed_request(
            &request_slot(Rid([1; 16]), bx, p.device_id),
            &r,
            NOW_MS,
            service_key
        ),
        Err(EnrollError::WrongSlot)
    );
    // Another phone's slot (one slot per offer, box and phone).
    assert_eq!(
        check_relayed_request(
            &request_slot(d.rid(), bx, Uuid::from_u128(0xa2)),
            &r,
            NOW_MS,
            service_key
        ),
        Err(EnrollError::WrongSlot)
    );
    // The old one-slot-per-box name isn't taken either.
    assert_eq!(
        check_relayed_request(
            &format!("{}{bx}", d.request_slot_prefix()),
            &r,
            NOW_MS,
            service_key
        ),
        Err(EnrollError::WrongSlot)
    );
    // Freshness: 30 s ahead, 60 s old.
    assert!(check_relayed_request(&slot, &r, NOW_MS - 30_000, service_key).is_ok());
    assert_eq!(
        check_relayed_request(&slot, &r, NOW_MS - 30_001, service_key),
        Err(EnrollError::StaleSlot)
    );
    assert!(check_relayed_request(&slot, &r, NOW_MS + 60_000, service_key).is_ok());
    assert_eq!(
        check_relayed_request(&slot, &r, NOW_MS + 60_001, service_key),
        Err(EnrollError::StaleSlot)
    );
    // A person's device (no service key), a forged signature, a changed field.
    let by_person = RelayedRequest::new(&text, person, NOW_MS).sign(&pkp);
    assert_eq!(
        check_relayed_request(
            &request_slot(d.rid(), person, p.device_id),
            &by_person,
            NOW_MS,
            service_key
        ),
        Err(EnrollError::BadSlotSignature)
    );
    let forged = RelayedRequest::new(&text, bx, NOW_MS).sign(&pkp);
    assert_eq!(
        check_relayed_request(&slot, &forged, NOW_MS, service_key),
        Err(EnrollError::BadSlotSignature)
    );
    let unsigned = RelayedRequest::new(&text, bx, NOW_MS);
    assert_eq!(
        check_relayed_request(&slot, &unsigned, NOW_MS, service_key),
        Err(EnrollError::BadSlotSignature)
    );
    let moved = RelayedRequest {
        at: r.at + 1,
        ..r.clone()
    };
    assert_eq!(
        check_relayed_request(&slot, &moved, NOW_MS, service_key),
        Err(EnrollError::BadSlotSignature)
    );
    // A slot holding junk.
    let junk = RelayedRequest {
        request: "ligusenrollreq1:AAAA".into(),
        ..r
    };
    assert_eq!(
        check_relayed_request(&slot, &junk, NOW_MS, service_key),
        Err(EnrollError::Malformed)
    );
}

#[test]
fn answer_slots_come_only_from_the_offers_desktop() {
    let d = desk(21);
    let k = ring("room");
    let me = Uuid::from_u128(0x99);
    let desktop = d.offer().desktop_device_id;
    let (dkp, okp) = (
        SigningKeypair::generate().unwrap(),
        SigningKeypair::generate().unwrap(),
    );
    let other_desk = Uuid::from_u128(0xd2);
    let key = |id: Uuid| match id {
        id if id == desktop => Some(dkp.public_key_bytes().to_vec()),
        id if id == other_desk => Some(okp.public_key_bytes().to_vec()),
        _ => None,
    };
    let a = RelayedAnswer::new(&d.answer(Outcome::Certified, me), desktop, NOW_MS).sign(&dkp);
    let slot = answer_slot(d.rid());
    assert_eq!(
        check_relayed_answer(&slot, &a, desktop, NOW_MS, key),
        Ok(d.rid())
    );
    let mut blobs = HashMap::new();
    blobs.insert(slot.clone(), seal_relayed_answer(&k, &a).unwrap());
    assert_eq!(
        open_relayed_answers(&blobs, &k),
        vec![(slot.clone(), a.clone())]
    );
    assert!(open_relayed_requests(&blobs, &k).is_empty());
    let from_other =
        RelayedAnswer::new(&d.answer(Outcome::Certified, me), other_desk, NOW_MS).sign(&okp);
    assert_eq!(
        check_relayed_answer(&slot, &from_other, desktop, NOW_MS, key),
        Err(EnrollError::WrongDesktop)
    );
    let forged = RelayedAnswer::new(&d.answer(Outcome::Certified, me), desktop, NOW_MS).sign(&okp);
    assert_eq!(
        check_relayed_answer(&slot, &forged, desktop, NOW_MS, key),
        Err(EnrollError::BadSlotSignature)
    );
    assert_eq!(
        check_relayed_answer(&answer_slot(Rid([2; 16])), &a, desktop, NOW_MS, key),
        Err(EnrollError::WrongSlot)
    );
    assert_eq!(
        check_relayed_answer(&slot, &a, desktop, NOW_MS + 60_001, key),
        Err(EnrollError::StaleSlot)
    );
    // The desktop's device revoked (no key): dropped.
    assert_eq!(
        check_relayed_answer(&slot, &a, desktop, NOW_MS, |_| None),
        Err(EnrollError::BadSlotSignature)
    );
}
