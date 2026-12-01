//! Add a phone by scanning the desktop's QR code ("Add to my devices"): the
//! offer, request and answer live in [`ligus_core::phone_enroll_qr`] (shared
//! with the phone apps through `ligus-mobile`). What stays here seals and
//! opens the relayed request and answer slots under the workspace keyring.

use std::collections::HashMap;

use serde_json::Value;

pub use ligus_core::phone_enroll_qr::*;

use crate::keyring::KeyringEngine;

/// The request slot's blob, sealed under the keyring's seal key at the
/// authorized head (`{"phoneEnrollRequest": <sealed>}`).
pub fn seal_relayed_request(ring: &KeyringEngine, r: &RelayedRequest) -> Option<Value> {
    crate::revocation_status::seal(ring, REQUEST_SLOT_FIELD, r)
}

/// Every request slot in a presence listing that opens at or after the
/// authorized head, with its slot name (check each with
/// [`check_relayed_request`]).
pub fn open_relayed_requests(
    blobs: &HashMap<String, Value>,
    ring: &KeyringEngine,
) -> Vec<(String, RelayedRequest)> {
    crate::revocation_status::open_all(blobs, ring, REQUEST_SLOT_FIELD, REQUEST_SLOT_PREFIX)
}

/// The answer slot's blob (`{"phoneEnrollAnswer": <sealed>}`).
pub fn seal_relayed_answer(ring: &KeyringEngine, a: &RelayedAnswer) -> Option<Value> {
    crate::revocation_status::seal(ring, ANSWER_SLOT_FIELD, a)
}

/// Every answer slot in a presence listing (check each with [`check_relayed_answer`]).
pub fn open_relayed_answers(
    blobs: &HashMap<String, Value>,
    ring: &KeyringEngine,
) -> Vec<(String, RelayedAnswer)> {
    crate::revocation_status::open_all(blobs, ring, ANSWER_SLOT_FIELD, ANSWER_SLOT_PREFIX)
}

#[cfg(test)]
mod tests;
