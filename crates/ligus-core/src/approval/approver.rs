//! The approver's steps that need no network (wire note 4): the claim and
//! the open it posts, the reveal it checks, the code it computes, and the
//! result or abort that ends a request. `ligus-runtime`'s `ApproverSession`
//! posts and reads them through the relay mailbox; a phone posts and reads
//! them through its box.

use uuid::Uuid;

use super::envelope::{
    grant_digest, sign_message, verify_abort, verify_reveal, AbortBody, AbortReason, ApproverPerson, ClaimBody, MsgType, OpenBody, Outcome,
    ResultBody, Signer, Verified, VerifiedRequest, CLOCK_SKEW_MS,
};
use super::{b64, MatchCode};
use crate::match_code::{self as mc, Transcript};

/// Whether a request may still be opened at `now_ms`: not older than 15
/// minutes, not dated more than the clock skew ahead.
pub fn request_fresh(request: &VerifiedRequest, now_ms: i64) -> bool {
    now_ms.saturating_sub(request.created_at) <= mc::REQUEST_TTL_MS && request.created_at <= now_ms.saturating_add(CLOCK_SKEW_MS)
}

/// The signed claim (to be sealed to the members): which device is checking
/// the request, under the name it shows.
pub fn claim_message(request: &VerifiedRequest, signer: &Signer, device_name: &str, now_ms: i64) -> String {
    sign_message(
        MsgType::Claim,
        &ClaimBody { rid: request.rid_hex(), approver_device_id: signer.device_id(), approver_name: device_name.to_string(), at: now_ms },
        signer,
    )
}

/// The signed open (to be sealed to the requester): the approver's keys,
/// its person, and its fresh `nA`.
pub fn open_message(request: &VerifiedRequest, signer: &Signer, approver_ka: &[u8; 32], person: &ApproverPerson, n_a: &[u8; 32], now_ms: i64) -> String {
    sign_message(
        MsgType::Open,
        &OpenBody {
            rid: request.rid_hex(),
            approver_device_id: signer.device_id(),
            approver_sig_key: b64::enc(&signer.public_key()),
            approver_ka: b64::enc(approver_ka),
            approver_person: person.clone(),
            n_a: b64::enc(n_a),
            at: now_ms,
        },
        signer,
    )
}

/// The transcript both sides hash into the code.
pub fn transcript(request: &VerifiedRequest, approver_device_id: Uuid, approver_sig_key: &[u8], approver_ka: &[u8; 32], n_a: &[u8; 32]) -> [u8; 32] {
    Transcript {
        kind: request.kind,
        mailbox: &request.mailbox,
        rid: &request.rid,
        request_code: request.code.as_bytes(),
        requester_ka: &request.requester_ka,
        commit: &request.commit,
        approver_device_id,
        approver_sig_key,
        approver_ka,
        n_a,
    }
    .digest()
}

/// What a message read by the approver means for its request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApproverRead {
    /// The requester's reveal, checked against its commitment: the code.
    Code(u64),
    /// A reveal signed by the requester that doesn't match its commitment:
    /// end the request (an abort with [`AbortReason::Mismatch`]).
    RevealMismatch,
    /// Someone ended the request.
    Aborted(AbortReason),
    /// Not a message that changes anything here.
    Other,
}

/// Read one opened, verified message on `request` for the approver whose
/// transcript inputs are given.
pub fn read_message(v: &Verified, request: &VerifiedRequest, approver_device_id: Uuid, approver_sig_key: &[u8], approver_ka: &[u8; 32], n_a: &[u8; 32]) -> ApproverRead {
    match v.t {
        MsgType::Reveal => {
            let Ok(n_r) = verify_reveal(v, &request.rid, request.signer_alg, &request.signer_key) else { return ApproverRead::Other };
            if mc::commit(&request.rid, &n_r) != request.commit {
                return ApproverRead::RevealMismatch;
            }
            ApproverRead::Code(mc::code40(&transcript(request, approver_device_id, approver_sig_key, approver_ka, n_a), &n_r))
        }
        MsgType::Abort => match verify_abort(v, &request.rid) {
            Ok(reason) => ApproverRead::Aborted(reason),
            Err(_) => ApproverRead::Other,
        },
        _ => ApproverRead::Other,
    }
}

/// The code for `code40`, valid until 5 minutes after the open at `opened_at`.
pub fn code_after_open(code40: u64, opened_at: i64) -> MatchCode {
    MatchCode::new(code40, opened_at.saturating_add(mc::CODE_TTL_MS))
}

/// The signed result (to be sealed to the requester); `grant` travels with
/// its digest.
pub fn result_message(request: &VerifiedRequest, signer: &Signer, outcome: Outcome, grant: Option<&str>) -> String {
    let body = ResultBody { rid: request.rid_hex(), outcome, grant: grant.map(str::to_string), grant_digest: grant.map(grant_digest) };
    sign_message(MsgType::Result, &body, signer)
}

/// The signed abort (sealed to the members and to the requester).
pub fn abort_message(request: &VerifiedRequest, signer: &Signer, reason: AbortReason) -> String {
    sign_message(MsgType::Abort, &AbortBody { rid: request.rid_hex(), reason }, signer)
}
