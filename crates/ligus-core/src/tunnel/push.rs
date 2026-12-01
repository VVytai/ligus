//! End-to-end encrypted push (§14): the host seals, the phone opens.
//!
//! `ct = nonce(12) ‖ ChaCha20-Poly1305(push_key, nonce, plaintext,
//! ctx("push", host_id, pid))`, sent as `b64u(ct)`, at most
//! [`PUSH_CT_MAX`] raw bytes. The push key is `HKDF(h_enroll, "push-key",
//! 32)` over the enrollment's final handshake hash ([`push_key`]).

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use serde::Deserialize;

use super::{b64u, ctx, hkdf_fixed};

/// Largest raw `ct` (nonce ‖ ciphertext ‖ tag) a host sends and a phone reads.
pub const PUSH_CT_MAX: usize = 2048;
/// How far a push's `ts` may be from the phone's clock (§14).
pub const MAX_AGE_SECS: u64 = 3600;
const NONCE: usize = 12;
const TAG: usize = 16;

/// The push key both ends derive from the enrollment handshake hash (§7.2, E3).
pub fn push_key(handshake_hash: &[u8]) -> [u8; 32] {
    hkdf_fixed(handshake_hash, "push-key")
}

/// `ctx("push", host_id, pid)`.
pub fn associated_data(host_id: &str, pid: &str) -> Vec<u8> {
    ctx("push", &[host_id.as_bytes(), pid.as_bytes()])
}

/// `nonce ‖ ChaCha20-Poly1305(push_key, nonce, plaintext, ctx("push", hid, pid))`.
pub fn push_encrypt(
    key: &[u8; 32],
    host_id: &str,
    pid: &str,
    nonce: &[u8; 12],
    plaintext: &[u8],
) -> Vec<u8> {
    let ad = associated_data(host_id, pid);
    let cipher = chacha20poly1305::ChaCha20Poly1305::new(key.into());
    let ct = cipher
        .encrypt(
            nonce.into(),
            Payload {
                msg: plaintext,
                aad: &ad,
            },
        )
        .expect("encrypt");
    let mut out = nonce.to_vec();
    out.extend_from_slice(&ct);
    out
}

/// Why a push was not shown with its content. On any of these the phone
/// shows only the generic text, with no actions and no link.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PushError {
    /// Not base64url, too short or too long, or not the plaintext's shape.
    #[error("malformed")]
    Malformed,
    /// The key, the host, the pid or the bytes don't match.
    #[error("authentication")]
    Authentication,
    /// `ts` is more than an hour from now.
    #[error("stale")]
    Stale,
    /// `seq` isn't above the last one this phone showed for the pairing.
    #[error("replayed")]
    Replayed,
}

/// Decrypt raw `ct` bytes.
pub fn push_decrypt(
    key: &[u8; 32],
    host_id: &str,
    pid: &str,
    raw: &[u8],
) -> Result<Vec<u8>, PushError> {
    if raw.len() < NONCE + TAG || raw.len() > PUSH_CT_MAX {
        return Err(PushError::Malformed);
    }
    let ad = associated_data(host_id, pid);
    let cipher = chacha20poly1305::ChaCha20Poly1305::new(key.into());
    let nonce: &[u8; NONCE] = raw[..NONCE].try_into().expect("12 bytes");
    cipher
        .decrypt(
            nonce.into(),
            Payload {
                msg: &raw[NONCE..],
                aad: &ad,
            },
        )
        .map_err(|_| PushError::Authentication)
}

/// A push's plaintext (§14). Unknown members are ignored; `title`, `body` and
/// the optional strings are what the host wrote, and the phone still treats
/// them as untrusted display text.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PushPlaintext {
    pub v: u32,
    pub seq: u64,
    pub ts: u64,
    pub kind: String,
    #[serde(default)]
    pub chat_id: Option<String>,
    #[serde(default)]
    pub proposal_id: Option<String>,
    #[serde(default)]
    pub workflow_run_id: Option<String>,
    #[serde(default)]
    pub workflow_id: Option<String>,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub sender: Option<String>,
    #[serde(default)]
    pub preview: Option<bool>,
    #[serde(default)]
    pub deadline_ms: Option<i64>,
    #[serde(default)]
    pub workspace_id: Option<String>,
    #[serde(default)]
    pub rid: Option<String>,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub request_kind: Option<String>,
}

/// Open a push as the phone does: decode `ct` (base64url), decrypt it for
/// `(host_id, pid)`, read the plaintext (`v` must be 1), and accept it only
/// if `|ts − now| ≤ 3600` and `seq > last_seq`. On success the caller stores
/// the returned plaintext's `seq` as the new high-water mark before showing
/// anything.
pub fn push_open(
    key: &[u8; 32],
    host_id: &str,
    pid: &str,
    ct_b64u: &str,
    now: u64,
    last_seq: Option<u64>,
) -> Result<PushPlaintext, PushError> {
    if ct_b64u.len() > PUSH_CT_MAX.div_ceil(3) * 4 {
        return Err(PushError::Malformed);
    }
    let raw = super::b64u_decode(ct_b64u).map_err(|_| PushError::Malformed)?;
    let plain = push_decrypt(key, host_id, pid, &raw)?;
    let p: PushPlaintext = serde_json::from_slice(&plain).map_err(|_| PushError::Malformed)?;
    if p.v != 1 {
        return Err(PushError::Malformed);
    }
    if p.ts.abs_diff(now) > MAX_AGE_SECS {
        return Err(PushError::Stale);
    }
    if last_seq.is_some_and(|last| p.seq <= last) {
        return Err(PushError::Replayed);
    }
    Ok(p)
}

/// `b64u(HMAC-SHA256(push_key, chatId)[0..12])`: a collapse id the relay
/// can't link to a chat.
pub fn push_collapse(key: &[u8; 32], chat_id: &str) -> String {
    use hmac::Mac;
    let mut mac =
        <hmac::Hmac<sha2::Sha256> as hmac::KeyInit>::new_from_slice(key).expect("any key length");
    mac.update(chat_id.as_bytes());
    b64u(&mac.finalize().into_bytes()[..12])
}
