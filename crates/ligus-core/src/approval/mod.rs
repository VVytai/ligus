//! Code-match approval's messages (`docs/design/code-match-approval.md`;
//! bytes in `docs/design/code-match-wire.md`): the signed envelopes and
//! their bodies, the requests they carry (a box's join request, a
//! computer's link request, a phone's code, a passkey hand-off), and the
//! approver's steps that need no network. Every approver reads them here:
//! the desktop and the CLI through `ligus-runtime`'s `approval_mailbox`
//! (which adds the relay mailbox and the sessions), the phones through
//! `ligus-mobile`.
//!
//! Pure functions over the code itself (the code, the keys, the
//! preimages) are in [`crate::match_code`].

pub mod approver;
pub mod envelope;
pub mod link_request;
pub mod presence_ask;

/// A code both screens show, with when it stops being valid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchCode {
    /// The 40-bit value.
    pub code40: u64,
    /// `K7Q4 M9X2`.
    pub shown: String,
    /// `K7Q4M9X2` (what `--code` takes).
    pub compact: String,
    /// What a screen reader reads (`K, 7, Q, 4. M, 9, X, 2.`).
    pub spelled: String,
    /// Unix ms after which neither side shows or accepts it.
    pub expires_at: i64,
}

impl MatchCode {
    #[doc(hidden)]
    pub fn new(code40: u64, expires_at: i64) -> Self {
        use crate::match_code as mc;
        Self { code40, shown: mc::encode(code40), compact: mc::encode_compact(code40), spelled: mc::spell(code40), expires_at }
    }

    /// Whether the code has expired at `now_ms`.
    pub fn expired(&self, now_ms: i64) -> bool {
        now_ms > self.expires_at
    }

    /// Whether `typed` (a person's input: case, spaces, I/L/O are lenient)
    /// is this code.
    pub fn matches_typed(&self, typed: &str) -> bool {
        crate::match_code::decode(typed) == Some(self.code40)
    }
}

#[doc(hidden)]
pub fn rand_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("OS randomness");
    b
}

#[doc(hidden)]
pub mod b64 {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;

    pub fn enc(b: &[u8]) -> String {
        URL_SAFE_NO_PAD.encode(b)
    }

    pub fn dec(s: &str) -> Option<Vec<u8>> {
        URL_SAFE_NO_PAD.decode(s.as_bytes()).ok()
    }

    /// Exactly `N` bytes of base64url.
    pub fn fixed<const N: usize>(s: &str) -> Option<[u8; N]> {
        dec(s)?.try_into().ok()
    }
}

/// Exactly `N` bytes of lower-case hex.
#[doc(hidden)]
pub fn hex_fixed<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != 2 * N || s.bytes().any(|c| c.is_ascii_uppercase()) {
        return None;
    }
    crate::match_code::unhex(s)?.try_into().ok()
}
