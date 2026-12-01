//! The pairing secret of a v2 pairing link (§4) and what it derives.

use super::{b64u, hkdf, hkdf_fixed, sha256};

/// The values derived from a pairing secret `ps` (§4): `eid` and `tag` go to
/// the relay (it stores only `SHA256(tag)`), `psk` keys the enrollment's
/// Noise handshake and never leaves the two ends.
pub struct PairingSecret {
    pub ps: [u8; 32],
    pub eid: String,
    pub tag: [u8; 32],
    pub psk: [u8; 32],
}

impl PairingSecret {
    pub fn from_bytes(ps: [u8; 32]) -> Self {
        let eid = b64u(hkdf(&ps, "enroll-id", 16));
        let tag = hkdf_fixed(&ps, "relay-tag");
        let psk = hkdf_fixed(&ps, "noise-psk");
        Self { ps, eid, tag, psk }
    }

    pub fn generate() -> Self {
        let mut ps = [0u8; 32];
        getrandom::fill(&mut ps).expect("OS randomness");
        Self::from_bytes(ps)
    }

    /// `b64u(SHA256(tag))`, what the host registers with the relay.
    pub fn tag_hash(&self) -> String {
        b64u(sha256(&self.tag))
    }
}

impl Drop for PairingSecret {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        self.ps.zeroize();
        self.psk.zeroize();
    }
}
