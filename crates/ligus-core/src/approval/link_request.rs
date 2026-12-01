//! A computer's link request (`liguslink1:`): what a new computer (the `lt`
//! terminal app, the `ligus` CLI) prints to be linked as one of a person's
//! own devices. Read here by every approver, including a phone; the grant
//! and the computer's own state are in `ligus-runtime`'s `computer_link`.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::crypto::{device_id_for, verify, SigAlg, SigningKeypair};

/// Prefix of a link request.
pub const REQUEST_PREFIX: &str = "liguslink1:";
/// Prefix of a grant.
pub const GRANT_PREFIX: &str = "ligusgrant1:";
// Signature contexts (new, never renamed). Pinned in ligus-runtime's
// computer_link tests.
#[doc(hidden)]
pub const REQUEST_TAG: &[u8] = b"ligus-link-request-v1\0";
#[doc(hidden)]
pub const PREVIOUS_TAG: &[u8] = b"ligus-link-previous-v1\0";
/// The code format version both codes carry.
pub const VERSION: u32 = 1;
/// How long a request may be approved after it was made.
pub const REQUEST_TTL_MS: i64 = 15 * 60 * 1000;
/// How long a grant may be redeemed after it was issued.
pub const GRANT_TTL_MS: i64 = 30 * 60 * 1000;
/// How far ahead of this device's clock a request's time may be.
pub const CLOCK_SKEW_MS: i64 = 5 * 60 * 1000;
/// The longest code read (a pasted or file one).
pub const MAX_CODE_LEN: usize = 64 * 1024;
/// Why a code or a link was refused. The text is what a person reads.
#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum LinkError {
    #[error("not a Ligus link request (expected {REQUEST_PREFIX}...)")]
    NotARequest,
    #[error("not a Ligus device grant (expected {GRANT_PREFIX}...)")]
    NotAGrant,
    #[error("the code is damaged or incomplete")]
    Malformed,
    #[error("code version {0} isn't supported here; update Ligus")]
    Version(u32),
    #[error("the request's signature doesn't match its device key")]
    BadSignature,
    #[error("the request's device id isn't the one its key derives")]
    WrongDeviceId,
    #[error("this request is too old (over 15 minutes): make a new one on the computer")]
    RequestExpired,
    #[error("this request is dated in the future: check the computer's clock")]
    RequestFromTheFuture,
    #[error("this grant was sealed to another computer")]
    NotForThisDevice,
    #[error("the grant's signature doesn't verify: it was changed or isn't from a Ligus desktop")]
    BadGrantSignature,
    #[error("this grant expired: on your desktop, add the computer again for a new one")]
    GrantExpired,
    #[error("this grant doesn't answer a request made on this computer (or it was used already): make a new request")]
    NotPending,
    #[error("{0}")]
    Refused(String),
}

/// A request's optional proof that the computer was already a member here
/// under another identity: a signature by **that member's account key** over
/// the request. The desktop only shows it ("this computer was …"); it
/// changes no rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreviousMember {
    pub account_id: Uuid,
    #[serde(with = "b64")]
    pub signature: Vec<u8>,
}

/// What a computer asks to be linked as: its keys, a label, the time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LinkRequest {
    pub v: u32,
    pub device_id: Uuid,
    /// Ed25519 device key (32 bytes).
    #[serde(with = "b64")]
    pub device_public_key: Vec<u8>,
    /// X25519 key-agreement key (32 bytes): the grant is sealed to it.
    #[serde(with = "b64")]
    pub ka_public: Vec<u8>,
    #[serde(default)]
    pub label: String,
    /// Unix ms.
    pub created_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<PreviousMember>,
    /// Ed25519 by the device key over [`LinkRequest::preimage`].
    #[serde(with = "b64")]
    pub signature: Vec<u8>,
}

fn previous_preimage(device_id: Uuid, key: &[u8], ka: &[u8], created_at: i64) -> Vec<u8> {
    let mut out = Vec::with_capacity(PREVIOUS_TAG.len() + 16 + 64 + 8);
    out.extend_from_slice(PREVIOUS_TAG);
    out.extend_from_slice(device_id.as_bytes());
    out.extend_from_slice(key);
    out.extend_from_slice(ka);
    out.extend_from_slice(&created_at.to_le_bytes());
    out
}

fn put(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(bytes);
}

impl LinkRequest {
    /// A request for the device whose key is `device`, sealed-to key
    /// `ka_public`, made at `created_at` (unix ms). With `previous`, the
    /// request also carries that account's proof (see [`PreviousMember`]).
    pub fn new(
        device: &SigningKeypair,
        ka_public: &[u8; 32],
        label: &str,
        created_at: i64,
        previous: Option<(Uuid, &SigningKeypair)>,
    ) -> Self {
        let key = device.public_key_bytes();
        let device_id = device_id_for(SigAlg::Ed25519, &key);
        let previous = previous.map(|(account_id, account)| PreviousMember {
            account_id,
            signature: account.sign(&previous_preimage(device_id, &key, ka_public, created_at)).to_vec(),
        });
        let mut r = Self {
            v: VERSION,
            device_id,
            device_public_key: key.to_vec(),
            ka_public: ka_public.to_vec(),
            label: crate::phone_enroll::clamp_label(label),
            created_at,
            previous,
            signature: Vec::new(),
        };
        r.signature = device.sign(&r.preimage()).to_vec();
        r
    }

    /// What the device key signs: the tag, the version, every field but the
    /// signature.
    pub fn preimage(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(REQUEST_TAG);
        out.extend_from_slice(&self.v.to_le_bytes());
        out.extend_from_slice(self.device_id.as_bytes());
        put(&mut out, &self.device_public_key);
        put(&mut out, &self.ka_public);
        out.extend_from_slice(&self.created_at.to_le_bytes());
        put(&mut out, self.label.as_bytes());
        match &self.previous {
            None => out.push(0),
            Some(p) => {
                out.push(1);
                out.extend_from_slice(p.account_id.as_bytes());
                put(&mut out, &p.signature);
            }
        }
        out
    }

    /// The `liguslink1:` code.
    pub fn encode(&self) -> String {
        let json = serde_json::to_vec(self).expect("serialize a link request");
        format!("{REQUEST_PREFIX}{}", URL_SAFE_NO_PAD.encode(json))
    }

    /// Parse and verify a code (whitespace from a terminal copy is ignored):
    /// the version, the keys' lengths, the device id the key derives, a label
    /// that is its own clamp, and the device key's signature.
    pub fn decode(code: &str) -> Result<Self, LinkError> {
        let compact: String = code.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.len() > MAX_CODE_LEN {
            return Err(LinkError::Malformed);
        }
        let body = compact.strip_prefix(REQUEST_PREFIX).ok_or(LinkError::NotARequest)?;
        let bytes = URL_SAFE_NO_PAD.decode(body.as_bytes()).map_err(|_| LinkError::Malformed)?;
        let r: Self = serde_json::from_slice(&bytes).map_err(|_| LinkError::Malformed)?;
        if r.v != VERSION {
            return Err(LinkError::Version(r.v));
        }
        if r.device_public_key.len() != 32 || r.ka_public.len() != 32 || r.signature.len() != 64 {
            return Err(LinkError::Malformed);
        }
        if r.label != crate::phone_enroll::clamp_label(&r.label) {
            return Err(LinkError::Malformed);
        }
        if r.previous.as_ref().is_some_and(|p| p.signature.len() != 64) {
            return Err(LinkError::Malformed);
        }
        verify(&r.device_public_key, &r.preimage(), &r.signature).map_err(|_| LinkError::BadSignature)?;
        if r.device_id != device_id_for(SigAlg::Ed25519, &r.device_public_key) {
            return Err(LinkError::WrongDeviceId);
        }
        Ok(r)
    }

    /// The device fingerprint both screens show (`XXXX-XXXX-XXXX-XXXX-XXXX`),
    /// the one My devices shows for the computer afterwards.
    pub fn fingerprint(&self) -> String {
        crate::phone_enroll::fingerprint(&self.device_public_key)
    }

    /// The request's identity: SHA-256 over what its key signed and the
    /// signature. A grant names it.
    pub fn digest(&self) -> String {
        let mut h = Sha256::new();
        h.update(self.preimage());
        h.update(&self.signature);
        hex(&h.finalize())
    }

    /// Refuse a request older than [`REQUEST_TTL_MS`] or dated more than
    /// [`CLOCK_SKEW_MS`] ahead of `now_ms`.
    pub fn check_fresh(&self, now_ms: i64) -> Result<(), LinkError> {
        if self.created_at > now_ms.saturating_add(CLOCK_SKEW_MS) {
            return Err(LinkError::RequestFromTheFuture);
        }
        if now_ms.saturating_sub(self.created_at) > REQUEST_TTL_MS {
            return Err(LinkError::RequestExpired);
        }
        Ok(())
    }

    /// Whether the request's [`PreviousMember`] proof verifies under
    /// `account_key` (that account's registered signing key).
    pub fn previous_verifies(&self, account_key: &[u8]) -> bool {
        self.previous.as_ref().is_some_and(|p| {
            verify(account_key, &previous_preimage(self.device_id, &self.device_public_key, &self.ka_public, self.created_at), &p.signature)
                .is_ok()
        })
    }
}


fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

mod b64 {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(b: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&URL_SAFE_NO_PAD.encode(b))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let t = String::deserialize(d)?;
        URL_SAFE_NO_PAD.decode(t.as_bytes()).map_err(serde::de::Error::custom)
    }
}
