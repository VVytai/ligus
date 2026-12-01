//! "Add this phone": certifying a phone's P-256 Secure Enclave key as one of
//! its person's devices.
//!
//! 1. The phone shows its **phone code** (`ligusphone1:…`, as text to copy
//!    and as a QR code): its workspace device id, its P-256 public key (65
//!    bytes, SEC1 uncompressed), a label, and a P-256 signature by that key
//!    over all of it (proof of possession: a code can't name a key its
//!    sender doesn't hold), plus the key's fingerprint on screen.
//! 2. On the person's desktop (or `ligus phones certify` on a CLI identity of
//!    theirs), the code is pasted or scanned, the fingerprint is compared
//!    with the phone's screen, and the person confirms with their passkey
//!    (the presence the rules require for every phone enrollment).
//! 3. The desktop appends `DeviceCertificateAdded` with a P-256 certificate
//!    (`ligus_runtime::ChatService::certify_phone`): the phone tier, capped by its
//!    person's role. The phone's box sees it after its next pull, and the
//!    phone can then pair with the box (an uncertified phone's pairing is
//!    refused with `device_not_certified`, see `docs/relay-tunnel.md`).
//!
//! The device id is never chosen: it is the one the phone's key derives
//! ([`crate::crypto::device_id_for`] over `p256` and the 65-byte SEC1
//! uncompressed key), and a code naming any other id is refused on decode
//! ([`check_device_id`]), before anything is shown or certified.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use uuid::Uuid;

/// Prefix of a phone code.
pub const CODE_PREFIX: &str = "ligusphone1:";
/// Longest label carried in a code, in bytes.
pub const MAX_LABEL: usize = 64;
/// Length of a P-256 public key (SEC1 uncompressed).
pub const P256_KEY_LEN: usize = 65;
/// device(16) ‖ key(65) ‖ sig(64).
const FIXED: usize = 16 + P256_KEY_LEN + 64;
// FROZEN signature context (new in 0.1, never renamed): every phone code is
// signed over it. Pinned in the tests below and in the iOS signer.
const PREIMAGE_TAG: &[u8] = b"ligus-phone-code-v1\0";

#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum PhoneCodeError {
    #[error("not a Ligus phone code (expected {CODE_PREFIX}...)")]
    NotACode,
    #[error("the phone code is damaged or incomplete")]
    Malformed,
    #[error("the phone code's key isn't a P-256 public key")]
    BadKey,
    #[error("the phone code's signature doesn't match its key")]
    BadSignature,
    #[error("the phone's device id doesn't belong to its key: {0}")]
    DeviceIdMismatch(String),
}

/// What a phone asks to be certified as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhoneCode {
    pub device_id: Uuid,
    /// 65-byte SEC1 uncompressed P-256 public key.
    pub public_key: Vec<u8>,
    pub label: String,
    /// ECDSA P-256 over [`preimage`], 64 bytes `r ‖ s`, low S.
    pub signature: [u8; 64],
}

/// Characters a label never carries: controls, and the bidi overrides,
/// isolates and marks and invisible format characters that can reorder or
/// hide what a person reads next to the fingerprint (on the desktop's sheet,
/// in a terminal).
pub fn hidden_or_reordering(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00AD}' | '\u{061C}' | '\u{180E}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{206F}' | '\u{FEFF}' | '\u{FFF9}'..='\u{FFFB}'
        )
}

/// The label a code carries: hidden and reordering characters dropped,
/// trimmed, cut to [`MAX_LABEL`] bytes on a character boundary. Idempotent.
pub fn clamp_label(label: &str) -> String {
    // Drop what a label never carries first, then trim, so what is left is
    // already trimmed (a dropped character can't leave a space at an end);
    // trim again after the cut. Idempotent: a code's label is refused unless
    // it is its own clamp.
    let kept: String = label
        .chars()
        .filter(|c| !hidden_or_reordering(*c))
        .collect();
    let mut out = String::new();
    for c in kept.trim().chars() {
        if out.len() + c.len_utf8() > MAX_LABEL {
            break;
        }
        out.push(c);
    }
    out.trim_end().to_string()
}

/// What the phone signs: `"ligus-phone-code-v1\0" ‖ device_id(16) ‖ key(65)
/// ‖ label (UTF-8)`.
pub fn preimage(device_id: Uuid, public_key: &[u8], label: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(PREIMAGE_TAG.len() + 16 + public_key.len() + label.len());
    out.extend_from_slice(PREIMAGE_TAG);
    out.extend_from_slice(device_id.as_bytes());
    out.extend_from_slice(public_key);
    out.extend_from_slice(label.as_bytes());
    out
}

/// The derived-id rule: a phone's device id is the one its P-256 key
/// derives (`crate::crypto::device_id_for(SigAlg::P256, key)`, over the
/// 65-byte SEC1 uncompressed point, `0x04 ‖ X ‖ Y`). Any other id (chosen,
/// another device's, the Ed25519 derivation of the same bytes, the id of the
/// compressed form) is refused: a certificate for it would never verify.
pub fn check_device_id(device_id: Uuid, public_key: &[u8]) -> Result<(), String> {
    if public_key.len() != P256_KEY_LEN || public_key[0] != 0x04 {
        return Err("a phone's key is a 65-byte uncompressed P-256 point".into());
    }
    let derived = crate::crypto::device_id_for(crate::crypto::SigAlg::P256, public_key);
    if device_id != derived {
        return Err(format!(
            "{device_id} isn't the id its key derives ({derived})"
        ));
    }
    Ok(())
}

impl PhoneCode {
    /// Build a code, signing [`preimage`] with `sign` (ECDSA P-256 by the
    /// key `public_key` names, 64 bytes low S): the reference for the iOS
    /// app's Secure Enclave signer.
    pub fn new_signed(
        device_id: Uuid,
        public_key: Vec<u8>,
        label: &str,
        sign: impl FnOnce(&[u8]) -> [u8; 64],
    ) -> Self {
        let label = clamp_label(label);
        let signature = sign(&preimage(device_id, &public_key, &label));
        Self {
            device_id,
            public_key,
            label,
            signature,
        }
    }

    /// A test phone's code.
    #[doc(hidden)]
    pub fn new(device_id: Uuid, key: &crate::testkit::Phone, label: &str) -> Self {
        Self::new_signed(device_id, key.public_key(), label, |m| {
            crate::crypto::sign_p256(&key.key, m)
        })
    }

    /// The `ligusphone1:` code: base64url (no padding) of device(16) ‖
    /// key(65) ‖ sig(64) ‖ label (UTF-8, at most 64 bytes).
    pub fn encode(&self) -> String {
        format!("{CODE_PREFIX}{}", URL_SAFE_NO_PAD.encode(self.body()))
    }

    /// The code's bytes without the prefix or the base64url: device(16) ‖
    /// key(65) ‖ sig(64) ‖ label. Carried unchanged inside a reverse-QR
    /// request ([`crate::phone_enroll_qr`]).
    pub fn body(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(FIXED + self.label.len());
        b.extend_from_slice(self.device_id.as_bytes());
        b.extend_from_slice(&self.public_key);
        b.extend_from_slice(&self.signature);
        b.extend_from_slice(self.label.as_bytes());
        b
    }

    /// Parse and verify a code: its signature, its label, and the
    /// derived-id rule ([`check_device_id`]). Whitespace and line breaks are
    /// ignored.
    pub fn decode(code: &str) -> Result<Self, PhoneCodeError> {
        let compact: String = code.chars().filter(|c| !c.is_whitespace()).collect();
        let body = compact
            .strip_prefix(CODE_PREFIX)
            .ok_or(PhoneCodeError::NotACode)?;
        let b = URL_SAFE_NO_PAD
            .decode(body.as_bytes())
            .map_err(|_| PhoneCodeError::Malformed)?;
        Self::from_body(&b)
    }

    /// [`Self::decode`] of a code's bytes ([`Self::body`]): every check
    /// `decode` makes (length, label clamp, signature, derived id).
    pub fn from_body(b: &[u8]) -> Result<Self, PhoneCodeError> {
        if b.len() < FIXED || b.len() > FIXED + MAX_LABEL {
            return Err(PhoneCodeError::Malformed);
        }
        let device_id = Uuid::from_slice(&b[..16]).map_err(|_| PhoneCodeError::Malformed)?;
        let public_key = b[16..16 + P256_KEY_LEN].to_vec();
        let signature: [u8; 64] = b[16 + P256_KEY_LEN..FIXED]
            .try_into()
            .map_err(|_| PhoneCodeError::Malformed)?;
        let label = std::str::from_utf8(&b[FIXED..])
            .map_err(|_| PhoneCodeError::Malformed)?
            .to_string();
        if label != clamp_label(&label) {
            return Err(PhoneCodeError::Malformed);
        }
        let c = Self {
            device_id,
            public_key,
            label,
            signature,
        };
        c.verify()?;
        check_device_id(c.device_id, &c.public_key).map_err(PhoneCodeError::DeviceIdMismatch)?;
        Ok(c)
    }

    /// The key is a P-256 key and signed this code.
    pub fn verify(&self) -> Result<(), PhoneCodeError> {
        if self.public_key.len() != P256_KEY_LEN {
            return Err(PhoneCodeError::BadKey);
        }
        crate::crypto::verify_p256(
            &self.public_key,
            &preimage(self.device_id, &self.public_key, &self.label),
            &self.signature,
        )
        .map_err(|e| match e {
            crate::crypto::CryptoError::BadKey => PhoneCodeError::BadKey,
            _ => PhoneCodeError::BadSignature,
        })
    }

    /// `XXXX-XXXX-XXXX-XXXX-XXXX` of the key (the first 10 bytes of
    /// SHA-256 of the 65 key bytes, upper-case hex): what the phone shows and
    /// the person compares.
    pub fn fingerprint(&self) -> String {
        fingerprint(&self.public_key)
    }
}

/// Where a phone stands before certifying it, for the confirmation sheet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PhoneStanding {
    /// Not on this workspace's roster: certify it.
    New,
    /// Already certified for this account with this key: nothing to do.
    AlreadyMine,
    /// The id is certified with another key, or for another account, or as
    /// a desktop or box: refused (a phone code can't take over a device).
    Conflict(String),
    /// Revoked here: the phone needs a new device key and id.
    Revoked,
}

/// How much of SHA-256(key) a device fingerprint shows.
pub const FINGERPRINT_BYTES: usize = 10;

/// `XXXX-XXXX-XXXX-XXXX-XXXX`: the first 10 bytes (80 bits) of
/// SHA-256(key), upper-case hex in five groups of four. A person compares it
/// to decide which key becomes theirs, so a key made to collide with it has
/// to cost about 2^80 work, not the 2^48 a 6-byte one did.
pub fn fingerprint(key: &[u8]) -> String {
    use sha2::Digest as _;
    let d = sha2::Sha256::digest(key);
    let hex: String = d[..FINGERPRINT_BYTES]
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect();
    hex.as_bytes()
        .chunks(4)
        .map(|g| std::str::from_utf8(g).expect("hex is ASCII"))
        .collect::<Vec<_>>()
        .join("-")
}
