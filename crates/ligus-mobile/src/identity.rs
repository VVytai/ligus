//! The phone's workspace device: its id and fingerprint, the conversion of a
//! platform key's DER signature to the wire's `r ‖ s` (low S), the phone
//! code, and the names a phone shows.

use ligus_core::crypto::{device_id_for, verify_p256 as core_verify_p256, SigAlg};
use ligus_core::phone_enroll::{self, PhoneCode as CorePhoneCode};
use zeroize::Zeroizing;

use crate::{uuid_arg, CoreError, CoreResult};

/// The device id a phone's P-256 key derives (`ligus_core::crypto::device_id_for`):
/// lower-case hyphenated UUIDv8. The key must be the 65-byte SEC1
/// uncompressed point (`0x04 ‖ X ‖ Y`), never the compressed form or the
/// SubjectPublicKeyInfo DER.
#[uniffi::export]
pub fn device_id_for_p256(public_key: Vec<u8>) -> CoreResult<String> {
    p256_point(&public_key)?;
    Ok(device_id_for(SigAlg::P256, &public_key).to_string())
}

/// The Ed25519 derivation of the same bytes (desktops and boxes; the phone
/// uses it only to show that the algorithm name matters).
#[uniffi::export]
pub fn device_id_for_ed25519(public_key: Vec<u8>) -> CoreResult<String> {
    if public_key.len() != 32 {
        return Err(CoreError::invalid("Ed25519 public key"));
    }
    Ok(device_id_for(SigAlg::Ed25519, &public_key).to_string())
}

/// `XXXX-XXXX-XXXX-XXXX-XXXX`: the first 10 bytes of SHA-256(key), upper-case
/// hex, what the phone shows and its person compares.
#[uniffi::export]
pub fn fingerprint(public_key: Vec<u8>) -> String {
    phone_enroll::fingerprint(&public_key)
}

/// The 65-byte SEC1 point inside an X.509 SubjectPublicKeyInfo (what the
/// Android Keystore's `PublicKey.getEncoded()` returns for a P-256 key).
/// Only the exact P-256 `id-ecPublicKey` / `prime256v1` header with an
/// uncompressed point is accepted.
#[uniffi::export]
pub fn p256_point_from_spki(spki: Vec<u8>) -> CoreResult<Vec<u8>> {
    // SEQUENCE { SEQUENCE { OID 1.2.840.10045.2.1, OID 1.2.840.10045.3.1.7 }, BIT STRING 0x00 ‖ point }
    const HEADER: [u8; 26] = [
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ];
    let point = spki
        .strip_prefix(&HEADER[..])
        .ok_or_else(|| CoreError::invalid("P-256 SubjectPublicKeyInfo"))?;
    p256_point(point)?;
    Ok(point.to_vec())
}

pub(crate) fn p256_point(public_key: &[u8]) -> CoreResult<p256::ecdsa::VerifyingKey> {
    if public_key.len() != 65 || public_key[0] != 0x04 {
        return Err(CoreError::invalid(
            "P-256 public key (65-byte uncompressed point)",
        ));
    }
    p256::ecdsa::VerifyingKey::from_sec1_bytes(public_key)
        .map_err(|_| CoreError::invalid("P-256 public key (not on the curve)"))
}

/// One DER INTEGER of an ECDSA signature: positive, minimally encoded, at
/// most 32 value bytes once a sign byte is dropped; left-padded to 32.
fn der_uint(b: &[u8]) -> Option<([u8; 32], &[u8])> {
    let (&tag, rest) = b.split_first()?;
    let (&len, rest) = rest.split_first()?;
    let len = len as usize;
    if tag != 0x02 || !(1..=33).contains(&len) || rest.len() < len {
        return None;
    }
    let (v, rest) = rest.split_at(len);
    if v[0] & 0x80 != 0 {
        return None; // negative
    }
    if v.len() > 1 && v[0] == 0 && v[1] & 0x80 == 0 {
        return None; // a leading zero that isn't a sign byte
    }
    let v = if v[0] == 0 && v.len() > 1 { &v[1..] } else { v };
    if v.len() > 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out[32 - v.len()..].copy_from_slice(v);
    Some((out, rest))
}

/// A DER `ECDSA-Sig-Value` (what the Android Keystore's `SHA256withECDSA`
/// returns) as the wire's 64 bytes `r ‖ s` with low S, verified over
/// `message` under `public_key` before it is returned. The DER is parsed
/// strictly: one SEQUENCE of two positive, minimal INTEGERs, nothing
/// trailing. The verification catches a broken conversion or a key mix-up,
/// not a forgery.
#[uniffi::export]
pub fn der_to_raw_low_s(
    der: Vec<u8>,
    public_key: Vec<u8>,
    message: Vec<u8>,
) -> CoreResult<Vec<u8>> {
    let bad = || CoreError::invalid("DER ECDSA signature");
    if der.len() < 8 || der.len() > 72 || der[0] != 0x30 || der[1] as usize != der.len() - 2 {
        return Err(bad());
    }
    let (r, rest) = der_uint(&der[2..]).ok_or_else(bad)?;
    let (s, rest) = der_uint(rest).ok_or_else(bad)?;
    if !rest.is_empty() {
        return Err(bad());
    }
    let mut raw = [0u8; 64];
    raw[..32].copy_from_slice(&r);
    raw[32..].copy_from_slice(&s);
    // Range check (1 ≤ r, s < n), then S into the low half.
    let sig = p256::ecdsa::Signature::from_slice(&raw).map_err(|_| bad())?;
    let low = sig.normalize_s();
    let out: Vec<u8> = low.to_bytes().to_vec();
    core_verify_p256(&public_key, &message, &out)
        .map_err(|_| CoreError::refused("the signature doesn't verify under this phone's key"))?;
    Ok(out)
}

/// Whether `signature` (64 bytes `r ‖ s`, low S) is `public_key`'s
/// ECDSA-SHA256 signature over `message`.
#[uniffi::export]
pub fn verify_p256(public_key: Vec<u8>, message: Vec<u8>, signature: Vec<u8>) -> bool {
    core_verify_p256(&public_key, &message, &signature).is_ok()
}

/// A phone code (`ligusphone1:…`), read and verified.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PhoneCode {
    pub device_id: String,
    /// 65-byte SEC1 uncompressed P-256 key.
    pub public_key: Vec<u8>,
    pub label: String,
    /// 64 bytes `r ‖ s`, low S, over [`phone_code_preimage`].
    pub signature: Vec<u8>,
    pub fingerprint: String,
}

impl From<CorePhoneCode> for PhoneCode {
    fn from(c: CorePhoneCode) -> Self {
        let fingerprint = c.fingerprint();
        PhoneCode {
            device_id: c.device_id.to_string(),
            public_key: c.public_key,
            label: c.label,
            signature: c.signature.to_vec(),
            fingerprint,
        }
    }
}

/// The label a phone code carries: hidden and reordering characters dropped,
/// trimmed, cut to 64 bytes on a character boundary. A code is refused unless
/// its label is its own clamp, so the phone signs only clamped labels.
#[uniffi::export]
pub fn clamp_label(label: String) -> String {
    phone_enroll::clamp_label(&label)
}

/// What the phone signs for its code: `"ligus-phone-code-v1\0" ‖ device_id(16)
/// ‖ key(65) ‖ label`. The label is clamped first; `device_id` must be the
/// one the key derives.
#[uniffi::export]
pub fn phone_code_preimage(
    device_id: String,
    public_key: Vec<u8>,
    label: String,
) -> CoreResult<Vec<u8>> {
    let id = uuid_arg("device id", &device_id)?;
    phone_enroll::check_device_id(id, &public_key).map_err(CoreError::refused)?;
    Ok(phone_enroll::preimage(
        id,
        &public_key,
        &phone_enroll::clamp_label(&label),
    ))
}

/// The `ligusphone1:` text of a code signed with `signature` (64 bytes low S
/// over [`phone_code_preimage`] of the same arguments). The result is decoded
/// again before it is returned, so a code this returns is one the desktop
/// accepts.
#[uniffi::export]
pub fn phone_code_encode(
    device_id: String,
    public_key: Vec<u8>,
    label: String,
    signature: Vec<u8>,
) -> CoreResult<String> {
    let id = uuid_arg("device id", &device_id)?;
    let signature: [u8; 64] = crate::fixed("signature", &signature)?;
    let code = CorePhoneCode {
        device_id: id,
        public_key,
        label: phone_enroll::clamp_label(&label),
        signature,
    };
    let text = code.encode();
    CorePhoneCode::decode(&text).map_err(|e| CoreError::refused(e.to_string()))?;
    Ok(text)
}

/// Read and verify a phone code (whitespace and line breaks ignored).
#[uniffi::export]
pub fn phone_code_decode(text: String) -> CoreResult<PhoneCode> {
    CorePhoneCode::decode(&text)
        .map(Into::into)
        .map_err(|e| CoreError::refused(e.to_string()))
}

/// The phone's enrollment statement (signed once, with its device key):
/// `ligus_core::crypto::phone_consent_preimage(workspace, account, device)`.
#[uniffi::export]
pub fn phone_consent_preimage(
    workspace_id: String,
    account_id: String,
    device_id: String,
) -> CoreResult<Vec<u8>> {
    Ok(ligus_core::crypto::phone_consent_preimage(
        uuid_arg("workspace id", &workspace_id)?,
        uuid_arg("account id", &account_id)?,
        uuid_arg("device id", &device_id)?,
    ))
}

/// A display name as every Ligus client shows it: control, bidi and
/// invisible characters removed (`ligus_proto::names`).
#[uniffi::export]
pub fn clean_display_name(name: String) -> String {
    ligus_proto::names::clean_display_name(&name)
}

/// The look-alike skeleton of a name (two names with one skeleton look the
/// same to a person).
#[uniffi::export]
pub fn name_skeleton(name: String) -> String {
    ligus_proto::names::name_skeleton(&name)
}

/// Wipe a secret the caller handed over once it's used.
pub(crate) fn secret(b: Vec<u8>) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(b)
}
