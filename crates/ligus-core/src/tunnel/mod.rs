//! The wire of `hive-tunnel/1` (`docs/relay-tunnel.md`) that both ends share:
//! the encodings and derivations of §2, the pairing secret of §4, the `hpc1`
//! credential of §5, the Noise construction of §7, the mux frames of §8 and
//! the push encryption of §14.
//!
//! The host (`ligus serve`, in `ligus-cli`) and the phone apps (through
//! `ligus-mobile`) use this one copy, so a byte the host writes is read by
//! the same code on the phone. Nothing here does I/O.

use base64::Engine as _;
use sha2::{Digest, Sha256};

pub mod cred;
pub mod frame;
pub mod noise;
pub mod pairing;
pub mod push;

/// The protocol label used in every `ctx` string and as the HKDF salt.
/// FROZEN (crypto domain separation + wire protocol): a legacy identifier from
/// the project's former name that must never be renamed with the product.
pub const LABEL: &str = "hive-tunnel/1";
/// The WebSocket subprotocol every tunnel endpoint requires. FROZEN wire
/// identifier (paired phones and relays negotiate it); never rename.
pub const SUBPROTOCOL: &str = "hive-tunnel.1";
/// Allowed clock skew wherever a time is compared (§2).
pub const SKEW_SECS: u64 = 300;

/// A value on the wire that isn't well-formed base64url (§2).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum B64Error {
    #[error("base64url must not be padded")]
    Padded,
    #[error("bad base64url")]
    Alphabet,
    #[error("expected {expected} bytes, got {got}")]
    Length { expected: usize, got: usize },
}

/// base64url without padding.
pub fn b64u(x: impl AsRef<[u8]>) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(x)
}

/// Strict base64url decode: no padding, no non-alphabet characters, and no
/// non-canonical trailing bits.
pub fn b64u_decode(s: &str) -> Result<Vec<u8>, B64Error> {
    if s.contains('=') {
        return Err(B64Error::Padded);
    }
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .map_err(|_| B64Error::Alphabet)
}

/// Decode a base64url value that must be exactly `N` bytes.
pub fn b64u_fixed<const N: usize>(s: &str) -> Result<[u8; N], B64Error> {
    let v = b64u_decode(s)?;
    let got = v.len();
    v.try_into()
        .map_err(|_| B64Error::Length { expected: N, got })
}

/// `ctx(label, p1, p2, …)` = `"hive-tunnel/1 " + label ‖ 0x00 ‖ p1 ‖ p2 ‖ …`.
pub fn ctx(label: &str, parts: &[&[u8]]) -> Vec<u8> {
    let mut out = format!("{LABEL} {label}").into_bytes();
    out.push(0);
    for p in parts {
        out.extend_from_slice(p);
    }
    out
}

/// HKDF-SHA256 with salt `"hive-tunnel/1"`.
pub fn hkdf(ikm: &[u8], info: &str, n: usize) -> Vec<u8> {
    let mut out = vec![0u8; n];
    hkdf::Hkdf::<Sha256>::new(Some(LABEL.as_bytes()), ikm)
        .expand(info.as_bytes(), &mut out)
        .expect("HKDF output length is small");
    out
}

/// [`hkdf`] into a fixed-size array.
pub fn hkdf_fixed<const N: usize>(ikm: &[u8], info: &str) -> [u8; N] {
    hkdf(ikm, info, N).try_into().expect("hkdf returns N bytes")
}

pub fn sha256(x: &[u8]) -> [u8; 32] {
    Sha256::digest(x).into()
}

/// `b64u(SHA256(ctx("host-id", host_sign_pub))[0..16])` (§3).
pub fn host_id_for(sign_pub: &[u8; 32]) -> String {
    b64u(&sha256(&ctx("host-id", &[sign_pub]))[..16])
}

/// Whether `s` is a well-formed `host_id` or `pid`: 22 base64url characters
/// that decode to 16 bytes.
pub fn is_id22(s: &str) -> bool {
    s.len() == 22 && b64u_fixed::<16>(s).is_ok()
}

/// X25519 public key for a raw private key (clamped inside X25519).
pub fn x25519_pub(private: &[u8; 32]) -> [u8; 32] {
    x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(*private)).to_bytes()
}

/// The message a phone's auth key signs for the relay (§6.4.1):
/// `ctx("phone-auth", host_id, nonce)`.
pub fn phone_auth_input(host_id: &str, nonce: &[u8; 32]) -> Vec<u8> {
    ctx("phone-auth", &[host_id.as_bytes(), nonce])
}

/// The message a phone's workspace device key signs to bind a pairing (§7.2,
/// E3a): `ctx("device-bind", host_id, phone_static)`.
pub fn device_bind_input(host_id: &str, phone_static: &[u8; 32]) -> Vec<u8> {
    ctx("device-bind", &[host_id.as_bytes(), phone_static])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decoding_is_strict() {
        assert_eq!(b64u_decode("AA=="), Err(B64Error::Padded));
        assert_eq!(b64u_decode("A+"), Err(B64Error::Alphabet));
        // A trailing character with bits set past the last byte is refused.
        assert_eq!(b64u_decode("AB"), Err(B64Error::Alphabet));
        assert_eq!(b64u_decode("AA").unwrap(), vec![0]);
        assert_eq!(
            b64u_fixed::<2>("AA"),
            Err(B64Error::Length {
                expected: 2,
                got: 1
            })
        );
    }

    #[test]
    fn ids_are_22_chars_of_16_bytes() {
        assert!(is_id22("2LGZFj2lCKlo49_pwPzGjw"));
        assert!(!is_id22("2LGZFj2lCKlo49_pwPzGj"));
        assert!(!is_id22("2LGZFj2lCKlo49_pwPzGj="));
        assert!(!is_id22("2LGZFj2lCKlo49_pwPzGj+"));
    }
}
