//! The ML-KEM key a box join request or a computer link request carries,
//! bound to the device that sends it (`docs/design/hybrid-key-seal.md` 2.4).
//!
//! The key travels outside the fingerprint and the request's own signature,
//! so older desktops still read and verify those requests. Unbound, someone
//! in the path could swap in an ML-KEM key of their own, record the hybrid
//! seal, and open it once X25519 falls. So the device signs the key with its
//! Ed25519 device key (the one the fingerprint and request already trust):
//! forging that takes breaking Ed25519 today, not after the fact.
//!
//! Stripping the key is still possible (the approver then seals X25519-only,
//! as for an older build); a workspace that requires quantum-safe key
//! delivery refuses such requests (phase 4).

use ligus_core::crypto::{verify, SigningKeypair};
use uuid::Uuid;

const TAG: &[u8] = b"ligus-mlkem-binding-v1\0";

fn preimage(device_id: Uuid, ka_public: &[u8], mlkem_public: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(TAG.len() + 16 + 8 + ka_public.len() + mlkem_public.len());
    out.extend_from_slice(TAG);
    out.extend_from_slice(device_id.as_bytes());
    out.extend_from_slice(&(ka_public.len() as u32).to_le_bytes());
    out.extend_from_slice(ka_public);
    out.extend_from_slice(&(mlkem_public.len() as u32).to_le_bytes());
    out.extend_from_slice(mlkem_public);
    out
}

/// The device's signature binding `mlkem_public` to it and its X25519 key.
pub fn sign(device: &SigningKeypair, device_id: Uuid, ka_public: &[u8], mlkem_public: &[u8]) -> Vec<u8> {
    device.sign(&preimage(device_id, ka_public, mlkem_public)).to_vec()
}

/// Whether a request's optional ML-KEM key and its binding are acceptable:
/// both absent, or a valid ML-KEM-768 key signed by `device_public_key` for
/// this device and X25519 key.
pub fn check(
    device_public_key: &[u8],
    device_id: Uuid,
    ka_public: &[u8],
    mlkem_public: Option<&[u8]>,
    signature: Option<&[u8]>,
) -> bool {
    match (mlkem_public, signature) {
        (None, None) => true,
        (Some(m), Some(sig)) => {
            ligus_core::e2ee::mlkem_public_key_valid(m)
                && sig.len() == 64
                && verify(device_public_key, &preimage(device_id, ka_public, m), sig).is_ok()
        }
        _ => false,
    }
}

/// Log when a device that offers an ML-KEM key gets an X25519-only seal
/// back: the approver runs an older build, or someone removed the key from
/// the request on the way. The code still opens (it is the device's own), but
/// its workspace key went out without quantum protection; an Admin may want
/// to rotate the workspace key once every device is updated.
pub fn note_if_downgraded(ka: &ligus_core::KeyAgreementKeypair, blob: &ligus_core::SealedBlob, what: &str) {
    if ka.mlkem_public_key_bytes().is_some() && !blob.is_hybrid() {
        tracing::warn!(
            "this {what} was sealed without quantum protection although this device offered a quantum-safe key: \
             the approver runs an older Ligus, or the request was altered on the way"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A wire id: pinned so a product rename can't change it.
    #[test]
    fn the_binding_context_is_frozen() {
        assert_eq!(TAG, b"ligus-mlkem-binding-v1\0");
    }

    #[test]
    fn a_binding_names_the_device_and_its_x25519_key() {
        let d = SigningKeypair::generate().unwrap();
        let id = Uuid::new_v4();
        let ka = ligus_core::KeyAgreementKeypair::generate().unwrap();
        let m = ka.mlkem_public_key_bytes().unwrap();
        let sig = sign(&d, id, &ka.public_key_bytes(), &m);
        let pk = d.public_key_bytes();
        assert!(check(&pk, id, &ka.public_key_bytes(), Some(&m), Some(&sig)));
        assert!(!check(&pk, Uuid::new_v4(), &ka.public_key_bytes(), Some(&m), Some(&sig)), "another device");
        assert!(!check(&pk, id, &[9; 32], Some(&m), Some(&sig)), "another X25519 key");
        assert!(!check(&pk, id, &ka.public_key_bytes(), Some(&m), Some(&sig[..63])), "short signature");
        assert!(check(&pk, id, &ka.public_key_bytes(), None, None), "neither: an older request");
    }
}
