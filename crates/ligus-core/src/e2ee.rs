//! End-to-end encryption for the workspace key — the sealing half of the crypto
//! story (the signing half is in `crypto`).
//!
//! Each device has an X25519 **key-agreement** keypair (distinct from its
//! Ed25519 signing key). The symmetric workspace key is sealed *per device*
//! using an HPKE-base-style scheme: ephemeral X25519 → ECDH → HKDF-SHA256 →
//! ChaCha20-Poly1305. The relay only ever forwards ciphertext; only a holder of
//! a recipient device's secret can open the seal. Key **rotation** issues a new
//! version sealed only for the still-trusted devices, so a removed device — even
//! with old blobs — cannot read anything sealed after its removal.

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::crypto::CryptoError;

// FROZEN cryptographic constant. Do NOT rename with the product (Ligus -> Ligus):
// changing the HKDF info breaks every sealed workspace key already on disk or on
// a relay. Pinned by `crypto_constants_are_frozen` below.
const HKDF_INFO: &[u8] = b"hive-workspace-key-seal-v1";
// FROZEN: the Argon2id salt for passphrase-derived workspace keys. Changing it
// re-derives every passphrase workspace key, so every existing encrypted
// workspace becomes unreadable. Never rename it with the product.
const ARGON2_SALT: &[u8] = b"hive-workspace-key-argon2id";

// FROZEN, the hybrid seal (docs/design/hybrid-key-seal.md section 2): the
// expansion of a device's own ML-KEM seed into its key pair, and the HKDF
// info of a v2 seal. Changing either breaks every published hybrid key or
// every v2 seal. Pinned by `crypto_constants_are_frozen` below.
const MLKEM_KEYGEN_INFO: &[u8] = b"ligus-mlkem768-seed-v1";
const HYBRID_SEAL_INFO: &[u8] = b"ligus-hybrid-seal-v2";

/// An ML-KEM-768 encapsulation (public) key, FIPS 203.
pub const MLKEM768_PUBLIC_LEN: usize = 1184;
/// An ML-KEM-768 ciphertext.
pub const MLKEM768_CIPHERTEXT_LEN: usize = 1088;

/// A device's key-agreement keys for receiving sealed workspace keys: its
/// X25519 key and, once it has one, its ML-KEM-768 key (the hybrid seal).
///
/// The two come from **independent** random seeds. The ML-KEM key must never
/// be derived from the X25519 seed: a quantum attacker who solves the X25519
/// key's discrete log recovers that seed (up to the 5 clamped bits) and would
/// then rederive the ML-KEM key too (`hybrid_tests::an_x25519_break_gives_nothing_on_mlkem`).
#[derive(Clone)]
pub struct KeyAgreementKeypair {
    secret: StaticSecret,
    mlkem_seed: Option<Zeroizing<[u8; 32]>>,
    /// The ML-KEM public key, derived once with the seed: publishing it or
    /// putting it in a request then doesn't regenerate the private key.
    mlkem_public: Option<Box<[u8; MLKEM768_PUBLIC_LEN]>>,
}

impl KeyAgreementKeypair {
    /// A new device's keys: both seeds fresh.
    pub fn generate() -> Result<Self, CryptoError> {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut seed[..]).map_err(|_| CryptoError::Random)?;
        Self { secret: StaticSecret::from(*seed), mlkem_seed: None, mlkem_public: None }.with_mlkem_seed(&Self::generate_mlkem_seed()?[..])
    }

    /// The X25519 key alone, from its stored seed. Add the ML-KEM seed with
    /// [`Self::with_mlkem_seed`].
    pub fn from_seed(seed: &[u8]) -> Result<Self, CryptoError> {
        let seed: [u8; 32] = seed.try_into().map_err(|_| CryptoError::BadKey)?;
        Ok(Self { secret: StaticSecret::from(seed), mlkem_seed: None, mlkem_public: None })
    }

    /// A fresh ML-KEM seed, for a device that has only an X25519 key (one
    /// set up before the hybrid seal). The caller stores it next to the
    /// X25519 seed.
    pub fn generate_mlkem_seed() -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut seed[..]).map_err(|_| CryptoError::Random)?;
        Ok(seed)
    }

    /// These keys with the device's stored ML-KEM seed.
    pub fn with_mlkem_seed(mut self, seed: &[u8]) -> Result<Self, CryptoError> {
        let seed: [u8; 32] = seed.try_into().map_err(|_| CryptoError::BadKey)?;
        self.mlkem_seed = Some(Zeroizing::new(seed));
        self.mlkem_public = self.mlkem_keypair().map(|kp| Box::new(*kp.pk()));
        Ok(self)
    }

    /// The ML-KEM seed to store, if these keys have one.
    pub fn mlkem_seed_bytes(&self) -> Option<Zeroizing<[u8; 32]>> {
        self.mlkem_seed.clone()
    }

    pub fn seed_bytes(&self) -> [u8; 32] {
        self.secret.to_bytes()
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        PublicKey::from(&self.secret).to_bytes()
    }

    /// This device's ML-KEM-768 key pair from its own ML-KEM seed (design
    /// section 2.1): `(d ‖ z) = HKDF-SHA256(mlkem_seed, info =
    /// "ligus-mlkem768-seed-v1", 64)`, then FIPS 203 `KeyGen_internal(d, z)`.
    /// libcrux's key types don't wipe themselves and expose no way to: the
    /// pair is made only when the seed is attached (for the public key) and
    /// for each open, and dropped at once.
    fn mlkem_keypair(&self) -> Option<libcrux_ml_kem::mlkem768::MlKem768KeyPair> {
        let seed = self.mlkem_seed.as_ref()?;
        Some(libcrux_ml_kem::mlkem768::generate_key_pair(*mlkem_dz(seed)))
    }

    /// The ML-KEM-768 public key this device publishes with its X25519 key
    /// (`DeviceHybridKeyPublished`), if it has an ML-KEM seed.
    pub fn mlkem_public_key_bytes(&self) -> Option<[u8; MLKEM768_PUBLIC_LEN]> {
        self.mlkem_public.as_deref().copied()
    }
}

/// A workspace key sealed for one recipient device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SealedBlob {
    /// Ephemeral X25519 public key for this seal.
    pub ephemeral_public: Vec<u8>,
    pub ciphertext: Vec<u8>,
    /// The ML-KEM-768 ciphertext of a hybrid (v2) seal; absent on a v1
    /// seal, which then serializes exactly as before (a v1 blob inside a
    /// signed rotation keeps its bytes).
    /// Base64url on the wire (unpadded), unlike the older fields' arrays.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "crate::b64_serde::opt")]
    pub mlkem_ciphertext: Option<Vec<u8>>,
}

impl SealedBlob {
    /// Whether this is a hybrid (X25519 + ML-KEM-768) seal.
    pub fn is_hybrid(&self) -> bool {
        self.mlkem_ciphertext.is_some()
    }

    /// The compact form the approval mailbox carries: v1 is
    /// `b64u(eph(32) ‖ ct)`, v2 is `"2." + b64u(eph(32) ‖ ct_m(1088) ‖ ct)`
    /// (a `.` never occurs in base64url, so the forms can't be confused).
    pub fn to_compact(&self) -> String {
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let mut out = self.ephemeral_public.clone();
        match &self.mlkem_ciphertext {
            Some(ct_m) => {
                out.extend_from_slice(ct_m);
                out.extend_from_slice(&self.ciphertext);
                format!("2.{}", b64.encode(out))
            }
            None => {
                out.extend_from_slice(&self.ciphertext);
                b64.encode(out)
            }
        }
    }

    /// Parse [`Self::to_compact`]. `None` if it is malformed or too short to
    /// hold a tag.
    pub fn from_compact(s: &str) -> Option<Self> {
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        if let Some(rest) = s.strip_prefix("2.") {
            let b = b64.decode(rest).ok()?;
            if b.len() < 32 + MLKEM768_CIPHERTEXT_LEN + 16 {
                return None;
            }
            let (eph, rest) = b.split_at(32);
            let (ct_m, ct) = rest.split_at(MLKEM768_CIPHERTEXT_LEN);
            return Some(Self { ephemeral_public: eph.to_vec(), ciphertext: ct.to_vec(), mlkem_ciphertext: Some(ct_m.to_vec()) });
        }
        let b = b64.decode(s).ok()?;
        if b.len() < 32 + 16 {
            return None;
        }
        Some(Self { ephemeral_public: b[..32].to_vec(), ciphertext: b[32..].to_vec(), mlkem_ciphertext: None })
    }
}

/// Derive a 32-byte key + 12-byte nonce from the ECDH shared secret, bound to
/// both public keys so the same shared secret can't be replayed across pairs.
fn derive_key_nonce(shared: &[u8], ephemeral_pub: &[u8], recipient_pub: &[u8]) -> ([u8; 32], [u8; 12]) {
    let mut salt = Vec::with_capacity(64);
    salt.extend_from_slice(ephemeral_pub);
    salt.extend_from_slice(recipient_pub);
    let hk = Hkdf::<Sha256>::new(Some(&salt), shared);
    let mut okm = [0u8; 44];
    hk.expand(HKDF_INFO, &mut okm).expect("hkdf expand");
    let mut key = [0u8; 32];
    let mut nonce = [0u8; 12];
    key.copy_from_slice(&okm[..32]);
    nonce.copy_from_slice(&okm[32..]);
    (key, nonce)
}

/// Seal `plaintext` (the workspace key) for `recipient_public` (an X25519
/// public key).
///
/// A low-order recipient key (one that forces the all-zero shared secret,
/// which anyone can compute) is refused with [`CryptoError::BadKey`], as
/// [`open`] refuses a low-order ephemeral key: the same check the tunnel's
/// Noise handshake makes on every DH output.
pub fn seal(recipient_public: &[u8], plaintext: &[u8]) -> Result<SealedBlob, CryptoError> {
    let recipient: [u8; 32] = recipient_public.try_into().map_err(|_| CryptoError::BadKey)?;
    let recipient_pk = PublicKey::from(recipient);

    let mut eph_seed = [0u8; 32];
    getrandom::fill(&mut eph_seed).map_err(|_| CryptoError::Random)?;
    let ephemeral = StaticSecret::from(eph_seed);
    let ephemeral_pub = PublicKey::from(&ephemeral).to_bytes();

    let shared = ephemeral.diffie_hellman(&recipient_pk);
    if !shared.was_contributory() {
        return Err(CryptoError::BadKey);
    }
    let (key, nonce) = derive_key_nonce(shared.as_bytes(), &ephemeral_pub, &recipient);

    let cipher = ChaCha20Poly1305::new(&Key::from(key));
    let ciphertext = cipher
        .encrypt(&Nonce::from(nonce), plaintext)
        .map_err(|_| CryptoError::VerifyFailed)?;

    Ok(SealedBlob {
        ephemeral_public: ephemeral_pub.to_vec(),
        ciphertext,
        mlkem_ciphertext: None,
    })
}

/// Whether `bytes` is an ML-KEM-768 public key: the right length and the
/// FIPS 203 modulus check.
pub fn mlkem_public_key_valid(bytes: &[u8]) -> bool {
    let Ok(ek): Result<[u8; MLKEM768_PUBLIC_LEN], _> = bytes.try_into() else { return false };
    libcrux_ml_kem::mlkem768::validate_public_key(&libcrux_ml_kem::mlkem768::MlKem768PublicKey::from(ek))
}

/// FIPS 203 `d ‖ z` from a device's ML-KEM seed.
fn mlkem_dz(seed: &[u8; 32]) -> Zeroizing<[u8; 64]> {
    let mut dz = Zeroizing::new([0u8; 64]);
    Hkdf::<Sha256>::new(None, &seed[..]).expand(MLKEM_KEYGEN_INFO, &mut dz[..]).expect("hkdf expand");
    dz
}

/// The key and nonce of a v2 seal (design section 2.3): both shared secrets,
/// bound to the X25519 transcript and to the ML-KEM key and ciphertext.
fn derive_hybrid_key_nonce(
    ss_m: &[u8],
    ss_x: &[u8],
    eph_pub: &[u8; 32],
    pk_x: &[u8; 32],
    ek: &[u8],
    ct_m: &[u8],
) -> (Zeroizing<[u8; 32]>, [u8; 12]) {
    use sha2::Digest as _;
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(ss_m);
    ikm[32..].copy_from_slice(ss_x);
    let mut salt = Vec::with_capacity(128);
    salt.extend_from_slice(eph_pub);
    salt.extend_from_slice(pk_x);
    salt.extend_from_slice(&Sha256::digest(ek));
    salt.extend_from_slice(&Sha256::digest(ct_m));
    let mut okm = Zeroizing::new([0u8; 44]);
    Hkdf::<Sha256>::new(Some(&salt), &ikm[..]).expand(HYBRID_SEAL_INFO, &mut okm[..]).expect("hkdf expand");
    let mut key = Zeroizing::new([0u8; 32]);
    let mut nonce = [0u8; 12];
    key.copy_from_slice(&okm[..32]);
    nonce.copy_from_slice(&okm[32..]);
    (key, nonce)
}

/// Seal `plaintext` for a recipient's hybrid key: its X25519 public key and
/// its ML-KEM-768 public key (design section 2.3). The seal stays closed
/// while either X25519 or ML-KEM holds.
///
/// Refused with [`CryptoError::BadKey`]: a malformed or low-order X25519 key,
/// or an ML-KEM key of the wrong length or failing the FIPS 203 modulus check.
pub fn seal_hybrid(x25519_public: &[u8], mlkem_public: &[u8], plaintext: &[u8]) -> Result<SealedBlob, CryptoError> {
    let mut eph_seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut eph_seed[..]).map_err(|_| CryptoError::Random)?;
    let mut encaps = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut encaps[..]).map_err(|_| CryptoError::Random)?;
    seal_hybrid_with(x25519_public, mlkem_public, plaintext, *eph_seed, *encaps)
}

/// Seal to a recipient that may have a hybrid key: the hybrid (v2) seal when
/// `mlkem_public` is given, the X25519-only (v1) seal when not (a recipient
/// on an older build, which couldn't open v2).
pub fn seal_for(x25519_public: &[u8], mlkem_public: Option<&[u8]>, plaintext: &[u8]) -> Result<SealedBlob, CryptoError> {
    match mlkem_public {
        Some(m) => seal_hybrid(x25519_public, m, plaintext),
        None => seal(x25519_public, plaintext),
    }
}

/// [`seal_hybrid`] with its randomness given. Private: the same randomness
/// twice reuses a key and nonce. Only the golden vectors call it directly.
fn seal_hybrid_with(
    x25519_public: &[u8],
    mlkem_public: &[u8],
    plaintext: &[u8],
    eph_seed: [u8; 32],
    encaps_randomness: [u8; 32],
) -> Result<SealedBlob, CryptoError> {
    use libcrux_ml_kem::mlkem768;
    let pk_x: [u8; 32] = x25519_public.try_into().map_err(|_| CryptoError::BadKey)?;
    let ek_bytes: [u8; MLKEM768_PUBLIC_LEN] = mlkem_public.try_into().map_err(|_| CryptoError::BadKey)?;
    let ek = mlkem768::MlKem768PublicKey::from(ek_bytes);
    if !mlkem768::validate_public_key(&ek) {
        return Err(CryptoError::BadKey);
    }

    let ephemeral = StaticSecret::from(eph_seed);
    let eph_pub = PublicKey::from(&ephemeral).to_bytes();
    let ss_x = ephemeral.diffie_hellman(&PublicKey::from(pk_x));
    if !ss_x.was_contributory() {
        return Err(CryptoError::BadKey);
    }
    let (ct_m, ss_m) = mlkem768::encapsulate(&ek, encaps_randomness);
    let ct_m = ct_m.as_slice().to_vec();

    let (key, nonce) = derive_hybrid_key_nonce(ss_m.as_ref(), ss_x.as_bytes(), &eph_pub, &pk_x, &ek_bytes, &ct_m);
    let ciphertext = ChaCha20Poly1305::new(&Key::from(*key))
        .encrypt(&Nonce::from(nonce), plaintext)
        .map_err(|_| CryptoError::VerifyFailed)?;
    Ok(SealedBlob { ephemeral_public: eph_pub.to_vec(), ciphertext, mlkem_ciphertext: Some(ct_m) })
}

fn open_hybrid(recipient: &KeyAgreementKeypair, blob: &SealedBlob, ct_m: &[u8]) -> Result<Vec<u8>, CryptoError> {
    use libcrux_ml_kem::mlkem768;
    let eph: [u8; 32] = blob.ephemeral_public.as_slice().try_into().map_err(|_| CryptoError::BadKey)?;
    let ct_bytes: [u8; MLKEM768_CIPHERTEXT_LEN] = ct_m.try_into().map_err(|_| CryptoError::BadKey)?;
    let pk_x = recipient.public_key_bytes();
    let ss_x = recipient.secret.diffie_hellman(&PublicKey::from(eph));
    if !ss_x.was_contributory() {
        return Err(CryptoError::BadKey);
    }
    // A device without an ML-KEM seed never published a hybrid key, so a v2
    // blob can't be for it.
    let kp = recipient.mlkem_keypair().ok_or(CryptoError::BadKey)?;
    // ML-KEM's implicit rejection: a tampered ciphertext gives a pseudo-random
    // secret, so the AEAD below fails rather than this call.
    let ss_m = mlkem768::decapsulate(kp.private_key(), &mlkem768::MlKem768Ciphertext::from(ct_bytes));
    let (key, nonce) = derive_hybrid_key_nonce(ss_m.as_ref(), ss_x.as_bytes(), &eph, &pk_x, kp.pk(), ct_m);
    ChaCha20Poly1305::new(&Key::from(*key))
        .decrypt(&Nonce::from(nonce), blob.ciphertext.as_ref())
        .map_err(|_| CryptoError::VerifyFailed)
}

/// Open a [`SealedBlob`] with the recipient device's keypair.
///
/// A hybrid (v2) blob is opened only as v2, never retried as v1.
pub fn open(recipient: &KeyAgreementKeypair, blob: &SealedBlob) -> Result<Vec<u8>, CryptoError> {
    if let Some(ct_m) = &blob.mlkem_ciphertext {
        return open_hybrid(recipient, blob, ct_m);
    }
    let eph: [u8; 32] = blob
        .ephemeral_public
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::BadKey)?;
    let ephemeral_pub = PublicKey::from(eph);
    let recipient_pub = recipient.public_key_bytes();

    let shared = recipient.secret.diffie_hellman(&ephemeral_pub);
    if !shared.was_contributory() {
        return Err(CryptoError::BadKey);
    }
    let (key, nonce) = derive_key_nonce(shared.as_bytes(), &eph, &recipient_pub);

    let cipher = ChaCha20Poly1305::new(&Key::from(key));
    cipher
        .decrypt(&Nonce::from(nonce), blob.ciphertext.as_ref())
        .map_err(|_| CryptoError::VerifyFailed)
}

/// A versioned symmetric workspace key, sealed to each trusted device.
///
/// **Forward-secrecy limitation (by design, documented — P3-3):** the key is
/// sealed to each device's *long-term static* X25519 key, and within an epoch all
/// events share one symmetric key (no per-message ratchet). So compromising a
/// device's static secret later opens every past rotation sealed to it, and
/// compromising one epoch key exposes every event in that epoch. This is an
/// accepted trade for the product requirement that any member can decrypt history
/// at rest on any of their devices. A ratcheting group-key scheme (MLS /
/// double-ratchet) would add forward secrecy + cheaper membership churn, at the
/// cost of that at-rest-history property — tracked as a possible future direction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceKeyRotation {
    pub version: u32,
    /// device id → the workspace key sealed for that device's X25519 key.
    pub sealed: std::collections::BTreeMap<String, SealedBlob>,
}

/// Generate a fresh 32-byte symmetric workspace key.
pub fn generate_workspace_key() -> Result<[u8; 32], CryptoError> {
    let mut key = [0u8; 32];
    getrandom::fill(&mut key).map_err(|_| CryptoError::Random)?;
    Ok(key)
}

/// Derive a stable 32-byte workspace key from a shared passphrase (Argon2id).
/// Lets peers agree on a key out-of-band without exchanging raw bytes — the
/// relay-forwarding E2EE path.
///
/// Argon2id (memory-hard), NOT HKDF: a human-chosen room passphrase must resist an
/// offline dictionary attack by anyone holding ciphertext (the content-blind relay,
/// or any reader on an open relay). HKDF is a cheap hash — millions of guesses/sec;
/// Argon2id makes each guess cost real memory + time. The salt is a fixed
/// application constant because both peers must derive the same key from the
/// passphrase alone; the memory/time cost is the dominant defense (per-workspace
/// salting would only stop one precomputed table spanning many workspaces — a
/// marginal add over the memory-hardness, and left as a possible follow-up).
pub fn derive_workspace_key(passphrase: &str) -> [u8; 32] {
    use argon2::{Algorithm, Argon2, Params, Version};
    // ~19 MiB, 2 passes, 1 lane (OWASP-recommended floor), 32-byte output.
    let params = Params::new(19 * 1024, 2, 1, Some(32)).expect("valid argon2 params");
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0u8; 32];
    argon
        .hash_password_into(passphrase.as_bytes(), ARGON2_SALT, &mut key)
        .expect("argon2 derive");
    key
}

/// A symmetrically-sealed blob: what travels over the wire so the relay only
/// ever sees ciphertext. Sealed with the workspace key (ChaCha20-Poly1305) and
/// a fresh random nonce.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SealedEnvelope {
    /// Key epoch this ciphertext was sealed under — the [`WorkspaceKeyRotation`]
    /// version, or `0` for the base/passphrase key. A client keyed with multiple
    /// epochs uses this to pick the right key, so a rotation no longer strands
    /// history: events sealed under an older epoch stay readable. Absent on
    /// pre-epoch bodies (`#[serde(default)]` → 0).
    #[serde(default)]
    pub version: u32,
    pub nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
    /// The sealing key's id (Phase 0, B1): the first 16 hex characters of its
    /// commitment (see [`crate::keys::kid_of`]). Picks the key when two keys
    /// share a version (a rotation that lost a tie). Absent on older bodies,
    /// which a reader opens with every key it holds for `version`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
}

/// Seal arbitrary bytes (a serialized envelope) with the workspace key for epoch
/// `version` (stamped onto the output so a keyed reader can pick the right key).
pub fn seal_symmetric(
    key: &[u8; 32],
    version: u32,
    plaintext: &[u8],
) -> Result<SealedEnvelope, CryptoError> {
    let mut nonce = [0u8; 12];
    getrandom::fill(&mut nonce).map_err(|_| CryptoError::Random)?;
    let cipher = ChaCha20Poly1305::new(&Key::from(*key));
    let ciphertext = cipher
        .encrypt(&Nonce::from(nonce), plaintext)
        .map_err(|_| CryptoError::VerifyFailed)?;
    Ok(SealedEnvelope {
        version,
        nonce: nonce.to_vec(),
        ciphertext,
        kid: None,
    })
}

/// [`seal_symmetric`], stamping the sealing key's id (see [`SealedEnvelope::kid`]).
pub fn seal_symmetric_kid(
    key: &[u8; 32],
    version: u32,
    kid: &str,
    plaintext: &[u8],
) -> Result<SealedEnvelope, CryptoError> {
    let mut sealed = seal_symmetric(key, version, plaintext)?;
    sealed.kid = Some(kid.to_string());
    Ok(sealed)
}

/// Open a [`SealedEnvelope`] with the workspace key. Also authenticates: only a
/// holder of the key could have produced openable ciphertext.
pub fn open_symmetric(key: &[u8; 32], sealed: &SealedEnvelope) -> Result<Vec<u8>, CryptoError> {
    if sealed.nonce.len() != 12 {
        return Err(CryptoError::BadKey);
    }
    let nonce = Nonce::try_from(sealed.nonce.as_slice()).map_err(|_| CryptoError::BadKey)?;
    let cipher = ChaCha20Poly1305::new(&Key::from(*key));
    cipher
        .decrypt(&nonce, sealed.ciphertext.as_ref())
        .map_err(|_| CryptoError::VerifyFailed)
}

impl WorkspaceKeyRotation {
    /// Seal `key` for each `(device_id, x25519_public)` recipient.
    pub fn seal_for_devices(
        version: u32,
        key: &[u8],
        recipients: &[(String, Vec<u8>)],
    ) -> Result<Self, CryptoError> {
        let mut sealed = std::collections::BTreeMap::new();
        for (device_id, public) in recipients {
            sealed.insert(device_id.clone(), seal(public, key)?);
        }
        Ok(Self { version, sealed })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_roundtrip() {
        let device = KeyAgreementKeypair::generate().unwrap();
        let secret = b"the-32-byte-symmetric-workspace!"; // 32 bytes
        let blob = seal(&device.public_key_bytes(), secret).unwrap();
        let opened = open(&device, &blob).unwrap();
        assert_eq!(opened, secret);
    }

    /// Low-order X25519 points (RFC 7748 §6.1; the all-zero shared secret
    /// they force is what the tunnel's Noise `CheckedResolver` refuses).
    const LOW_ORDER: [&str; 4] = [
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ];

    fn unhex(s: &str) -> [u8; 32] {
        let v: Vec<u8> = (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect();
        v.try_into().unwrap()
    }

    #[test]
    fn seal_refuses_a_low_order_recipient() {
        for p in LOW_ORDER {
            assert!(seal(&unhex(p), b"workspace-key-payload-1234567890").is_err(), "sealed to low-order point {p}");
        }
    }

    /// Anyone can compute the all-zero shared secret a low-order ephemeral
    /// forces, so such a blob is forgeable without the recipient's key:
    /// `open` must refuse it rather than authenticate it.
    #[test]
    fn open_refuses_a_low_order_ephemeral() {
        let device = KeyAgreementKeypair::generate().unwrap();
        let recipient = device.public_key_bytes();
        for p in LOW_ORDER {
            let eph = unhex(p);
            let (key, nonce) = derive_key_nonce(&[0u8; 32], &eph, &recipient);
            let ciphertext = ChaCha20Poly1305::new(&Key::from(key)).encrypt(&Nonce::from(nonce), &b"forged"[..]).unwrap();
            let blob = SealedBlob { ephemeral_public: eph.to_vec(), ciphertext, mlkem_ciphertext: None };
            assert!(open(&device, &blob).is_err(), "opened a blob with low-order ephemeral {p}");
        }
    }

    #[test]
    fn wrong_device_cannot_open() {
        let alice = KeyAgreementKeypair::generate().unwrap();
        let bob = KeyAgreementKeypair::generate().unwrap();
        let blob = seal(&alice.public_key_bytes(), b"workspace-key-payload-1234567890").unwrap();
        assert!(open(&bob, &blob).is_err());
    }

    #[test]
    fn symmetric_seal_open_roundtrip_and_tamper() {
        let key = derive_workspace_key("team-alpha secret");
        let plaintext = br#"{"kind":"messageAppended"}"#;
        let sealed = seal_symmetric(&key, 0, plaintext).unwrap();
        assert_ne!(sealed.ciphertext, plaintext);
        assert_eq!(open_symmetric(&key, &sealed).unwrap(), plaintext);

        // wrong key fails
        let other = derive_workspace_key("different");
        assert!(open_symmetric(&other, &sealed).is_err());

        // tampered ciphertext fails (AEAD)
        let mut bad = sealed.clone();
        bad.ciphertext[0] ^= 0xff;
        assert!(open_symmetric(&key, &bad).is_err());
    }

    #[test]
    fn sealed_envelope_stamps_and_defaults_epoch() {
        let key = derive_workspace_key("epoch test");
        let sealed = seal_symmetric(&key, 3, b"payload").unwrap();
        assert_eq!(sealed.version, 3, "epoch is stamped on the sealed body");

        // A legacy pre-epoch body (no `version`) deserializes to epoch 0.
        let legacy = serde_json::json!({ "nonce": sealed.nonce, "ciphertext": sealed.ciphertext });
        let parsed: SealedEnvelope = serde_json::from_value(legacy).unwrap();
        assert_eq!(parsed.version, 0, "missing version defaults to base epoch");
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Pins the exact bytes of the E2EE domain-separation constants, written as
    /// hex so a textual find-and-replace of the product name cannot also
    /// "update" the expectation, plus known-answer vectors for the derivations
    /// that consume them. If this fails, a rename touched a frozen constant:
    /// revert it. Changing these makes every existing workspace unreadable.
    #[test]
    fn crypto_constants_are_frozen() {
        // b"hive-workspace-key-seal-v1"
        assert_eq!(hex(HKDF_INFO), "686976652d776f726b73706163652d6b65792d7365616c2d7631");
        // b"hive-workspace-key-argon2id"
        assert_eq!(hex(ARGON2_SALT), "686976652d776f726b73706163652d6b65792d6172676f6e326964");
        assert_eq!(hex(&derive_workspace_key("pinned passphrase")), "60cc65fc19c112e3699959d5a56a708fc6ac23f4362d761718dfd7d3067f3ec2");
        let (key, nonce) = derive_key_nonce(&[7u8; 32], &[1u8; 32], &[2u8; 32]);
        assert_eq!(hex(&key), "2362b77b54fa70c7b4e1c7db9cb7efdefacc3840aaeee8cd64fd4a0d8f52d58f");
        assert_eq!(hex(&nonce), "642b977119bafd3df8edc1f0");
        // b"ligus-mlkem768-seed-v1", b"ligus-hybrid-seal-v2"
        assert_eq!(hex(MLKEM_KEYGEN_INFO), "6c696775732d6d6c6b656d3736382d736565642d7631");
        assert_eq!(hex(HYBRID_SEAL_INFO), "6c696775732d6879627269642d7365616c2d7632");
    }

    #[test]
    fn derive_workspace_key_is_stable() {
        assert_eq!(derive_workspace_key("x"), derive_workspace_key("x"));
        assert_ne!(derive_workspace_key("x"), derive_workspace_key("y"));
    }

    #[test]
    fn rotation_excludes_removed_device() {
        let alice = KeyAgreementKeypair::generate().unwrap();
        let bob = KeyAgreementKeypair::generate().unwrap();
        let key_v1 = generate_workspace_key().unwrap();

        // v1 sealed for both
        let v1 = WorkspaceKeyRotation::seal_for_devices(
            1,
            &key_v1,
            &[
                ("alice".into(), alice.public_key_bytes().to_vec()),
                ("bob".into(), bob.public_key_bytes().to_vec()),
            ],
        )
        .unwrap();
        assert_eq!(open(&bob, &v1.sealed["bob"]).unwrap(), key_v1);

        // rotate: new key sealed only for alice (bob removed)
        let key_v2 = generate_workspace_key().unwrap();
        let v2 = WorkspaceKeyRotation::seal_for_devices(
            2,
            &key_v2,
            &[("alice".into(), alice.public_key_bytes().to_vec())],
        )
        .unwrap();
        assert!(v2.sealed.get("bob").is_none(), "bob must not receive v2");
        assert_eq!(open(&alice, &v2.sealed["alice"]).unwrap(), key_v2);
        assert_ne!(key_v1, key_v2);
    }
}

#[cfg(test)]
mod hybrid_tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    fn device() -> KeyAgreementKeypair {
        KeyAgreementKeypair::generate().unwrap()
    }
    fn ek(d: &KeyAgreementKeypair) -> [u8; MLKEM768_PUBLIC_LEN] {
        d.mlkem_public_key_bytes().unwrap()
    }
    fn seal_to(d: &KeyAgreementKeypair, pt: &[u8]) -> SealedBlob {
        seal_hybrid(&d.public_key_bytes(), &ek(d), pt).unwrap()
    }

    #[test]
    fn round_trip() {
        let d = device();
        let blob = seal_to(&d, b"the-32-byte-symmetric-workspace!");
        assert!(blob.is_hybrid());
        assert_eq!(blob.mlkem_ciphertext.as_ref().unwrap().len(), MLKEM768_CIPHERTEXT_LEN);
        assert_eq!(open(&d, &blob).unwrap(), b"the-32-byte-symmetric-workspace!");
    }

    #[test]
    fn the_mlkem_key_comes_from_its_own_stored_seed() {
        let d = device();
        let x_only = KeyAgreementKeypair::from_seed(&d.seed_bytes()).unwrap();
        assert!(x_only.mlkem_public_key_bytes().is_none(), "an X25519 seed alone has no ML-KEM key");
        let again = KeyAgreementKeypair::from_seed(&d.seed_bytes()).unwrap().with_mlkem_seed(&d.mlkem_seed_bytes().unwrap()[..]).unwrap();
        assert_eq!(ek(&d), ek(&again));
        assert_ne!(ek(&d), ek(&device()));
        // Without its ML-KEM seed a device can't open a v2 seal to it.
        let blob = seal_to(&d, b"k");
        assert!(open(&x_only, &blob).is_err());
        assert_eq!(open(&again, &blob).unwrap(), b"k");
    }

    /// The flaw an earlier draft had: the ML-KEM key derived from the X25519
    /// seed. A quantum attacker who solves the X25519 discrete log learns
    /// the clamped scalar, so the seed up to its 5 clamped bits. Nothing it
    /// can derive from those 32 candidates may give the ML-KEM key.
    #[test]
    fn an_x25519_break_gives_nothing_on_mlkem() {
        let d = device();
        let mut scalar = d.seed_bytes();
        scalar[0] &= 248;
        scalar[31] &= 127;
        scalar[31] |= 64;
        let want = ek(&d);
        for guess in 0u8..32 {
            let mut seed = scalar;
            seed[0] |= guess & 7;
            seed[31] = (seed[31] & 0x3f) | ((guess >> 3 & 1) << 6) | ((guess >> 4 & 1) << 7);
            // The candidate as the ML-KEM seed itself, and through HKDF under
            // the old draft's info and the current one.
            let tried = KeyAgreementKeypair::from_seed(&seed).unwrap().with_mlkem_seed(&seed).unwrap();
            assert_ne!(ek(&tried), want);
            for info in [&b"ligus-mlkem768-keygen-v1"[..], MLKEM_KEYGEN_INFO] {
                let mut dz = [0u8; 64];
                Hkdf::<Sha256>::new(None, &seed).expand(info, &mut dz).unwrap();
                assert_ne!(libcrux_ml_kem::mlkem768::generate_key_pair(dz).pk(), &want);
            }
        }
    }

    #[test]
    fn another_device_cannot_open() {
        let blob = seal_to(&device(), b"k");
        assert!(open(&device(), &blob).is_err());
    }

    #[test]
    fn tampering_with_any_part_fails() {
        let d = device();
        let blob = seal_to(&d, b"workspace key");
        let mut a = blob.clone();
        a.ephemeral_public[0] ^= 1;
        let mut b = blob.clone();
        b.mlkem_ciphertext.as_mut().unwrap()[100] ^= 1;
        let mut c = blob.clone();
        c.ciphertext[0] ^= 1;
        for t in [a, b, c] {
            assert!(open(&d, &t).is_err());
        }
    }

    /// A v2 blob is opened only as v2: dropping the ML-KEM ciphertext (what
    /// an older build, or a relay downgrading it, would do) doesn't open it.
    #[test]
    fn a_stripped_v2_blob_does_not_open_as_v1() {
        let d = device();
        let mut blob = seal_to(&d, b"workspace key");
        blob.mlkem_ciphertext = None;
        assert!(open(&d, &blob).is_err());
    }

    #[test]
    fn parts_of_two_seals_do_not_combine() {
        let d = device();
        let one = seal_to(&d, b"workspace key");
        let two = seal_to(&d, b"workspace key");
        let mixed = SealedBlob { mlkem_ciphertext: two.mlkem_ciphertext.clone(), ..one };
        assert!(open(&d, &mixed).is_err());
    }

    #[test]
    fn malformed_keys_are_refused() {
        let d = device();
        let pk = d.public_key_bytes();
        let ek = ek(&d);
        assert!(matches!(seal_hybrid(&pk[..31], &ek, b"x"), Err(CryptoError::BadKey)));
        assert!(matches!(seal_hybrid(&pk, &ek[..1183], b"x"), Err(CryptoError::BadKey)));
        // FIPS 203 modulus check: a coefficient of 0xfff (> q) is not a key.
        let mut bad = ek;
        bad[0] = 0xff;
        bad[1] |= 0x0f;
        assert!(matches!(seal_hybrid(&pk, &bad, b"x"), Err(CryptoError::BadKey)));
        assert!(!mlkem_public_key_valid(&bad));
        assert!(mlkem_public_key_valid(&ek));
        // Low-order X25519 recipient keys force a known shared secret.
        assert!(matches!(seal_hybrid(&[0u8; 32], &ek, b"x"), Err(CryptoError::BadKey)));
    }

    #[test]
    fn a_v1_blob_still_opens_and_serializes_as_before() {
        let d = device();
        let blob = seal(&d.public_key_bytes(), b"k").unwrap();
        assert!(!blob.is_hybrid());
        let json = serde_json::to_value(&blob).unwrap();
        assert_eq!(json.as_object().unwrap().keys().collect::<Vec<_>>(), ["ciphertext", "ephemeralPublic"]);
        assert_eq!(open(&d, &blob).unwrap(), b"k");
        // v2: the ML-KEM ciphertext is a base64url string, and round-trips.
        let v2 = seal_to(&d, b"k");
        let j = serde_json::to_value(&v2).unwrap();
        assert!(j["mlkemCiphertext"].is_string());
        assert_eq!(serde_json::from_value::<SealedBlob>(j).unwrap(), v2);
    }

    #[test]
    fn compact_forms_round_trip_and_are_distinct() {
        let d = device();
        let v1 = seal(&d.public_key_bytes(), b"grant").unwrap();
        let v2 = seal_to(&d, b"grant");
        let (c1, c2) = (v1.to_compact(), v2.to_compact());
        assert!(!c1.contains('.'));
        assert!(c2.starts_with("2."));
        assert_eq!(SealedBlob::from_compact(&c1).unwrap(), v1);
        assert_eq!(SealedBlob::from_compact(&c2).unwrap(), v2);
        assert_eq!(open(&d, &SealedBlob::from_compact(&c2).unwrap()).unwrap(), b"grant");
        assert!(SealedBlob::from_compact(&c2[..c2.len() / 2]).is_none());
        assert!(SealedBlob::from_compact("2.").is_none());
        assert!(SealedBlob::from_compact("").is_none());
        let unprefixed = SealedBlob::from_compact(&c2[2..]).unwrap();
        assert!(open(&d, &unprefixed).is_err());
    }

    fn rustcrypto_key(d: &KeyAgreementKeypair) -> ml_kem::DecapsulationKey<ml_kem::MlKem768> {
        let dz = mlkem_dz(&d.mlkem_seed_bytes().unwrap());
        ml_kem::DecapsulationKey::<ml_kem::MlKem768>::from_seed((*dz).into())
    }

    /// libcrux against RustCrypto's independent ML-KEM-768: the same seed
    /// gives the same public key, and RustCrypto decapsulates libcrux's
    /// ciphertext to the same secret.
    #[test]
    fn libcrux_agrees_with_an_independent_ml_kem() {
        use ml_kem::kem::{Decapsulate, KeyExport};
        for _ in 0..8 {
            let d = device();
            let rc = rustcrypto_key(&d);
            assert_eq!(rc.encapsulation_key().to_bytes().as_slice(), &ek(&d)[..]);
            let kp = d.mlkem_keypair().unwrap();
            let mut r = [0u8; 32];
            getrandom::fill(&mut r).unwrap();
            let (ct, ss) = libcrux_ml_kem::mlkem768::encapsulate(kp.public_key(), r);
            assert_eq!(rc.decapsulate_slice(ct.as_slice()).unwrap().as_slice(), ss.as_ref());
        }
    }

    /// HMAC-SHA256 and HKDF (RFC 2104, RFC 5869) from SHA-256 alone, so the
    /// combiner check below shares no code with `derive_hybrid_key_nonce`.
    fn hmac(key: &[u8], msg: &[u8]) -> [u8; 32] {
        use sha2::Digest as _;
        let mut k = [0u8; 64];
        if key.len() > 64 {
            k[..32].copy_from_slice(&Sha256::digest(key));
        } else {
            k[..key.len()].copy_from_slice(key);
        }
        let inner = Sha256::new().chain_update(k.map(|b| b ^ 0x36)).chain_update(msg).finalize();
        Sha256::new().chain_update(k.map(|b| b ^ 0x5c)).chain_update(inner).finalize().into()
    }
    fn hkdf44(salt: &[u8], ikm: &[u8], info: &[u8]) -> Vec<u8> {
        let prk = hmac(salt, ikm);
        let t1 = hmac(&prk, &[info, &[1u8]].concat());
        let t2 = hmac(&prk, &[&t1[..], info, &[2u8]].concat());
        [&t1[..], &t2[..12]].concat()
    }

    /// The design's combiner (section 2.3) recomputed from the golden bytes
    /// with independent code: RustCrypto's ML-KEM for `ss_m`, x25519-dalek
    /// for `ss_x`, a hand-written HKDF, then ChaCha20-Poly1305.
    #[test]
    fn the_combiner_matches_the_design_independently() {
        use ml_kem::kem::Decapsulate;
        use sha2::Digest as _;
        for line in GOLDEN.lines().filter(|l| !l.trim().is_empty()) {
            let v: serde_json::Value = serde_json::from_str(line).unwrap();
            let f = |k: &str| unhex(v[k].as_str().unwrap());
            let d = KeyAgreementKeypair::from_seed(&f("x25519Seed")).unwrap().with_mlkem_seed(&f("mlkemSeed")).unwrap();
            let (eph, ct_m, ek) = (f("ephemeralPublic"), f("mlkemCiphertext"), f("mlkemPublic"));
            let ss_m = rustcrypto_key(&d).decapsulate_slice(&ct_m).unwrap();
            let eph32: [u8; 32] = eph.clone().try_into().unwrap();
            let ss_x = StaticSecret::from(<[u8; 32]>::try_from(f("x25519Seed")).unwrap()).diffie_hellman(&PublicKey::from(eph32));
            let ikm = [ss_m.as_slice(), ss_x.as_bytes()].concat();
            let salt = [&eph[..], &f("x25519Public"), &Sha256::digest(&ek), &Sha256::digest(&ct_m)].concat();
            let okm = hkdf44(&salt, &ikm, b"ligus-hybrid-seal-v2");
            let pt = ChaCha20Poly1305::new(&Key::from(<[u8; 32]>::try_from(&okm[..32]).unwrap()))
                .decrypt(&Nonce::from(<[u8; 12]>::try_from(&okm[32..]).unwrap()), f("ciphertext").as_slice())
                .unwrap();
            assert_eq!(pt, f("plaintext"));
        }
    }

    const GOLDEN: &str = include_str!("../tests/golden/hybrid_seal_v2.jsonl");

    fn golden_line(i: u8) -> serde_json::Value {
        let (x_seed, m_seed) = ([i; 32], [i.wrapping_add(50); 32]);
        let d = KeyAgreementKeypair::from_seed(&x_seed).unwrap().with_mlkem_seed(&m_seed).unwrap();
        let (eph, enc) = ([i.wrapping_add(100); 32], [i.wrapping_add(200); 32]);
        let pt = format!("ligus golden plaintext {i}").into_bytes();
        let blob = seal_hybrid_with(&d.public_key_bytes(), &ek(&d), &pt, eph, enc).unwrap();
        serde_json::json!({
            "x25519Seed": hex(&x_seed),
            "mlkemSeed": hex(&m_seed),
            "x25519Public": hex(&d.public_key_bytes()),
            "mlkemPublic": hex(&ek(&d)),
            "ephemeralSeed": hex(&eph),
            "encapsRandomness": hex(&enc),
            "plaintext": hex(&pt),
            "ephemeralPublic": hex(&blob.ephemeral_public),
            "mlkemCiphertext": hex(blob.mlkem_ciphertext.as_ref().unwrap()),
            "ciphertext": hex(&blob.ciphertext),
            "compact": blob.to_compact(),
        })
    }

    /// Byte-for-byte vectors for any other implementation (design section 6).
    #[test]
    fn golden_vectors() {
        let lines: Vec<&str> = GOLDEN.lines().filter(|l| !l.trim().is_empty()).collect();
        assert_eq!(lines.len(), 3);
        for (i, line) in lines.iter().enumerate() {
            let want: serde_json::Value = serde_json::from_str(line).unwrap();
            assert_eq!(want, golden_line(i as u8 + 1), "vector {i}");
            let f = |k: &str| unhex(want[k].as_str().unwrap());
            let d = KeyAgreementKeypair::from_seed(&f("x25519Seed")).unwrap().with_mlkem_seed(&f("mlkemSeed")).unwrap();
            let blob = SealedBlob::from_compact(want["compact"].as_str().unwrap()).unwrap();
            assert_eq!(open(&d, &blob).unwrap(), f("plaintext"));
        }
    }

    /// `LIGUS_GOLDEN_OUT=<path> cargo test -p ligus-core hybrid_goldens -- --ignored`
    #[test]
    #[ignore]
    fn hybrid_goldens() {
        let out: String = (1..=3u8).map(|i| golden_line(i).to_string() + "\n").collect();
        std::fs::write(std::env::var("LIGUS_GOLDEN_OUT").unwrap(), out).unwrap();
    }
}
