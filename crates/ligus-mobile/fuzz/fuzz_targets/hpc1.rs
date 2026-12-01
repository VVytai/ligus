//! `hpc1` credentials: the phone's reading and the relay's verification of
//! any token, no panic; a token the verifier accepts reads the same.
#![no_main]
use libfuzzer_sys::fuzz_target;
use ligus_core::tunnel::cred;

const HOST: &str = "2LGZFj2lCKlo49_pwPzGjw";

fuzz_target!(|data: &[u8]| {
    let Ok(token) = std::str::from_utf8(data) else { return };
    let key = ed25519_key();
    let verified = cred::verify(token, HOST, Some((HOST, &key)), 1_793_000_000);
    if let Ok(c) = &verified {
        assert_eq!(cred::read_own(token, HOST, &c.pk, Some(&c.pid)).as_ref(), Ok(c));
    }
    let _ = ligus_mobile::read_credential(token.to_string(), HOST.into(), vec![7u8; 32], None);
});

fn ed25519_key() -> ed25519_dalek::VerifyingKey {
    ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]).verifying_key()
}
