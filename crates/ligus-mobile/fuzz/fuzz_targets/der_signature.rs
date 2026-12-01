//! A platform key's DER signature: any bytes, no panic, and anything
//! returned is 64 bytes, low S, verifying.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let key: Vec<u8> = ligus_core::crypto::p256_public_key(&p256::ecdsa::SigningKey::from_slice(&[3u8; 32]).unwrap());
    if let Ok(sig) = ligus_mobile::der_to_raw_low_s(data.to_vec(), key.clone(), b"m".to_vec()) {
        assert_eq!(sig.len(), 64);
        assert!(ligus_mobile::verify_p256(key, b"m".to_vec(), sig));
    }
});
