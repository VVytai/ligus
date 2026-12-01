//! Opening a push: any `ct` text, no panic; a forged one never opens.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(ct) = std::str::from_utf8(data) else { return };
    let r = ligus_mobile::push_open(vec![5u8; 32], "2LGZFj2lCKlo49_pwPzGjw".into(), "lg7S2X1oS18S3AUMgTzRgQ".into(), ct.to_string(), 1_793_000_100, None);
    // Without the key, a fuzzer can't forge a tag.
    assert!(r.is_err());
});
