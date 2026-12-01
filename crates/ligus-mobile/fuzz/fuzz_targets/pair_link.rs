//! Pairing links, deep links and typed host addresses: any text, no panic,
//! and whatever parses names only safe ids and https relays.
#![no_main]
use libfuzzer_sys::fuzz_target;
use ligus_mobile::{is_safe_id, parse_deep_link, parse_pairing_link, parse_server_address, DeepLink};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else { return };
    if let Ok(o) = parse_pairing_link(text.to_string(), false) {
        if let Some(t) = o.tunnel {
            assert!(t.relay_url.starts_with("https://") || t.relay_url.starts_with("http://127.0.0.1") || t.relay_url.starts_with("http://localhost") || t.relay_url.starts_with("http://[::1]"));
            assert_eq!((t.host_static.len(), t.pairing_secret.len()), (32, 32));
        }
    }
    match parse_deep_link(text.to_string(), false) {
        Some(DeepLink::Chat { id }) | Some(DeepLink::Proposal { id }) | Some(DeepLink::Approval { rid: id }) => assert!(is_safe_id(id)),
        _ => {}
    }
    let _ = parse_server_address(text.to_string(), Some(8787));
});
