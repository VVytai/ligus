//! The mux state machine over any sequence of frames from a host: never a
//! panic, never a send window past 2^31-1, never more than 32 streams.
#![no_main]
use libfuzzer_sys::fuzz_target;
use ligus_mobile::{MuxEvent, MuxSession};

fuzz_target!(|data: &[u8]| {
    let m = MuxSession::new();
    // A few streams open, as a phone would have.
    for _ in 0..(data.first().copied().unwrap_or(0) % 5) {
        let _ = m.open("GET".into(), "/v1/events".into(), vec![]);
    }
    // The rest: frames, each prefixed by a one-byte length.
    let mut rest = data.get(1..).unwrap_or_default();
    while let Some((&n, tail)) = rest.split_first() {
        let n = (n as usize).min(tail.len());
        let (frame, next) = tail.split_at(n);
        rest = next;
        match m.receive(frame.to_vec()) {
            MuxEvent::WindowOpened { capacity, .. } => assert!(capacity <= 16_384),
            MuxEvent::Data { bytes, .. } => assert!(!bytes.is_empty() && bytes.len() <= 16_384),
            _ => {}
        }
        for id in m.open_streams() {
            assert!(m.send_capacity(id) <= 16_384);
            let _ = m.consumed(id, n as u32);
        }
        assert!(m.open_streams().len() <= 32);
    }
});
