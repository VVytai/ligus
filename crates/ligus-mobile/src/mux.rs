//! The phone's side of the stream mux (§8) and HTTP over it (§9), as a
//! state machine without I/O. The app opens a stream per request, sends
//! the frames this returns through the Noise transport, and hands every
//! decrypted frame to [`MuxSession::receive`], which validates it (framing,
//! direction, stream state, flow control) and says what happened.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use ligus_core::tunnel::frame::{self, goaway, reset, Frame, RequestHead, ResponseHead};

use crate::{CoreError, CoreResult};

/// The largest send window a WINDOW may raise a stream to (§8).
const MAX_WINDOW: u64 = (1 << 31) - 1;
/// Longest reason a RESET or GOAWAY carries that the app is shown.
const MAX_REASON: usize = 256;

/// One header, name lower-case.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Header {
    pub name: String,
    pub value: String,
}

/// A new stream and its OPEN frame.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct OpenedStream {
    pub stream_id: u32,
    pub frame: Vec<u8>,
}

/// What a received frame meant.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum MuxEvent {
    /// The response head of a request.
    Response {
        stream_id: u32,
        status: u16,
        headers: Vec<Header>,
    },
    /// Body bytes. Call [`MuxSession::consumed`] once the app has taken
    /// them, and send the WINDOW frame it may return.
    Data {
        stream_id: u32,
        bytes: Vec<u8>,
    },
    /// The host finished its half of the stream (the body is complete).
    Fin {
        stream_id: u32,
    },
    /// The host aborted the stream.
    Reset {
        stream_id: u32,
        code: u32,
        reason: String,
    },
    /// The stream's send window grew; `capacity` bytes may go now.
    WindowOpened {
        stream_id: u32,
        capacity: u32,
    },
    /// Send `reply` (the PONG).
    Ping {
        reply: Vec<u8>,
    },
    Pong {
        data: Vec<u8>,
    },
    /// The host is closing the session after flushing.
    GoAway {
        code: u32,
        reason: String,
    },
    /// A frame for a closed or unknown stream, or of an unknown type.
    Ignored,
    /// The host broke the protocol: send `reply` (RESET on that stream, or
    /// GOAWAY on the session). With `fatal`, close the session after it.
    Violation {
        stream_id: u32,
        reply: Vec<u8>,
        fatal: bool,
        reason: String,
    },
}

#[derive(Debug, Default)]
struct Stream {
    /// Bytes the phone may still send (the host's window for it).
    send_window: u64,
    /// Bytes the host may still send before a WINDOW from the phone.
    recv_window: u64,
    /// Bytes the app took since the last WINDOW the phone sent.
    unacked: u64,
    response: bool,
    local_fin: bool,
    remote_fin: bool,
}

#[derive(Debug, Default)]
struct State {
    next_id: u32,
    streams: HashMap<u32, Stream>,
    gone_away: bool,
}

/// The phone's stream mux for one Noise session.
#[derive(uniffi::Object)]
pub struct MuxSession {
    state: Mutex<State>,
}

impl Default for MuxSession {
    fn default() -> Self {
        Self {
            state: Mutex::new(State {
                next_id: 1,
                ..Default::default()
            }),
        }
    }
}

fn reason_of(payload: &[u8]) -> String {
    let r = String::from_utf8_lossy(payload.get(4..).unwrap_or_default());
    r.chars()
        .filter(|c| !c.is_control())
        .take(MAX_REASON)
        .collect()
}

fn violation_stream(stream_id: u32, why: &str) -> MuxEvent {
    MuxEvent::Violation {
        stream_id,
        reply: Frame::reset(stream_id, reset::PROTOCOL, why).encode(),
        fatal: false,
        reason: why.to_string(),
    }
}

fn violation_session(why: &str) -> MuxEvent {
    MuxEvent::Violation {
        stream_id: 0,
        reply: Frame::goaway(goaway::PROTOCOL, why).encode(),
        fatal: true,
        reason: why.to_string(),
    }
}

impl MuxSession {
    fn lock(&self) -> CoreResult<std::sync::MutexGuard<'_, State>> {
        self.state
            .lock()
            .map_err(|_| CoreError::invalid("mux state"))
    }
}

fn close_if_done(st: &mut State, id: u32) {
    if st
        .streams
        .get(&id)
        .is_some_and(|s| s.local_fin && s.remote_fin)
    {
        st.streams.remove(&id);
    }
}

#[uniffi::export]
impl MuxSession {
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Open a request stream: `path` is the request target (path and query,
    /// starting with `/v1/`), headers lower-cased with hop-by-hop ones
    /// dropped. At most 32 streams are open at once.
    pub fn open(
        &self,
        method: String,
        path: String,
        headers: Vec<Header>,
    ) -> CoreResult<OpenedStream> {
        let mut st = self.lock()?;
        if st.gone_away {
            return Err(CoreError::refused("the session is closing"));
        }
        if st.streams.len() >= frame::MAX_STREAMS {
            return Err(CoreError::refused("too many open streams"));
        }
        if !path.starts_with("/v1/") || path.chars().any(|c| c.is_control() || c == ' ' || c == '#')
        {
            return Err(CoreError::invalid("request path"));
        }
        if method.is_empty() || !method.bytes().all(|b| b.is_ascii_uppercase()) {
            return Err(CoreError::invalid("request method"));
        }
        let headers: Vec<(String, String)> = headers
            .into_iter()
            .map(|h| (h.name.to_ascii_lowercase(), h.value))
            .filter(|(n, _)| !frame::is_hop_by_hop(n))
            .collect();
        if headers.iter().any(|(n, v)| {
            n.is_empty()
                || n.chars().any(|c| c.is_control() || c == ':' || c == ' ')
                || v.chars().any(|c| c == '\r' || c == '\n' || c == '\0')
        }) {
            return Err(CoreError::invalid("request header"));
        }
        let head = RequestHead {
            method,
            path,
            headers,
        };
        let payload = serde_json::to_vec(&head).map_err(|_| CoreError::invalid("request head"))?;
        if payload.len() > frame::MAX_HEAD {
            return Err(CoreError::invalid("request head (too large)"));
        }
        let id = st.next_id;
        st.next_id = id
            .checked_add(2)
            .ok_or_else(|| CoreError::refused("stream ids exhausted"))?;
        st.streams.insert(
            id,
            Stream {
                send_window: frame::INITIAL_WINDOW as u64,
                recv_window: frame::INITIAL_WINDOW as u64,
                ..Default::default()
            },
        );
        Ok(OpenedStream {
            stream_id: id,
            frame: Frame::new(frame::OPEN, id, payload).encode(),
        })
    }

    /// How many body bytes may go on `stream_id` now in one DATA frame (0:
    /// wait for WINDOW).
    pub fn send_capacity(&self, stream_id: u32) -> u32 {
        self.lock()
            .ok()
            .and_then(|st| {
                st.streams
                    .get(&stream_id)
                    .filter(|s| !s.local_fin)
                    .map(|s| s.send_window.min(frame::MAX_DATA as u64) as u32)
            })
            .unwrap_or(0)
    }

    /// One DATA frame of 1..=[`MuxSession::send_capacity`] body bytes.
    pub fn data(&self, stream_id: u32, bytes: Vec<u8>) -> CoreResult<Vec<u8>> {
        let mut st = self.lock()?;
        let s = st
            .streams
            .get_mut(&stream_id)
            .ok_or_else(|| CoreError::refused("no such stream"))?;
        if s.local_fin {
            return Err(CoreError::refused("the request body is finished"));
        }
        if bytes.is_empty() || bytes.len() > frame::MAX_DATA || bytes.len() as u64 > s.send_window {
            return Err(CoreError::invalid("DATA size (outside the send window)"));
        }
        s.send_window -= bytes.len() as u64;
        Ok(Frame::data(stream_id, &bytes).encode())
    }

    /// FIN: the request body is complete.
    pub fn fin(&self, stream_id: u32) -> CoreResult<Vec<u8>> {
        let mut st = self.lock()?;
        let s = st
            .streams
            .get_mut(&stream_id)
            .ok_or_else(|| CoreError::refused("no such stream"))?;
        if s.local_fin {
            return Err(CoreError::refused("the request body is finished"));
        }
        s.local_fin = true;
        close_if_done(&mut st, stream_id);
        Ok(Frame::fin(stream_id).encode())
    }

    /// Cancel a stream (an SSE the app no longer reads): RESET `cancel`.
    /// `None` when the stream is already closed.
    pub fn cancel(&self, stream_id: u32) -> Option<Vec<u8>> {
        let mut st = self.lock().ok()?;
        st.streams
            .remove(&stream_id)
            .map(|_| Frame::reset(stream_id, reset::CANCEL, "").encode())
    }

    /// The app took `n` body bytes of `stream_id`: once half the window is
    /// taken, the WINDOW frame to send.
    pub fn consumed(&self, stream_id: u32, n: u32) -> Option<Vec<u8>> {
        let mut st = self.lock().ok()?;
        let s = st.streams.get_mut(&stream_id)?;
        if s.remote_fin {
            return None;
        }
        s.unacked = s.unacked.saturating_add(n as u64);
        if s.unacked >= frame::INITIAL_WINDOW as u64 / 2 {
            let inc = s.unacked.min(MAX_WINDOW) as u32;
            s.unacked -= inc as u64;
            s.recv_window += inc as u64;
            return Some(Frame::window(stream_id, inc).encode());
        }
        None
    }

    /// A PING frame with these 8 bytes.
    pub fn ping(&self, data: Vec<u8>) -> CoreResult<Vec<u8>> {
        let d: [u8; 8] = crate::fixed("ping data", &data)?;
        Ok(Frame::ping(d).encode())
    }

    /// A GOAWAY `normal` (the phone is leaving).
    pub fn goaway(&self) -> Vec<u8> {
        if let Ok(mut st) = self.lock() {
            st.gone_away = true;
        }
        Frame::goaway(goaway::NORMAL, "").encode()
    }

    /// Streams still open.
    pub fn open_streams(&self) -> Vec<u32> {
        let mut v: Vec<u32> = self
            .lock()
            .map(|st| st.streams.keys().copied().collect())
            .unwrap_or_default();
        v.sort_unstable();
        v
    }

    /// Read one decrypted frame from the host.
    pub fn receive(&self, frame_bytes: Vec<u8>) -> MuxEvent {
        let Ok(mut st) = self.lock() else {
            return violation_session("internal");
        };
        let Ok(f) = Frame::decode(&frame_bytes) else {
            return violation_session("short frame");
        };
        let id = f.stream;
        match f.ty {
            frame::PING | frame::PONG | frame::GOAWAY if id != 0 => {
                violation_session("a session frame on a stream")
            }
            frame::PING => match <[u8; 8]>::try_from(f.payload.as_slice()) {
                Ok(d) => MuxEvent::Ping {
                    reply: Frame::pong(&d).encode(),
                },
                Err(_) => violation_session("bad PING"),
            },
            frame::PONG if f.payload.len() == 8 => MuxEvent::Pong { data: f.payload },
            frame::PONG => violation_session("bad PONG"),
            frame::GOAWAY => match f.code() {
                Some(code) => {
                    st.gone_away = true;
                    MuxEvent::GoAway {
                        code,
                        reason: reason_of(&f.payload),
                    }
                }
                None => violation_session("bad GOAWAY"),
            },
            frame::OPEN
            | frame::DATA
            | frame::FIN
            | frame::RESET
            | frame::RESPONSE
            | frame::WINDOW
                if id == 0 =>
            {
                violation_session("a stream frame on stream 0")
            }
            frame::OPEN => {
                // Host-initiated streams don't exist in v1.
                MuxEvent::Violation {
                    stream_id: id,
                    reply: Frame::reset(id, reset::REFUSED, "").encode(),
                    fatal: false,
                    reason: "OPEN from the host".into(),
                }
            }
            frame::RESPONSE => {
                let Some(s) = st.streams.get_mut(&id) else {
                    return MuxEvent::Ignored;
                };
                if s.response {
                    st.streams.remove(&id);
                    return violation_stream(id, "a second RESPONSE");
                }
                let head: Option<ResponseHead> = (f.payload.len() <= frame::MAX_HEAD)
                    .then(|| serde_json::from_slice(&f.payload).ok())
                    .flatten();
                let Some(head) = head.filter(|h| (100..=599).contains(&h.status)) else {
                    st.streams.remove(&id);
                    return violation_stream(id, "bad response head");
                };
                s.response = true;
                let headers = head
                    .headers
                    .into_iter()
                    .map(|(n, v)| (n.to_ascii_lowercase(), v))
                    .filter(|(n, _)| !frame::is_hop_by_hop(n))
                    .map(|(name, value)| Header { name, value })
                    .collect();
                MuxEvent::Response {
                    stream_id: id,
                    status: head.status,
                    headers,
                }
            }
            frame::DATA => {
                let Some(s) = st.streams.get_mut(&id) else {
                    return MuxEvent::Ignored;
                };
                if !s.response
                    || s.remote_fin
                    || f.payload.is_empty()
                    || f.payload.len() > frame::MAX_DATA
                {
                    st.streams.remove(&id);
                    return violation_stream(id, "DATA out of place");
                }
                if f.payload.len() as u64 > s.recv_window {
                    st.streams.remove(&id);
                    return MuxEvent::Violation {
                        stream_id: id,
                        reply: Frame::reset(id, reset::FLOW_CONTROL, "").encode(),
                        fatal: false,
                        reason: "DATA beyond the window".into(),
                    };
                }
                s.recv_window -= f.payload.len() as u64;
                MuxEvent::Data {
                    stream_id: id,
                    bytes: f.payload,
                }
            }
            frame::FIN => {
                let Some(s) = st.streams.get_mut(&id) else {
                    return MuxEvent::Ignored;
                };
                if !s.response || s.remote_fin || !f.payload.is_empty() {
                    st.streams.remove(&id);
                    return violation_stream(id, "FIN out of place");
                }
                s.remote_fin = true;
                close_if_done(&mut st, id);
                MuxEvent::Fin { stream_id: id }
            }
            frame::RESET => {
                if st.streams.remove(&id).is_none() {
                    return MuxEvent::Ignored;
                }
                MuxEvent::Reset {
                    stream_id: id,
                    code: f.code().unwrap_or(reset::PROTOCOL),
                    reason: reason_of(&f.payload),
                }
            }
            frame::WINDOW => {
                let Some(s) = st.streams.get_mut(&id) else {
                    return MuxEvent::Ignored;
                };
                let inc = match (f.payload.len(), f.code()) {
                    (4, Some(inc)) if inc >= 1 && (inc as u64) <= MAX_WINDOW => inc as u64,
                    _ => {
                        st.streams.remove(&id);
                        return violation_stream(id, "bad WINDOW");
                    }
                };
                if s.send_window + inc > MAX_WINDOW {
                    st.streams.remove(&id);
                    return MuxEvent::Violation {
                        stream_id: id,
                        reply: Frame::reset(id, reset::FLOW_CONTROL, "").encode(),
                        fatal: false,
                        reason: "WINDOW past 2^31-1".into(),
                    };
                }
                s.send_window += inc;
                let capacity = if s.local_fin {
                    0
                } else {
                    s.send_window.min(frame::MAX_DATA as u64) as u32
                };
                MuxEvent::WindowOpened {
                    stream_id: id,
                    capacity,
                }
            }
            _ => MuxEvent::Ignored,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(id: u32) -> Vec<u8> {
        Frame::response(
            id,
            &ResponseHead {
                status: 200,
                headers: vec![
                    ("content-type".into(), "text/event-stream".into()),
                    ("Connection".into(), "x".into()),
                ],
            },
        )
        .encode()
    }

    #[test]
    fn a_request_and_its_response() {
        let m = MuxSession::new();
        let o = m
            .open(
                "GET".into(),
                "/v1/health".into(),
                vec![
                    Header {
                        name: "Accept".into(),
                        value: "*/*".into(),
                    },
                    Header {
                        name: "host".into(),
                        value: "x".into(),
                    },
                ],
            )
            .unwrap();
        assert_eq!(o.stream_id, 1);
        let f = Frame::decode(&o.frame).unwrap();
        assert_eq!(f.ty, frame::OPEN);
        assert_eq!(
            String::from_utf8(f.payload).unwrap(),
            r#"{"method":"GET","path":"/v1/health","headers":[["accept","*/*"]]}"#
        );
        assert_eq!(Frame::decode(&m.fin(1).unwrap()).unwrap().ty, frame::FIN);
        match m.receive(response(1)) {
            MuxEvent::Response {
                status, headers, ..
            } => {
                assert_eq!(status, 200);
                assert_eq!(
                    headers,
                    vec![Header {
                        name: "content-type".into(),
                        value: "text/event-stream".into()
                    }]
                );
            }
            e => panic!("{e:?}"),
        }
        assert_eq!(
            m.receive(Frame::data(1, b"ok").encode()),
            MuxEvent::Data {
                stream_id: 1,
                bytes: b"ok".to_vec()
            }
        );
        assert_eq!(
            m.receive(Frame::fin(1).encode()),
            MuxEvent::Fin { stream_id: 1 }
        );
        assert!(m.open_streams().is_empty(), "both halves finished: closed");
        assert_eq!(
            m.receive(Frame::data(1, b"late").encode()),
            MuxEvent::Ignored
        );
        assert_eq!(
            m.open("GET".into(), "/v1/x".into(), vec![])
                .unwrap()
                .stream_id,
            3
        );
    }

    #[test]
    fn data_beyond_the_window_is_reset_flow_control() {
        let m = MuxSession::new();
        m.open("GET".into(), "/v1/events".into(), vec![]).unwrap();
        m.receive(response(1));
        let chunk = vec![0u8; frame::MAX_DATA];
        for _ in 0..(frame::INITIAL_WINDOW as usize / frame::MAX_DATA) {
            assert!(matches!(
                m.receive(Frame::data(1, &chunk).encode()),
                MuxEvent::Data { .. }
            ));
        }
        match m.receive(Frame::data(1, b"x").encode()) {
            MuxEvent::Violation {
                reply,
                fatal: false,
                ..
            } => {
                let r = Frame::decode(&reply).unwrap();
                assert_eq!((r.ty, r.code()), (frame::RESET, Some(reset::FLOW_CONTROL)));
            }
            e => panic!("{e:?}"),
        }
    }

    #[test]
    fn consuming_half_the_window_sends_window() {
        let m = MuxSession::new();
        m.open("GET".into(), "/v1/events".into(), vec![]).unwrap();
        m.receive(response(1));
        assert_eq!(m.consumed(1, 1000), None);
        let w = m.consumed(1, frame::INITIAL_WINDOW / 2).unwrap();
        let f = Frame::decode(&w).unwrap();
        assert_eq!(
            (f.ty, f.code()),
            (frame::WINDOW, Some(frame::INITIAL_WINDOW / 2 + 1000))
        );
    }

    #[test]
    fn sending_respects_the_window_and_window_overflow_resets() {
        let m = MuxSession::new();
        m.open("POST".into(), "/v1/x".into(), vec![]).unwrap();
        assert_eq!(m.send_capacity(1), frame::MAX_DATA as u32);
        let chunk = vec![1u8; frame::MAX_DATA];
        for _ in 0..(frame::INITIAL_WINDOW as usize / frame::MAX_DATA) {
            m.data(1, chunk.clone()).unwrap();
        }
        assert_eq!(m.send_capacity(1), 0);
        assert!(m.data(1, vec![1]).is_err());
        assert!(m.data(1, vec![]).is_err());
        assert_eq!(
            m.receive(Frame::window(1, 10).encode()),
            MuxEvent::WindowOpened {
                stream_id: 1,
                capacity: 10
            }
        );
        match m.receive(Frame::window(1, (1 << 31) - 1).encode()) {
            MuxEvent::Violation { reply, .. } => assert_eq!(
                Frame::decode(&reply).unwrap().code(),
                Some(reset::FLOW_CONTROL)
            ),
            e => panic!("{e:?}"),
        }
    }

    #[test]
    fn malformed_frames_are_refused() {
        let m = MuxSession::new();
        assert!(matches!(
            m.receive(vec![1, 0, 0]),
            MuxEvent::Violation { fatal: true, .. }
        ));
        assert!(matches!(
            m.receive(
                Frame::open(
                    2,
                    &RequestHead {
                        method: "GET".into(),
                        path: "/v1/x".into(),
                        headers: vec![]
                    }
                )
                .encode()
            ),
            MuxEvent::Violation {
                stream_id: 2,
                fatal: false,
                ..
            }
        ));
        assert_eq!(
            m.receive(Frame::new(0x7f, 1, vec![]).encode()),
            MuxEvent::Ignored,
            "unknown types are ignored"
        );
        m.open("GET".into(), "/v1/x".into(), vec![]).unwrap();
        assert!(matches!(
            m.receive(Frame::data(1, b"before head").encode()),
            MuxEvent::Violation { stream_id: 1, .. }
        ));
        m.open("GET".into(), "/v1/x".into(), vec![]).unwrap();
        assert!(matches!(
            m.receive(Frame::new(frame::RESPONSE, 3, b"{not json".to_vec()).encode()),
            MuxEvent::Violation { stream_id: 3, .. }
        ));
        match m.receive(Frame::ping(*b"12345678").encode()) {
            MuxEvent::Ping { reply } => {
                assert_eq!(Frame::decode(&reply).unwrap(), Frame::pong(b"12345678"))
            }
            e => panic!("{e:?}"),
        }
        assert!(matches!(
            m.receive(Frame::new(frame::PING, 1, b"12345678".to_vec()).encode()),
            MuxEvent::Violation { fatal: true, .. }
        ));
        assert!(m.open("GET".into(), "/etc/passwd".into(), vec![]).is_err());
        assert!(m
            .open(
                "GET".into(),
                "/v1/x".into(),
                vec![Header {
                    name: "x".into(),
                    value: "a\r\nb".into()
                }]
            )
            .is_err());
    }

    #[test]
    fn at_most_32_streams() {
        let m = MuxSession::new();
        for _ in 0..frame::MAX_STREAMS {
            m.open("GET".into(), "/v1/events".into(), vec![]).unwrap();
        }
        assert!(m.open("GET".into(), "/v1/events".into(), vec![]).is_err());
        assert!(m.cancel(1).is_some());
        assert!(m.open("GET".into(), "/v1/events".into(), vec![]).is_ok());
    }
}
