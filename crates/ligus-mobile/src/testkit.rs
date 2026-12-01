//! Test-only exports (`--features testkit`; built only as the
//! `ligus_mobile_testkit` host library for JVM tests, never shipped):
//!
//! * [`boundary_cases`]: the boundary-parity corpus. The parity corpus and
//!   the phone-action vectors plus seeded mutations of them (bit flips,
//!   truncations, length-field edits, JSON edits), each with the verdict the
//!   core gives when called directly here. The app's test passes every case
//!   through the bindings' `checkPhoneAction` / `checkAdmission` and must
//!   get the same verdict, refusal wording included: any difference is a
//!   fault in the FFI layer (bytes, strings, options, errors).
//! * [`SoftPasskey`]: a software WebAuthn authenticator
//!   (`ligus_core::presence::soft`), behind the app's passkey interface in
//!   tests: real ES256 assertions for a test origin.
//! * [`LoopbackHost`]: the host end of a tunnel session in process (the
//!   shared Noise responder and mux), for the app's tunnel client tests.

use std::sync::Arc;

use ligus_core::phone_action::{check_phone_action_preimage, Confirmed, PhoneAction};
use ligus_core::presence::{self, soft::SoftAuthenticator, PresenceAssertion};
use serde_json::Value;
use uuid::Uuid;

use crate::{CoreError, CoreResult};

const PARITY: &str = include_str!("../../ligus-core/tests/golden/rust_parity_v1.jsonl");
const ACTIONS: &str = include_str!("../../ligus-core/tests/golden/phone_actions_v1.jsonl");

/// One boundary case: the inputs of `check_phone_action` (`mode` "action")
/// or `check_admission` ("admission"), and the core's direct verdict:
/// `ok <eventId> <actorId>`, `ok <inviteId>`, `refuse <reason>` or
/// `badaction`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct BoundaryCase {
    pub mode: String,
    pub preimage: Vec<u8>,
    pub challenge: Option<Vec<u8>>,
    pub assertion_json: Option<String>,
    pub workspace_id: String,
    pub phone_device_id: String,
    pub account_id: String,
    pub action_json: String,
    pub device_key: Option<Vec<u8>>,
    pub expect: String,
}

/// splitmix64: the same sequence on every platform for a seed.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }
}

fn b64(s: &str) -> Vec<u8> {
    presence::unb64url(s).unwrap_or_default()
}

fn base_cases() -> Vec<BoundaryCase> {
    let mut out = Vec::new();
    for line in PARITY
        .lines()
        .chain(ACTIONS.lines())
        .filter(|l| !l.trim().is_empty())
    {
        let v: Value = serde_json::from_str(line).expect("corpus line");
        let mode = v["mode"].as_str().unwrap_or("action").to_string();
        if mode == "json" {
            continue;
        }
        let s = |k: &str| v[k].as_str().unwrap_or_default().to_string();
        let mut c = BoundaryCase {
            mode,
            preimage: b64(&s("preimage")),
            challenge: v["challenge"].as_str().map(b64),
            assertion_json: v
                .get("assertion")
                .filter(|a| !a.is_null())
                .map(|a| a.to_string()),
            workspace_id: s("workspaceId"),
            phone_device_id: s("phoneDeviceId"),
            account_id: s("accountId"),
            action_json: v.get("action").map(|a| a.to_string()).unwrap_or_default(),
            device_key: v.get("deviceKey").and_then(Value::as_str).map(b64),
            expect: String::new(),
        };
        c.expect = direct(&c);
        out.push(c);
    }
    out
}

/// The core's verdict, called directly (not through the exported wrappers).
fn direct(c: &BoundaryCase) -> String {
    let uuid = |s: &str| Uuid::parse_str(s).ok();
    if c.mode == "admission" {
        let (Some(ws), Some(phone)) = (uuid(&c.workspace_id), uuid(&c.phone_device_id)) else {
            return "invalid".into();
        };
        let Some(ch) = c
            .challenge
            .as_deref()
            .and_then(|ch| <[u8; 32]>::try_from(ch).ok())
        else {
            return "invalid".into();
        };
        return match ligus_core::admission::check_phone_admission_preimage(
            &c.preimage,
            &ch,
            ws,
            phone,
            c.device_key.as_deref(),
        ) {
            Ok((invite, _)) => format!("ok {invite}"),
            Err(why) => format!("refuse {why}"),
        };
    }
    let Ok(action) = serde_json::from_str::<PhoneAction>(&c.action_json) else {
        return "badaction".into();
    };
    let (Some(ws), Some(phone), Some(account)) = (
        uuid(&c.workspace_id),
        uuid(&c.phone_device_id),
        uuid(&c.account_id),
    ) else {
        return "invalid".into();
    };
    let ch: Option<[u8; 32]> = match c.challenge.as_deref() {
        Some(ch) => match <[u8; 32]>::try_from(ch) {
            Ok(a) => Some(a),
            Err(_) => return "invalid".into(),
        },
        None => None,
    };
    let assertion: Option<PresenceAssertion> = match c.assertion_json.as_deref() {
        Some(a) => match serde_json::from_str(a) {
            Ok(a) => Some(a),
            Err(_) => return "invalid".into(),
        },
        None => None,
    };
    let conf = ch.as_ref().map(|c| Confirmed {
        challenge: c,
        assertion: assertion.as_ref(),
    });
    match check_phone_action_preimage(&c.preimage, conf, ws, phone, account, &action) {
        Ok(r) => format!("ok {} {}", r.event_id, r.actor_id),
        Err(why) => format!("refuse {why}"),
    }
}

/// The offsets of a preimage's four length fields (scope, timestamp, stamp,
/// payload), as far as the bytes go.
fn length_fields(p: &[u8]) -> Vec<usize> {
    let mut out = Vec::new();
    let mut at = b"hive-envelope-v3\0".len() + 16 + 16 + 8 + 8 + 16;
    for _ in 0..4 {
        if at + 4 > p.len() {
            break;
        }
        out.push(at);
        let len = u32::from_le_bytes(p[at..at + 4].try_into().expect("4 bytes")) as usize;
        at = at.saturating_add(4).saturating_add(len);
    }
    out
}

fn mutate(base: &BoundaryCase, rng: &mut Rng) -> BoundaryCase {
    let mut c = base.clone();
    let p = &mut c.preimage;
    match rng.below(6) {
        0 if !p.is_empty() => {
            let i = rng.below(p.len());
            p[i] ^= 1 << rng.below(8);
        }
        1 => {
            let n = rng.below(p.len() + 1);
            p.truncate(n);
        }
        2 => {
            let fields = length_fields(p);
            if !fields.is_empty() {
                let at = fields[rng.below(fields.len())];
                let len = u32::from_le_bytes(p[at..at + 4].try_into().expect("4 bytes"));
                let delta = [1i64, -1, 2, -2, 1 << 16, -(1 << 20)][rng.below(6)];
                let edited = (len as i64 + delta).clamp(0, u32::MAX as i64) as u32;
                p[at..at + 4].copy_from_slice(&edited.to_le_bytes());
            }
        }
        3 if !p.is_empty() => {
            // A JSON edit inside the fields (past the fixed header).
            let start = 81.min(p.len());
            let i = start + rng.below(p.len() - start);
            const SUBST: &[u8] = b"\"{}[],:0-9aZ\\ \x00\xff.eE+";
            if i < p.len() {
                p[i] = SUBST[rng.below(SUBST.len())];
            }
        }
        4 => {
            // The action the phone asked for, edited: one character of its JSON.
            if !c.action_json.is_empty() {
                let mut b = c.action_json.clone().into_bytes();
                let i = rng.below(b.len());
                b[i] = b"0af-\"x1"[rng.below(7)];
                c.action_json = String::from_utf8_lossy(&b).into_owned();
            }
        }
        _ => {
            // Trailing or duplicated bytes.
            let extra = rng.below(4) + 1;
            let from = rng.below(p.len().max(1));
            let tail: Vec<u8> = p.iter().skip(from).take(extra).copied().collect();
            p.extend(if tail.is_empty() { vec![0u8] } else { tail });
        }
    }
    c.expect = direct(&c);
    c
}

/// The corpus (every base case) followed by `mutations` seeded mutations.
#[uniffi::export]
pub fn boundary_cases(seed: u64, mutations: u32) -> Vec<BoundaryCase> {
    let base = base_cases();
    let mut rng = Rng(seed);
    let mut out = base.clone();
    for _ in 0..mutations {
        let b = &base[rng.below(base.len())];
        out.push(mutate(b, &mut rng));
    }
    out
}

/// A software passkey (ES256) for an RP id and origin: real assertions,
/// no hardware. The app's passkey interface uses it in tests only.
#[derive(uniffi::Object)]
pub struct SoftPasskey {
    inner: SoftAuthenticator,
}

#[uniffi::export]
impl SoftPasskey {
    #[uniffi::constructor]
    pub fn new(rp_id: String, origin: String) -> Arc<Self> {
        let mut inner = SoftAuthenticator::es256();
        inner.rp_id = rp_id;
        inner.origin = origin;
        Arc::new(Self { inner })
    }

    /// COSE algorithm (-7).
    pub fn alg(&self) -> i32 {
        self.inner.alg()
    }

    /// 65-byte SEC1 uncompressed key.
    pub fn public_key(&self) -> Vec<u8> {
        self.inner.public_key()
    }

    /// base64url.
    pub fn credential_id(&self) -> String {
        presence::b64url(&self.inner.credential_id)
    }

    /// A `get` assertion over `challenge`, as JSON (`PresenceAssertion`).
    pub fn assert(&self, challenge: Vec<u8>) -> CoreResult<String> {
        serde_json::to_string(&self.inner.get(&challenge))
            .map_err(|_| CoreError::invalid("assertion"))
    }
}

// ── An in-process host for the app's tunnel tests ───────────────────────────

use std::collections::HashMap;
use std::sync::Mutex;

use ligus_core::tunnel::frame::{self, Frame, RequestHead, ResponseHead};
use ligus_core::tunnel::noise;

struct HostStream {
    head: RequestHead,
    body: Vec<u8>,
    /// Response bytes not yet sent (the phone's window was full).
    pending: Vec<u8>,
    /// Send FIN once `pending` is empty.
    fin_after: bool,
    send_window: u64,
    sse: bool,
}

#[derive(Default)]
struct HostState {
    hs: Option<snow::HandshakeState>,
    tr: Option<snow::TransportState>,
    streams: HashMap<u32, HostStream>,
    /// Events published so far (ids 1..=events).
    events: u64,
    requests: u64,
}

/// The host end of a tunnel session, in process: the shared Noise
/// responder and mux frames, with a few routes to drive the app's tunnel
/// client in JVM tests (`GET /v1/health`; `GET /v1/events`, server-sent
/// events from `Last-Event-ID`; `POST /v1/echo`; `GET /v1/big?n=<bytes>`).
/// It honours the phone's flow control. Not the real `ligus serve`
/// connector: the nightly interop job runs that one.
#[derive(uniffi::Object)]
pub struct LoopbackHost {
    state: Mutex<HostState>,
}

fn host_err(what: &str) -> CoreError {
    CoreError::refused(what)
}

impl HostState {
    fn seal(&mut self, f: Frame) -> CoreResult<Vec<u8>> {
        let tr = self.tr.as_mut().ok_or_else(|| host_err("no session"))?;
        let pt = f.encode();
        let mut out = vec![0u8; pt.len() + 16];
        let n = tr
            .write_message(&pt, &mut out)
            .map_err(|_| host_err("encrypt"))?;
        out.truncate(n);
        Ok(out)
    }

    fn respond(
        &mut self,
        id: u32,
        status: u16,
        content_type: &str,
        body: Vec<u8>,
        keep_open: bool,
    ) -> CoreResult<Vec<Vec<u8>>> {
        let head = ResponseHead {
            status,
            headers: vec![("content-type".into(), content_type.into())],
        };
        let mut out = vec![self.seal(Frame::response(id, &head))?];
        if let Some(s) = self.streams.get_mut(&id) {
            s.pending.extend(body);
            s.fin_after = !keep_open;
        }
        out.extend(self.flush(id)?);
        Ok(out)
    }

    fn flush(&mut self, id: u32) -> CoreResult<Vec<Vec<u8>>> {
        let mut frames = Vec::new();
        let mut done = false;
        if let Some(s) = self.streams.get_mut(&id) {
            while !s.pending.is_empty() && s.send_window > 0 {
                let n = s
                    .pending
                    .len()
                    .min(frame::MAX_DATA)
                    .min(s.send_window as usize);
                let chunk: Vec<u8> = s.pending.drain(..n).collect();
                s.send_window -= n as u64;
                frames.push(Frame::data(id, &chunk));
            }
            if s.pending.is_empty() && s.fin_after {
                frames.push(Frame::fin(id));
                done = true;
            }
        }
        if done {
            self.streams.remove(&id);
        }
        frames.into_iter().map(|f| self.seal(f)).collect()
    }

    fn sse_event(n: u64) -> Vec<u8> {
        format!("id: {n}\nevent: test\ndata: {{\"n\":{n}}}\n\n").into_bytes()
    }

    fn route(&mut self, id: u32) -> CoreResult<Vec<Vec<u8>>> {
        let (method, path, body, last) = {
            let s = self.streams.get(&id).ok_or_else(|| host_err("no stream"))?;
            let last = s
                .head
                .headers
                .iter()
                .find(|(n, _)| n == "last-event-id")
                .and_then(|(_, v)| v.parse::<u64>().ok());
            (
                s.head.method.clone(),
                s.head.path.clone(),
                s.body.clone(),
                last,
            )
        };
        self.requests += 1;
        match (method.as_str(), path.split('?').next().unwrap_or_default()) {
            ("GET", "/v1/health") => self.respond(
                id,
                200,
                "application/json",
                br#"{"ok":true}"#.to_vec(),
                false,
            ),
            ("POST", "/v1/echo") => self.respond(id, 200, "application/octet-stream", body, false),
            ("GET", "/v1/big") => {
                let n: usize = path
                    .split("n=")
                    .nth(1)
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0)
                    .min(16 << 20);
                self.respond(
                    id,
                    200,
                    "application/octet-stream",
                    (0..n).map(|i| (i % 251) as u8).collect(),
                    false,
                )
            }
            ("GET", "/v1/events") => {
                if let Some(s) = self.streams.get_mut(&id) {
                    s.sse = true;
                }
                let from = last.unwrap_or(0) + 1;
                let backlog: Vec<u8> = (from..=self.events).flat_map(Self::sse_event).collect();
                self.respond(id, 200, "text/event-stream", backlog, true)
            }
            _ => self.respond(
                id,
                404,
                "application/json",
                br#"{"error":"not_found"}"#.to_vec(),
                false,
            ),
        }
    }
}

#[uniffi::export]
impl LoopbackHost {
    /// A host with this static key and id; `psk` for an enrollment
    /// handshake. It starts with two published events.
    #[uniffi::constructor]
    pub fn new(
        host_static_private: Vec<u8>,
        host_id: String,
        psk: Option<Vec<u8>>,
    ) -> CoreResult<Arc<Self>> {
        let sp: [u8; 32] = crate::fixed("host static key", &host_static_private)?;
        let psk: Option<[u8; 32]> = psk.as_deref().map(|p| crate::fixed("psk", p)).transpose()?;
        let hs =
            noise::responder(&sp, &host_id, psk.as_ref()).map_err(|_| host_err("responder"))?;
        Ok(Arc::new(Self {
            state: Mutex::new(HostState {
                hs: Some(hs),
                events: 2,
                ..Default::default()
            }),
        }))
    }

    /// Read the phone's message 1; returns its payload.
    pub fn accept_message1(&self, message: Vec<u8>) -> CoreResult<Vec<u8>> {
        let mut st = self.state.lock().map_err(|_| host_err("state"))?;
        let hs = st.hs.as_mut().ok_or_else(|| host_err("handshake"))?;
        let mut out = vec![0u8; noise::MAX_MSG];
        let n = hs
            .read_message(&message, &mut out)
            .map_err(|_| host_err("message 1"))?;
        out.truncate(n);
        Ok(out)
    }

    /// Message 2 with `payload`; the session is then up.
    pub fn reply_message2(&self, payload: Vec<u8>) -> CoreResult<Vec<u8>> {
        let mut st = self.state.lock().map_err(|_| host_err("state"))?;
        let mut hs = st.hs.take().ok_or_else(|| host_err("handshake"))?;
        let mut out = vec![0u8; noise::MAX_MSG];
        let n = hs
            .write_message(&payload, &mut out)
            .map_err(|_| host_err("message 2"))?;
        out.truncate(n);
        st.tr = Some(
            hs.into_transport_mode()
                .map_err(|_| host_err("transport"))?,
        );
        Ok(out)
    }

    /// One transport message from the phone; returns the messages to send back.
    pub fn handle(&self, message: Vec<u8>) -> CoreResult<Vec<Vec<u8>>> {
        let mut st = self.state.lock().map_err(|_| host_err("state"))?;
        let tr = st.tr.as_mut().ok_or_else(|| host_err("no session"))?;
        let mut pt = vec![0u8; message.len()];
        let n = tr
            .read_message(&message, &mut pt)
            .map_err(|_| host_err("decrypt"))?;
        pt.truncate(n);
        let f = Frame::decode(&pt).map_err(|_| host_err("short frame"))?;
        let id = f.stream;
        match f.ty {
            frame::PING => Ok(vec![st.seal(Frame::pong(&f.payload))?]),
            frame::OPEN => {
                let head: RequestHead =
                    serde_json::from_slice(&f.payload).map_err(|_| host_err("head"))?;
                st.streams.insert(
                    id,
                    HostStream {
                        head,
                        body: Vec::new(),
                        pending: Vec::new(),
                        fin_after: false,
                        send_window: frame::INITIAL_WINDOW as u64,
                        sse: false,
                    },
                );
                Ok(vec![])
            }
            frame::DATA => {
                if let Some(s) = st.streams.get_mut(&id) {
                    s.body.extend_from_slice(&f.payload);
                }
                // Give the phone its window back as the body arrives.
                Ok(vec![st.seal(Frame::window(id, f.payload.len() as u32))?])
            }
            frame::FIN => st.route(id),
            frame::WINDOW => {
                if let (Some(s), Some(inc)) = (st.streams.get_mut(&id), f.code()) {
                    s.send_window += inc as u64;
                }
                st.flush(id)
            }
            frame::RESET => {
                st.streams.remove(&id);
                Ok(vec![])
            }
            _ => Ok(vec![]),
        }
    }

    /// Publish one more event to every open `/v1/events` stream.
    pub fn publish_event(&self) -> CoreResult<Vec<Vec<u8>>> {
        let mut st = self.state.lock().map_err(|_| host_err("state"))?;
        st.events += 1;
        let ev = HostState::sse_event(st.events);
        let ids: Vec<u32> = st
            .streams
            .iter()
            .filter(|(_, s)| s.sse)
            .map(|(id, _)| *id)
            .collect();
        let mut out = Vec::new();
        for id in ids {
            if let Some(s) = st.streams.get_mut(&id) {
                s.pending.extend_from_slice(&ev);
            }
            out.extend(st.flush(id)?);
        }
        Ok(out)
    }

    /// A GOAWAY with `code` (0 normal, 1 revoked, 3 lifetime, …).
    pub fn goaway(&self, code: u32) -> CoreResult<Vec<u8>> {
        let mut st = self.state.lock().map_err(|_| host_err("state"))?;
        st.seal(Frame::goaway(code, ""))
    }

    /// Requests routed so far, and streams still open.
    pub fn requests(&self) -> u64 {
        self.state.lock().map(|s| s.requests).unwrap_or(0)
    }
    pub fn open_streams(&self) -> u32 {
        self.state
            .lock()
            .map(|s| s.streams.len() as u32)
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_corpus_is_deterministic_and_the_exports_agree() {
        let a = boundary_cases(7, 500);
        assert_eq!(a, boundary_cases(7, 500));
        assert_ne!(a, boundary_cases(8, 500));
        let mut refusals = std::collections::BTreeSet::new();
        for c in &a {
            let got = if c.mode == "admission" {
                match crate::check_admission(
                    c.preimage.clone(),
                    c.challenge.clone().unwrap_or_default(),
                    c.workspace_id.clone(),
                    c.phone_device_id.clone(),
                    c.device_key.clone(),
                ) {
                    Ok(t) => format!("ok {}", t.invite_id),
                    Err(CoreError::Refused { reason }) => format!("refuse {reason}"),
                    Err(CoreError::Invalid { .. }) => "invalid".into(),
                }
            } else {
                let confirmed = c.challenge.clone().map(|ch| crate::PresenceConfirmation {
                    challenge: ch,
                    assertion_json: c.assertion_json.clone(),
                });
                match crate::check_phone_action(
                    c.preimage.clone(),
                    confirmed,
                    c.workspace_id.clone(),
                    c.phone_device_id.clone(),
                    c.account_id.clone(),
                    c.action_json.clone(),
                ) {
                    Ok(r) => format!("ok {} {}", r.event_id, r.actor_id),
                    Err(CoreError::Refused { reason }) => format!("refuse {reason}"),
                    Err(CoreError::Invalid { what }) if what == "phone action" => {
                        "badaction".into()
                    }
                    Err(CoreError::Invalid { .. }) => "invalid".into(),
                }
            };
            assert_eq!(got, c.expect);
            refusals.insert(c.expect.split(' ').take(2).collect::<Vec<_>>().join(" "));
        }
        assert!(
            refusals.len() > 10,
            "the mutations reach many refusals: {refusals:?}"
        );
    }

    #[test]
    fn the_loopback_host_serves_the_phone_core() {
        use crate::{generate_tunnel_keys, MuxEvent, MuxSession, NoiseHandshake};
        let host_priv = [5u8; 32];
        let hid = "2LGZFj2lCKlo49_pwPzGjw".to_string();
        let host = LoopbackHost::new(host_priv.to_vec(), hid.clone(), None).unwrap();
        let keys = generate_tunnel_keys().unwrap();
        let hs = NoiseHandshake::session(
            keys.static_private,
            ligus_core::tunnel::x25519_pub(&host_priv).to_vec(),
            hid,
        )
        .unwrap();
        host.accept_message1(hs.write_message1(b"{\"v\":1}".to_vec()).unwrap())
            .unwrap();
        hs.read_message2(host.reply_message2(b"{\"v\":1}".to_vec()).unwrap())
            .unwrap();
        let tr = hs.transport().unwrap();
        let mux = MuxSession::new();
        let send = |f: Vec<u8>| -> Vec<MuxEvent> {
            host.handle(tr.encrypt(f).unwrap())
                .unwrap()
                .into_iter()
                .map(|w| mux.receive(tr.decrypt(w).unwrap()))
                .collect()
        };
        let o = mux
            .open("GET".into(), "/v1/big?n=600000".into(), vec![])
            .unwrap();
        assert!(send(o.frame).is_empty());
        let mut got = 0usize;
        let mut events = send(mux.fin(o.stream_id).unwrap());
        let mut fin = false;
        while !fin {
            let mut next = vec![];
            for e in events {
                match e {
                    MuxEvent::Data { bytes, .. } => {
                        got += bytes.len();
                        if let Some(w) = mux.consumed(o.stream_id, bytes.len() as u32) {
                            next.extend(send(w));
                        }
                    }
                    MuxEvent::Fin { .. } => fin = true,
                    MuxEvent::Response { status, .. } => assert_eq!(status, 200),
                    e => panic!("{e:?}"),
                }
            }
            assert!(fin || !next.is_empty(), "stalled at {got}");
            events = next;
        }
        assert_eq!(got, 600_000, "flow control carried the whole body");
    }

    #[test]
    fn a_soft_passkey_assertion_verifies_locally() {
        let p = SoftPasskey::new("example.org".into(), "android:apk-key-hash:test".into());
        let challenge = vec![3u8; 32];
        let a = p.assert(challenge.clone()).unwrap();
        crate::check_assertion_locally(
            a,
            crate::PasskeyPublicKey {
                alg: p.alg(),
                public_key: p.public_key(),
            },
            challenge,
            "example.org".into(),
            vec!["android:apk-key-hash:test".into()],
            true,
        )
        .unwrap();
    }
}
