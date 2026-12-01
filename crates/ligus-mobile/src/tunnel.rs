//! The phone's side of the relay tunnel (`docs/relay-tunnel.md`): its
//! software keys, the relay-layer messages it sends and reads, the Noise
//! initiator and transport, the enrollment's messages, its own credential,
//! and opening an end-to-end encrypted push.
//!
//! The app holds the WebSocket. It sends what these functions build and
//! hands every message it receives to them before acting on it.

use std::sync::{Arc, Mutex};

use ed25519_dalek::{Signer, SigningKey};
use ligus_core::tunnel::{self as wire, b64u, b64u_fixed, cred, is_id22, noise, push};
use serde_json::{json, Value};
use zeroize::{Zeroize, Zeroizing};

use crate::identity::secret;
use crate::{fixed, CoreError, CoreResult};

/// The WebSocket subprotocol every tunnel endpoint requires.
pub const TUNNEL_SUBPROTOCOL: &str = wire::SUBPROTOCOL;
/// The largest Noise message (one binary WebSocket message).
pub const MAX_NOISE_MESSAGE: u32 = noise::MAX_MSG as u32;

#[uniffi::export]
pub fn tunnel_subprotocol() -> String {
    wire::SUBPROTOCOL.to_string()
}

// ── Keys ─────────────────────────────────────────────────────────────────────

/// The phone's two software keys for one pairing (§3): the Ed25519 auth key
/// (proof of possession at the relay) and the X25519 Noise static. Generated
/// from the OS CSPRNG; the app stores the private halves sealed and never
/// sends them anywhere.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct TunnelKeys {
    pub auth_seed: Vec<u8>,
    pub auth_public: Vec<u8>,
    pub static_private: Vec<u8>,
    pub static_public: Vec<u8>,
}

fn random32() -> CoreResult<Zeroizing<[u8; 32]>> {
    let mut b = Zeroizing::new([0u8; 32]);
    getrandom::fill(b.as_mut()).map_err(|_| CoreError::invalid("OS randomness"))?;
    Ok(b)
}

#[uniffi::export]
pub fn generate_tunnel_keys() -> CoreResult<TunnelKeys> {
    let seed = random32()?;
    let static_priv = random32()?;
    Ok(TunnelKeys {
        auth_seed: seed.to_vec(),
        auth_public: SigningKey::from_bytes(&seed)
            .verifying_key()
            .to_bytes()
            .to_vec(),
        static_private: static_priv.to_vec(),
        static_public: wire::x25519_pub(&static_priv).to_vec(),
    })
}

/// The public halves of stored keys (to check a stored pair is whole).
#[uniffi::export]
pub fn tunnel_public_keys(auth_seed: Vec<u8>, static_private: Vec<u8>) -> CoreResult<TunnelKeys> {
    let seed = secret(auth_seed);
    let sp = secret(static_private);
    let seed: Zeroizing<[u8; 32]> = Zeroizing::new(fixed("auth seed", &seed)?);
    let sp: Zeroizing<[u8; 32]> = Zeroizing::new(fixed("static private key", &sp)?);
    Ok(TunnelKeys {
        auth_seed: Vec::new(),
        auth_public: SigningKey::from_bytes(&seed)
            .verifying_key()
            .to_bytes()
            .to_vec(),
        static_private: Vec::new(),
        static_public: wire::x25519_pub(&sp).to_vec(),
    })
}

/// What the phone's workspace device key signs to bind this pairing to the
/// device (§7.2, E3a): `ctx("device-bind", host_id, phone_static)`.
#[uniffi::export]
pub fn device_bind_preimage(host_id: String, phone_static_public: Vec<u8>) -> CoreResult<Vec<u8>> {
    if !is_id22(&host_id) {
        return Err(CoreError::invalid("host id"));
    }
    Ok(wire::device_bind_input(
        &host_id,
        &fixed("phone static key", &phone_static_public)?,
    ))
}

// ── Relay layer (§6) ─────────────────────────────────────────────────────────

/// `wss://…/v1/tunnel/connect?host=<host_id>` for a relay base URL
/// (`https://…`; `http://` becomes `ws://`, for local relays in debug builds
/// and tests).
#[uniffi::export]
pub fn tunnel_connect_url(relay_url: String, host_id: String) -> CoreResult<String> {
    if !is_id22(&host_id) {
        return Err(CoreError::invalid("host id"));
    }
    let base = if let Some(rest) = relay_url.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if let Some(rest) = relay_url.strip_prefix("http://") {
        format!("ws://{rest}")
    } else {
        return Err(CoreError::invalid("relay URL"));
    };
    Ok(format!(
        "{}/v1/tunnel/connect?host={host_id}",
        base.trim_end_matches('/')
    ))
}

/// A message the relay sent on the phone's connection (text frames only).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum RelayMessage {
    /// Sign it into `auth` (session) or ignore it (enrollment).
    Challenge { nonce: Vec<u8> },
    /// The host accepted; binary Noise messages follow.
    Ready { sid: String },
    /// Advisory: the close code that follows is authoritative.
    Error { code: String, message: String },
    /// An unknown `t` (ignored, §6).
    Ignored,
}

/// Read a relay text message (at most 8 KiB). Malformed JSON, a missing
/// `t`, or a known `t` with malformed fields is a protocol error.
#[uniffi::export]
pub fn parse_relay_message(text: String) -> CoreResult<RelayMessage> {
    if text.len() > 8 * 1024 {
        return Err(CoreError::invalid("relay message (too long)"));
    }
    let v: Value = serde_json::from_str(&text).map_err(|_| CoreError::invalid("relay message"))?;
    let t = v
        .get("t")
        .and_then(Value::as_str)
        .ok_or_else(|| CoreError::invalid("relay message"))?;
    let s = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_string);
    Ok(match t {
        "challenge" => {
            if v.get("v").and_then(Value::as_u64) != Some(1) {
                return Err(CoreError::invalid("relay challenge version"));
            }
            let nonce: [u8; 32] = b64u_fixed(&s("nonce").unwrap_or_default())
                .map_err(|_| CoreError::invalid("relay challenge"))?;
            RelayMessage::Challenge {
                nonce: nonce.to_vec(),
            }
        }
        "ready" => RelayMessage::Ready {
            sid: s("sid").unwrap_or_default(),
        },
        "error" => RelayMessage::Error {
            code: s("code").unwrap_or_default().chars().take(64).collect(),
            message: s("message").unwrap_or_default().chars().take(512).collect(),
        },
        _ => RelayMessage::Ignored,
    })
}

/// The phone's push registration on `auth` (§6.4.1, and the FCM provider):
/// leave the stored token alone (`push` left out), clear it (`push: null`),
/// or set an FCM token for an app. Never sent with `apns`. After FCM rotates
/// the token (`onNewToken`) the phone reconnects so its next `auth` carries
/// it. Offer push only when the relay's `/v1/tunnel/info` lists `"fcm"` in
/// `pushProviders` (a relay without the field has no FCM).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum PushRegistration {
    Keep,
    Clear,
    Fcm { token: String, app: String },
}

/// The `auth` message of a session connect: the credential, the auth key's
/// signature over `ctx("phone-auth", host_id, nonce)`, and the push
/// registration.
#[uniffi::export]
pub fn relay_auth_message(
    credential: String,
    auth_seed: Vec<u8>,
    host_id: String,
    nonce: Vec<u8>,
    push: PushRegistration,
) -> CoreResult<String> {
    let seed = secret(auth_seed);
    let seed: Zeroizing<[u8; 32]> = Zeroizing::new(fixed("auth seed", &seed)?);
    let nonce: [u8; 32] = fixed("nonce", &nonce)?;
    if !is_id22(&host_id) {
        return Err(CoreError::invalid("host id"));
    }
    if credential.len() > cred::MAX_TOKEN_LEN || !credential.starts_with("hpc1.") {
        return Err(CoreError::invalid("credential"));
    }
    let sig = SigningKey::from_bytes(&seed).sign(&wire::phone_auth_input(&host_id, &nonce));
    let mut m = json!({ "t": "auth", "cred": credential, "sig": b64u(sig.to_bytes()) });
    match push {
        PushRegistration::Keep => {}
        PushRegistration::Clear => m["push"] = Value::Null,
        PushRegistration::Fcm { token, app } => {
            // The relay's rules: 1–4096 printable ASCII without spaces, and
            // an Android package name (a malformed `push` closes with 4000).
            let package = |a: &str| {
                !a.is_empty()
                    && a.len() <= 255
                    && a.split('.').count() >= 2
                    && a.split('.').all(|p| {
                        p.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
                            && p.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                    })
            };
            if token.is_empty()
                || token.len() > 4096
                || !token.bytes().all(|b| b.is_ascii_graphic())
                || !package(&app)
            {
                return Err(CoreError::invalid("push registration"));
            }
            m["push"] = json!({ "provider": "fcm", "token": token, "app": app });
        }
    }
    Ok(m.to_string())
}

/// The `enroll` message of an enrollment connect (§6.4.2).
#[uniffi::export]
pub fn relay_enroll_message(pairing_secret: Vec<u8>) -> CoreResult<String> {
    let keys = crate::links::pairing_derive(pairing_secret)?;
    Ok(json!({ "t": "enroll", "eid": keys.eid, "tag": keys.tag }).to_string())
}

/// What a close of the tunnel WebSocket means for the phone (§12).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum TunnelClose {
    /// 1000/1001 and anything unknown: reconnect with backoff.
    Normal,
    /// 4000: a protocol bug; log, back off.
    Protocol,
    /// 4001 in session mode: the credential or PoP was refused; pair again.
    Unauthorized,
    /// 4001 while enrolling: "pairing code expired or already used".
    PairingCodeUsed,
    /// 4002: pair again (renewal over the tunnel needs a live credential).
    CredentialExpired,
    /// 4003: this phone was unpaired on the host; forget the host.
    Revoked,
    /// 4004: the relay doesn't know this host.
    HostUnknown,
    /// 4006: the relay operator hasn't admitted the host.
    NotEntitled,
    /// 4008: the host is offline; retry with backoff.
    HostOffline,
    /// 4010, 4011, 4012, 1011: retry with backoff.
    Retry,
    /// 4026: update the app or the host.
    UnsupportedVersion,
    /// 4029: back off at least 30 s.
    RateLimited,
    /// 4040: add this phone on a desktop first.
    DeviceNotCertified,
    /// 4041: this device (or its pairing keys) is revoked; a new device key is needed.
    DeviceRevoked,
    /// 4042: the box refused the device claim (an app bug or the wrong box).
    DeviceClaimInvalid,
    /// 4043: the box is busy with other provisional phones; retry in a minute.
    ProvisionalBusy,
    /// 1009: a message was too big (a bug).
    TooBig,
}

impl TunnelClose {
    fn of(code: u16, enrolling: bool) -> Self {
        use TunnelClose::*;
        match code {
            4000 => Protocol,
            4001 if enrolling => PairingCodeUsed,
            4001 => Unauthorized,
            4002 => CredentialExpired,
            4003 => Revoked,
            4004 => HostUnknown,
            4006 => NotEntitled,
            4008 => HostOffline,
            4010 | 4011 | 4012 | 1011 => Retry,
            4026 => UnsupportedVersion,
            4029 => RateLimited,
            4040 => DeviceNotCertified,
            4041 => DeviceRevoked,
            4042 => DeviceClaimInvalid,
            4043 => ProvisionalBusy,
            1009 => TooBig,
            _ => Normal,
        }
    }

    /// Whether the phone reconnects by itself (with backoff).
    fn retries(self) -> bool {
        use TunnelClose::*;
        matches!(
            self,
            Normal | Protocol | HostOffline | Retry | RateLimited | ProvisionalBusy
        )
    }
}

/// What a close code means, and whether the phone may retry by itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct CloseMeaning {
    pub close: TunnelClose,
    pub retry: bool,
}

#[uniffi::export]
pub fn tunnel_close_meaning(code: u16, enrolling: bool) -> CloseMeaning {
    let close = TunnelClose::of(code, enrolling);
    CloseMeaning {
        close,
        retry: close.retries(),
    }
}

// ── Noise (§7) ───────────────────────────────────────────────────────────────

enum Hs {
    Fresh(Box<snow::HandshakeState>),
    Sent(Box<snow::HandshakeState>),
    Done {
        transport: Box<snow::TransportState>,
        hash: Vec<u8>,
    },
    Spent,
}

/// The phone's Noise initiator: IK for a session, IKpsk1 (with the pairing
/// secret's psk) for an enrollment; prologue `ctx("noise", host_id)`; every
/// DH output checked for all-zero. One handshake: write message 1, read
/// message 2, then take the transport.
#[derive(uniffi::Object)]
pub struct NoiseHandshake {
    state: Mutex<Hs>,
}

fn noise_err(_: snow::Error) -> CoreError {
    CoreError::refused("noise handshake failed")
}

impl NoiseHandshake {
    fn build(
        static_private: Vec<u8>,
        host_static: Vec<u8>,
        host_id: &str,
        psk: Option<Vec<u8>>,
        ephemeral: Option<Vec<u8>>,
    ) -> CoreResult<Arc<Self>> {
        if !is_id22(host_id) {
            return Err(CoreError::invalid("host id"));
        }
        let sp = secret(static_private);
        let sp: Zeroizing<[u8; 32]> = Zeroizing::new(fixed("static private key", &sp)?);
        let hs: [u8; 32] = fixed("host static key", &host_static)?;
        let psk = psk.map(secret);
        let psk: Option<Zeroizing<[u8; 32]>> = psk
            .as_deref()
            .map(|p| fixed("psk", p).map(Zeroizing::new))
            .transpose()?;
        let e = ephemeral.map(secret);
        let e: Option<Zeroizing<[u8; 32]>> = e
            .as_deref()
            .map(|p| fixed("ephemeral", p).map(Zeroizing::new))
            .transpose()?;
        let st =
            noise::initiator(&sp, &hs, host_id, psk.as_deref(), e.as_deref()).map_err(noise_err)?;
        Ok(Arc::new(Self {
            state: Mutex::new(Hs::Fresh(Box::new(st))),
        }))
    }
}

#[uniffi::export]
impl NoiseHandshake {
    /// A session handshake (`mode:"session"`) with the host whose static key
    /// the pairing link pinned.
    #[uniffi::constructor]
    pub fn session(
        static_private: Vec<u8>,
        host_static: Vec<u8>,
        host_id: String,
    ) -> CoreResult<Arc<Self>> {
        Self::build(static_private, host_static, &host_id, None, None)
    }

    /// An enrollment handshake (`mode:"enroll"`), keyed with the pairing
    /// secret's psk ([`crate::pairing_derive`]).
    #[uniffi::constructor]
    pub fn enroll(
        static_private: Vec<u8>,
        host_static: Vec<u8>,
        host_id: String,
        psk: Vec<u8>,
    ) -> CoreResult<Arc<Self>> {
        Self::build(static_private, host_static, &host_id, Some(psk), None)
    }

    /// Message 1 with `payload` (`{"v":1}` for a session, the enrollment
    /// payload otherwise). Once.
    pub fn write_message1(&self, payload: Vec<u8>) -> CoreResult<Vec<u8>> {
        let mut g = self
            .state
            .lock()
            .map_err(|_| CoreError::invalid("handshake state"))?;
        let Hs::Fresh(mut st) = std::mem::replace(&mut *g, Hs::Spent) else {
            return Err(CoreError::invalid(
                "handshake step (message 1 already written)",
            ));
        };
        let mut out = vec![0u8; noise::MAX_MSG];
        let n = st.write_message(&payload, &mut out).map_err(noise_err)?;
        out.truncate(n);
        *g = Hs::Sent(st);
        Ok(out)
    }

    /// Read the host's message 2 and return its payload. A failure (another
    /// host, a tampered message, an all-zero DH) spends the handshake.
    pub fn read_message2(&self, message: Vec<u8>) -> CoreResult<Vec<u8>> {
        let mut g = self
            .state
            .lock()
            .map_err(|_| CoreError::invalid("handshake state"))?;
        let Hs::Sent(mut st) = std::mem::replace(&mut *g, Hs::Spent) else {
            return Err(CoreError::invalid(
                "handshake step (message 2 before message 1)",
            ));
        };
        if message.len() > noise::MAX_MSG {
            return Err(CoreError::refused("noise handshake failed"));
        }
        let mut out = vec![0u8; noise::MAX_MSG];
        let n = st.read_message(&message, &mut out).map_err(noise_err)?;
        out.truncate(n);
        if !st.is_handshake_finished() {
            return Err(CoreError::refused("noise handshake failed"));
        }
        let hash = st.get_handshake_hash().to_vec();
        let transport = st.into_transport_mode().map_err(noise_err)?;
        *g = Hs::Done {
            transport: Box::new(transport),
            hash,
        };
        Ok(out)
    }

    /// The final handshake hash (after message 2).
    pub fn handshake_hash(&self) -> CoreResult<Vec<u8>> {
        match &*self
            .state
            .lock()
            .map_err(|_| CoreError::invalid("handshake state"))?
        {
            Hs::Done { hash, .. } => Ok(hash.clone()),
            _ => Err(CoreError::invalid("handshake step (not finished)")),
        }
    }

    /// The push key an enrollment derives: `HKDF(h, "push-key", 32)`.
    pub fn push_key(&self) -> CoreResult<Vec<u8>> {
        Ok(push::push_key(&self.handshake_hash()?).to_vec())
    }

    /// The transport (once, after message 2).
    pub fn transport(&self) -> CoreResult<Arc<NoiseTransport>> {
        let mut g = self
            .state
            .lock()
            .map_err(|_| CoreError::invalid("handshake state"))?;
        let Hs::Done {
            transport,
            mut hash,
        } = std::mem::replace(&mut *g, Hs::Spent)
        else {
            return Err(CoreError::invalid("handshake step (not finished)"));
        };
        hash.zeroize();
        Ok(Arc::new(NoiseTransport {
            state: Mutex::new(Transport {
                st: Some(transport),
                sent: 0,
                received: 0,
            }),
        }))
    }
}

#[cfg(feature = "testkit")]
#[uniffi::export]
impl NoiseHandshake {
    /// A handshake with an injected ephemeral (the protocol's test vectors).
    #[uniffi::constructor]
    pub fn with_ephemeral_for_tests(
        static_private: Vec<u8>,
        host_static: Vec<u8>,
        host_id: String,
        psk: Option<Vec<u8>>,
        ephemeral: Vec<u8>,
    ) -> CoreResult<Arc<Self>> {
        Self::build(static_private, host_static, &host_id, psk, Some(ephemeral))
    }
}

/// A session ends after this many transport messages in either direction (§7.4).
pub const MAX_TRANSPORT_MESSAGES: u64 = 1 << 32;
/// The largest transport plaintext (one mux frame).
pub const MAX_TRANSPORT_PLAINTEXT: usize = noise::MAX_MSG - 16;

struct Transport {
    st: Option<Box<snow::TransportState>>,
    sent: u64,
    received: u64,
}

/// An established Noise session. Any decrypt failure ends it for good (the
/// phone reconnects); so does reaching 2^32 messages either way.
#[derive(uniffi::Object)]
pub struct NoiseTransport {
    state: Mutex<Transport>,
}

#[uniffi::export]
impl NoiseTransport {
    /// Encrypt one mux frame for the host.
    pub fn encrypt(&self, plaintext: Vec<u8>) -> CoreResult<Vec<u8>> {
        let mut g = self
            .state
            .lock()
            .map_err(|_| CoreError::invalid("transport state"))?;
        if plaintext.len() > MAX_TRANSPORT_PLAINTEXT {
            return Err(CoreError::invalid("frame (too large)"));
        }
        if g.sent >= MAX_TRANSPORT_MESSAGES {
            g.st = None;
            return Err(CoreError::refused("session lifetime reached"));
        }
        let st =
            g.st.as_mut()
                .ok_or_else(|| CoreError::refused("session ended"))?;
        let mut out = vec![0u8; plaintext.len() + 16];
        let n = st
            .write_message(&plaintext, &mut out)
            .map_err(|_| CoreError::refused("session ended"))?;
        out.truncate(n);
        g.sent += 1;
        Ok(out)
    }

    /// Decrypt one message from the host. A failure ends the session.
    pub fn decrypt(&self, message: Vec<u8>) -> CoreResult<Vec<u8>> {
        let mut g = self
            .state
            .lock()
            .map_err(|_| CoreError::invalid("transport state"))?;
        if g.received >= MAX_TRANSPORT_MESSAGES {
            g.st = None;
            return Err(CoreError::refused("session lifetime reached"));
        }
        let Some(st) = g.st.as_mut() else {
            return Err(CoreError::refused("session ended"));
        };
        if message.len() > noise::MAX_MSG || message.len() < 16 {
            g.st = None;
            return Err(CoreError::refused("session ended"));
        }
        let mut out = vec![0u8; message.len()];
        match st.read_message(&message, &mut out) {
            Ok(n) => {
                out.truncate(n);
                g.received += 1;
                Ok(out)
            }
            Err(_) => {
                g.st = None;
                Err(CoreError::refused("session ended"))
            }
        }
    }

    /// Whether the session can still carry messages.
    pub fn is_open(&self) -> bool {
        self.state.lock().map(|g| g.st.is_some()).unwrap_or(false)
    }

    /// End the session and erase its keys. (Not `close`: the bindings'
    /// objects already have one, which frees the Rust object.)
    pub fn end(&self) {
        if let Ok(mut g) = self.state.lock() {
            g.st = None;
        }
    }
}

// ── Enrollment and session payloads (§7.2, §7.3) ────────────────────────────

/// Message 1's payload in session mode: `{"v":1}`.
#[uniffi::export]
pub fn session_message1_payload() -> Vec<u8> {
    br#"{"v":1}"#.to_vec()
}

/// Read message 2's payload in session mode: `{"v":1}` (unknown members ignored).
#[uniffi::export]
pub fn check_session_message2(payload: Vec<u8>) -> CoreResult<()> {
    let v: Value =
        serde_json::from_slice(&payload).map_err(|_| CoreError::refused("not a session answer"))?;
    if v.get("v").and_then(Value::as_u64) != Some(1) {
        return Err(CoreError::refused("unsupported session version"));
    }
    Ok(())
}

/// Message 1's payload in enrollment mode: the phone's name (clamped like a
/// phone code's label), its auth key, the device claim (`device_id` and the
/// device key's 64-byte signature over [`device_bind_preimage`]) and, for a
/// phone the box may not know yet (E3b), its 65-byte device key.
#[uniffi::export]
pub fn enroll_message1_payload(
    name: String,
    auth_public: Vec<u8>,
    device_id: String,
    device_signature: Vec<u8>,
    enroll_key: Option<Vec<u8>>,
) -> CoreResult<Vec<u8>> {
    let pk: [u8; 32] = fixed("auth public key", &auth_public)?;
    let id = crate::uuid_arg("device id", &device_id)?;
    let sig: [u8; 64] = fixed("device signature", &device_signature)?;
    let mut m = json!({
        "v": 1,
        "name": ligus_core::phone_enroll::clamp_label(&name),
        "pk": b64u(pk),
        "device": { "id": id.to_string(), "sig": b64u(sig) },
    });
    if let Some(k) = enroll_key {
        let derived = crate::identity::device_id_for_p256(k.clone())?;
        if derived != id.to_string() {
            return Err(CoreError::invalid(
                "enroll key (doesn't derive the device id)",
            ));
        }
        m["enrollKey"] = json!(b64u(k));
    }
    Ok(m.to_string().into_bytes())
}

/// The phone's credential, read (its signature is the relay's to check).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CredentialClaims {
    pub host_id: String,
    pub pid: String,
    pub iat: u64,
    pub exp: u64,
}

/// The host's answer to an enrollment.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum EnrollReply {
    /// Paired: keep `pid` and `credential`, then send a PING frame first.
    Enrolled {
        pid: String,
        credential: String,
        claims: CredentialClaims,
    },
    /// E3b: a provisional connection to the add-a-phone routes only.
    Provisional,
}

fn claims(c: cred::Claims) -> CredentialClaims {
    CredentialClaims {
        host_id: c.hid,
        pid: c.pid,
        iat: c.iat,
        exp: c.exp,
    }
}

/// Read message 2's payload in enrollment mode: `{"v":1,"pid","cred"}` with
/// a credential for this host and this phone's auth key, or
/// `{"v":1,"provisional":true}` (only when the phone sent an enroll key).
#[uniffi::export]
pub fn parse_enroll_message2(
    payload: Vec<u8>,
    host_id: String,
    auth_public: Vec<u8>,
    sent_enroll_key: bool,
) -> CoreResult<EnrollReply> {
    let pk: [u8; 32] = fixed("auth public key", &auth_public)?;
    let v: Value = serde_json::from_slice(&payload)
        .map_err(|_| CoreError::refused("not an enrollment answer"))?;
    if v.get("v").and_then(Value::as_u64) != Some(1) {
        return Err(CoreError::refused("unsupported enrollment version"));
    }
    if v.get("provisional").and_then(Value::as_bool) == Some(true) {
        if !sent_enroll_key || v.get("pid").is_some() || v.get("cred").is_some() {
            return Err(CoreError::refused("not an enrollment answer"));
        }
        return Ok(EnrollReply::Provisional);
    }
    let pid = v
        .get("pid")
        .and_then(Value::as_str)
        .ok_or_else(|| CoreError::refused("not an enrollment answer"))?;
    let token = v
        .get("cred")
        .and_then(Value::as_str)
        .ok_or_else(|| CoreError::refused("not an enrollment answer"))?;
    let c = cred::read_own(token, &host_id, &pk, Some(pid))
        .map_err(|e| CoreError::refused(e.code()))?;
    Ok(EnrollReply::Enrolled {
        pid: pid.to_string(),
        credential: token.to_string(),
        claims: claims(c),
    })
}

/// Read a credential the host issued this phone (an enrollment, or
/// `POST /v1/tunnel/credential`): for this host, this auth key and, when
/// given, this `pid`. The phone keeps a renewed one only if this passes and
/// its `exp` is later than the stored one's.
#[uniffi::export]
pub fn read_credential(
    token: String,
    host_id: String,
    auth_public: Vec<u8>,
    pid: Option<String>,
) -> CoreResult<CredentialClaims> {
    let pk: [u8; 32] = fixed("auth public key", &auth_public)?;
    cred::read_own(&token, &host_id, &pk, pid.as_deref())
        .map(claims)
        .map_err(|e| CoreError::refused(e.code()))
}

/// Whether to renew a credential (§13.1): its `iat` is more than 24 h old.
#[uniffi::export]
pub fn credential_needs_renewal(iat: u64, now: u64) -> bool {
    now.saturating_sub(iat) > 86_400
}

// ── Push (§14) ───────────────────────────────────────────────────────────────

/// Why a push shows only the generic text (no actions, no link).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum PushOpenError {
    #[error("malformed")]
    Malformed,
    #[error("authentication")]
    Authentication,
    #[error("stale")]
    Stale,
    #[error("replayed")]
    Replayed,
}

impl From<push::PushError> for PushOpenError {
    fn from(e: push::PushError) -> Self {
        match e {
            push::PushError::Malformed => PushOpenError::Malformed,
            push::PushError::Authentication => PushOpenError::Authentication,
            push::PushError::Stale => PushOpenError::Stale,
            push::PushError::Replayed => PushOpenError::Replayed,
        }
    }
}

/// A push, opened and fresh. The strings are the host's, shown as text
/// only; ids are checked with [`crate::is_safe_id`] before a deep link is
/// built from them (`chat_id`, `proposal_id`, `rid` are dropped here when
/// they aren't safe).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PushMessage {
    pub seq: u64,
    pub ts: u64,
    pub kind: String,
    pub chat_id: Option<String>,
    pub proposal_id: Option<String>,
    pub workflow_run_id: Option<String>,
    pub workflow_id: Option<String>,
    pub title: String,
    pub body: String,
    pub sender: Option<String>,
    pub preview: bool,
    pub deadline_ms: Option<i64>,
    pub workspace_id: Option<String>,
    pub rid: Option<String>,
    pub label: Option<String>,
    pub request_kind: Option<String>,
}

fn clip(s: String, max_bytes: usize) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if out.len() + c.len_utf8() > max_bytes {
            break;
        }
        out.push(c);
    }
    out
}

fn safe(id: Option<String>) -> Option<String> {
    id.filter(|i| crate::links::is_safe_id(i.clone()))
}

/// Open a push the relay delivered (`ct`, base64url) with the pairing's push
/// key: decrypt for `(host_id, pid)`, read it, and accept it only if
/// `|ts − now| ≤ 3600` and `seq > last_seq`. On `Ok`, store `seq` as the new
/// high-water mark before showing it; on any error, show the generic text.
#[uniffi::export]
pub fn push_open(
    push_key: Vec<u8>,
    host_id: String,
    pid: String,
    ct: String,
    now: u64,
    last_seq: Option<u64>,
) -> Result<PushMessage, PushOpenError> {
    let key = secret(push_key);
    let key: Zeroizing<[u8; 32]> = Zeroizing::new(
        key.as_slice()
            .try_into()
            .map_err(|_| PushOpenError::Malformed)?,
    );
    let p = push::push_open(&key, &host_id, &pid, &ct, now, last_seq)?;
    Ok(PushMessage {
        seq: p.seq,
        ts: p.ts,
        kind: clip(p.kind, 64),
        chat_id: safe(p.chat_id),
        proposal_id: safe(p.proposal_id),
        workflow_run_id: safe(p.workflow_run_id),
        workflow_id: safe(p.workflow_id),
        title: clip(p.title, 64),
        body: clip(p.body, 512),
        sender: p.sender.map(|s| clip(s, 64)),
        preview: p.preview == Some(true),
        deadline_ms: p.deadline_ms,
        workspace_id: safe(p.workspace_id),
        rid: safe(p.rid),
        label: p.label.map(|s| clip(s, 64)),
        request_kind: p.request_kind.map(|s| clip(s, 32)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mux::{Header, MuxEvent, MuxSession};

    fn vectors() -> Value {
        serde_json::from_str(include_str!("../../../docs/relay-tunnel/vectors.json")).unwrap()
    }
    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
    fn s<'a>(v: &'a Value, k: &str) -> &'a str {
        v[k].as_str().unwrap()
    }
    fn b64(s: &str) -> Vec<u8> {
        wire::b64u_decode(s).unwrap()
    }

    /// V-keys: the phone's public keys and its relay proof of possession.
    #[test]
    fn v_keys_and_the_auth_message() {
        let t = vectors();
        let k = &t["keys"];
        let pubs = tunnel_public_keys(
            unhex(s(k, "phoneAuthSeedHex")),
            unhex(s(k, "phoneStaticPrivHex")),
        )
        .unwrap();
        assert_eq!(pubs.auth_public, b64(s(k, "phoneAuthPub")));
        assert_eq!(pubs.static_public, b64(s(k, "phoneStaticPub")));
        assert_eq!(
            wire::host_id_for(&b64(s(k, "hostSignPub")).try_into().unwrap()),
            s(&t, "hostId")
        );
        let ch = &t["challenge"];
        let nonce = b64(s(ch, "nonce"));
        assert_eq!(
            hex(&wire::phone_auth_input(
                s(&t, "hostId"),
                &nonce.clone().try_into().unwrap()
            )),
            s(ch, "phoneAuthInputHex")
        );
        let m: Value = serde_json::from_str(
            &relay_auth_message(
                s(&t["credential"], "token").into(),
                unhex(s(k, "phoneAuthSeedHex")),
                s(&t, "hostId").into(),
                nonce.clone(),
                PushRegistration::Keep,
            )
            .unwrap(),
        )
        .unwrap();
        // Ed25519 is deterministic: byte for byte the vector's signature.
        assert_eq!(s(&m, "sig"), s(ch, "phoneAuthSig"));
        assert_eq!(s(&m, "t"), "auth");
        assert!(m.get("push").is_none());
        let m: Value = serde_json::from_str(
            &relay_auth_message(
                s(&t["credential"], "token").into(),
                unhex(s(k, "phoneAuthSeedHex")),
                s(&t, "hostId").into(),
                nonce.clone(),
                PushRegistration::Clear,
            )
            .unwrap(),
        )
        .unwrap();
        assert!(m["push"].is_null() && m.get("push").is_some());
        let m: Value = serde_json::from_str(
            &relay_auth_message(
                s(&t["credential"], "token").into(),
                unhex(s(k, "phoneAuthSeedHex")),
                s(&t, "hostId").into(),
                nonce,
                PushRegistration::Fcm {
                    token: "tok".into(),
                    app: "ai.ligus.android".into(),
                },
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            m["push"],
            json!({ "provider": "fcm", "token": "tok", "app": "ai.ligus.android" })
        );
        for (token, app) in [
            ("a b", "ai.ligus.android"),
            ("", "ai.ligus.android"),
            ("tok", "android"),
            ("tok", "ai.ligus.1x"),
            ("t\u{7f}", "ai.ligus.android"),
        ] {
            let push = PushRegistration::Fcm {
                token: token.into(),
                app: app.into(),
            };
            assert!(
                relay_auth_message(
                    s(&t["credential"], "token").into(),
                    unhex(s(k, "phoneAuthSeedHex")),
                    s(&t, "hostId").into(),
                    vec![1u8; 32],
                    push
                )
                .is_err(),
                "{token:?} {app:?}"
            );
        }
        let e: Value = serde_json::from_str(
            &relay_enroll_message(b64(s(&t["pairing"], "pairingSecret"))).unwrap(),
        )
        .unwrap();
        assert_eq!(
            (s(&e, "eid"), s(&e, "tag")),
            (s(&t["pairing"], "eid"), s(&t["pairing"], "tag"))
        );
    }

    fn handshake(t: &Value, mode: &str) -> Arc<NoiseHandshake> {
        let v = &t[mode];
        let k = &t["keys"];
        let psk = (mode == "enrollment").then(|| unhex(s(v, "pskHex")));
        NoiseHandshake::build(
            unhex(s(k, "phoneStaticPrivHex")),
            b64(s(k, "hostStaticPub")),
            s(&t, "hostId"),
            psk,
            Some(unhex(s(v, "phoneEphemeralPrivHex"))),
        )
        .unwrap()
    }

    /// V-noise as the initiator, both modes: every message and transport
    /// ciphertext byte for byte.
    #[test]
    fn v_noise_reproduces_both_transcripts() {
        let t = vectors();
        for mode in ["session", "enrollment"] {
            let v = &t[mode];
            let hs = handshake(&t, mode);
            assert_eq!(
                hex(&hs
                    .write_message1(s(v, "msg1Payload").as_bytes().to_vec())
                    .unwrap()),
                s(v, "msg1Hex"),
                "{mode}"
            );
            assert_eq!(
                hs.read_message2(unhex(s(v, "msg2Hex"))).unwrap(),
                s(v, "msg2Payload").as_bytes(),
                "{mode}"
            );
            assert_eq!(
                hex(&hs.handshake_hash().unwrap()),
                s(v, "handshakeHashHex"),
                "{mode}"
            );
            if mode == "enrollment" {
                assert_eq!(hex(&hs.push_key().unwrap()), s(v, "pushKeyHex"));
            }
            let tr = hs.transport().unwrap();
            assert!(hs.transport().is_err(), "the transport is taken once");
            for m in v["transport"].as_array().unwrap() {
                if s(m, "dir") == "phone->host" {
                    assert_eq!(
                        hex(&tr.encrypt(unhex(s(m, "plaintextHex"))).unwrap()),
                        s(m, "wireHex"),
                        "{mode}: {}",
                        s(m, "note")
                    );
                } else {
                    assert_eq!(
                        hex(&tr.decrypt(unhex(s(m, "wireHex"))).unwrap()),
                        s(m, "plaintextHex"),
                        "{mode}: {}",
                        s(m, "note")
                    );
                }
            }
        }
    }

    /// V-mux: the session transcript's frames, built and read by the mux.
    #[test]
    fn v_mux_builds_and_reads_the_health_exchange() {
        let t = vectors();
        let frames: Vec<&Value> = t["session"]["transport"]
            .as_array()
            .unwrap()
            .iter()
            .collect();
        let m = MuxSession::new();
        let o = m
            .open(
                "GET".into(),
                "/v1/health".into(),
                vec![Header {
                    name: "accept".into(),
                    value: "application/json".into(),
                }],
            )
            .unwrap();
        assert_eq!(hex(&o.frame), s(frames[0], "plaintextHex"));
        assert_eq!(
            hex(&m.fin(o.stream_id).unwrap()),
            s(frames[1], "plaintextHex")
        );
        let events: Vec<MuxEvent> = frames[2..]
            .iter()
            .filter(|f| s(f, "dir") == "host->phone")
            .map(|f| m.receive(unhex(s(f, "plaintextHex"))))
            .collect();
        assert!(
            matches!(
                &events[0],
                MuxEvent::Response {
                    stream_id: 1,
                    status: 200,
                    ..
                }
            ),
            "{events:?}"
        );
        assert_eq!(
            events[1],
            MuxEvent::Data {
                stream_id: 1,
                bytes: br#"{"ok":true,"version":"1.15.0"}"#.to_vec()
            }
        );
        assert_eq!(events[2], MuxEvent::Fin { stream_id: 1 });
        assert!(m.open_streams().is_empty());
    }

    /// The negatives (§19.2): a tampered message 2, a message 1 built for
    /// another host's prologue (the host refuses it; the phone never builds
    /// one), an all-zero DH, and a transport that fails once stays failed.
    #[test]
    fn v_noise_negatives_are_refused() {
        let t = vectors();
        let v = &t["session"];
        let hs = handshake(&t, "session");
        hs.write_message1(s(v, "msg1Payload").as_bytes().to_vec())
            .unwrap();
        assert!(hs
            .read_message2(unhex(s(&t["negative"], "sessionMsg2TamperedHex")))
            .is_err());
        assert!(hs.transport().is_err(), "a failed handshake is spent");
        // The phone's own message 1 for this host isn't the other host's.
        let hs = handshake(&t, "session");
        assert_ne!(
            hex(&hs
                .write_message1(s(v, "msg1Payload").as_bytes().to_vec())
                .unwrap()),
            s(&t["negative"], "sessionMsg1OtherHostPrologueHex")
        );
        // A host static of all zeros: the DH output is zero, the handshake aborts.
        let k = &t["keys"];
        let hs = NoiseHandshake::session(
            unhex(s(k, "phoneStaticPrivHex")),
            vec![0u8; 32],
            s(&t, "hostId").into(),
        )
        .unwrap();
        assert!(hs.write_message1(b"{\"v\":1}".to_vec()).is_err());
        // A decrypt failure ends the session.
        let hs = handshake(&t, "session");
        hs.write_message1(s(v, "msg1Payload").as_bytes().to_vec())
            .unwrap();
        hs.read_message2(unhex(s(v, "msg2Hex"))).unwrap();
        let tr = hs.transport().unwrap();
        let host_frames: Vec<&Value> = v["transport"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| s(f, "dir") == "host->phone")
            .collect();
        let mut bad = unhex(s(host_frames[0], "wireHex"));
        bad[3] ^= 1;
        assert!(tr.decrypt(bad).is_err());
        assert!(!tr.is_open());
        assert!(
            tr.decrypt(unhex(s(host_frames[0], "wireHex"))).is_err(),
            "no recovery after a failure"
        );
    }

    /// The whole phone side against the host's responder in process: an
    /// enrollment with a device claim, the credential in message 2, the push
    /// key on both ends.
    #[test]
    fn an_enrollment_against_the_host_responder() {
        let t = vectors();
        let k = &t["keys"];
        let host_priv: [u8; 32] = unhex(s(k, "hostStaticPrivHex")).try_into().unwrap();
        let hid = s(&t, "hostId").to_string();
        let ps = b64(s(&t["pairing"], "pairingSecret"));
        let keys = crate::links::pairing_derive(ps).unwrap();
        let phone = generate_tunnel_keys().unwrap();
        let mut host = noise::responder(
            &host_priv,
            &hid,
            Some(&keys.psk.clone().try_into().unwrap()),
        )
        .unwrap();
        let hs = NoiseHandshake::enroll(
            phone.static_private.clone(),
            b64(s(k, "hostStaticPub")),
            hid.clone(),
            keys.psk.clone(),
        )
        .unwrap();
        let device_key = ligus_core::testkit::Phone::new();
        let bind = device_bind_preimage(hid.clone(), phone.static_public.clone()).unwrap();
        let sig = ligus_core::crypto::sign_p256(&device_key.key, &bind);
        let payload = enroll_message1_payload(
            "  Ana's Pixel\u{202e}".into(),
            phone.auth_public.clone(),
            device_key.device_id.to_string(),
            sig.to_vec(),
            Some(device_key.public_key()),
        )
        .unwrap();
        let m1 = hs.write_message1(payload).unwrap();
        let mut buf = vec![0u8; noise::MAX_MSG];
        let n = host.read_message(&m1, &mut buf).unwrap();
        let got: Value = serde_json::from_slice(&buf[..n]).unwrap();
        assert_eq!(s(&got, "name"), "Ana's Pixel");
        assert_eq!(b64(s(&got, "pk")), phone.auth_public);
        assert_eq!(s(&got["device"], "id"), device_key.device_id.to_string());
        assert!(ligus_core::crypto::verify_p256(
            &device_key.public_key(),
            &bind,
            &b64(s(&got["device"], "sig"))
        )
        .is_ok());
        assert_eq!(b64(s(&got, "enrollKey")), device_key.public_key());
        // The host issues a credential for this phone's auth key.
        let host_sign = SigningKey::from_bytes(&unhex(s(k, "hostSignSeedHex")).try_into().unwrap());
        let claims = cred::Claims {
            hid: hid.clone(),
            pid: "lg7S2X1oS18S3AUMgTzRgQ".into(),
            pk: phone.auth_public.clone().try_into().unwrap(),
            iat: 1_793_000_000,
            exp: 1_800_776_000,
        };
        let signed = claims.signed_part();
        let token = format!(
            "{signed}.{}",
            b64u(host_sign.sign(signed.as_bytes()).to_bytes())
        );
        let reply = json!({ "v": 1, "pid": claims.pid, "cred": token }).to_string();
        let n = host.write_message(reply.as_bytes(), &mut buf).unwrap();
        let p2 = hs.read_message2(buf[..n].to_vec()).unwrap();
        assert_eq!(hs.handshake_hash().unwrap(), host.get_handshake_hash());
        match parse_enroll_message2(p2.clone(), hid.clone(), phone.auth_public.clone(), true)
            .unwrap()
        {
            EnrollReply::Enrolled {
                pid,
                credential,
                claims,
            } => assert_eq!(
                (pid.as_str(), credential.as_str(), claims.exp),
                ("lg7S2X1oS18S3AUMgTzRgQ", token.as_str(), 1_800_776_000)
            ),
            r => panic!("{r:?}"),
        }
        // A credential for another phone's key is refused.
        assert!(parse_enroll_message2(p2, hid.clone(), vec![1u8; 32], true).is_err());
        assert_eq!(
            parse_enroll_message2(
                br#"{"v":1,"provisional":true}"#.to_vec(),
                hid.clone(),
                phone.auth_public.clone(),
                true
            )
            .unwrap(),
            EnrollReply::Provisional
        );
        assert!(
            parse_enroll_message2(
                br#"{"v":1,"provisional":true}"#.to_vec(),
                hid,
                phone.auth_public,
                false
            )
            .is_err(),
            "provisional only when the phone asked"
        );
        // An enroll key that doesn't derive the claimed id is never sent.
        let other = ligus_core::testkit::Phone::new();
        assert!(enroll_message1_payload(
            "x".into(),
            vec![0u8; 32],
            device_key.device_id.to_string(),
            sig.to_vec(),
            Some(other.public_key())
        )
        .is_err());
    }

    #[test]
    fn relay_messages_and_close_codes() {
        let nonce = b64u([7u8; 32]);
        assert_eq!(
            parse_relay_message(format!(r#"{{"t":"challenge","v":1,"nonce":"{nonce}"}}"#)).unwrap(),
            RelayMessage::Challenge {
                nonce: vec![7u8; 32]
            }
        );
        assert!(parse_relay_message(r#"{"t":"challenge","v":2,"nonce":"x"}"#.into()).is_err());
        assert_eq!(
            parse_relay_message(r#"{"t":"ready","sid":"abc"}"#.into()).unwrap(),
            RelayMessage::Ready { sid: "abc".into() }
        );
        assert_eq!(
            parse_relay_message(r#"{"t":"future"}"#.into()).unwrap(),
            RelayMessage::Ignored
        );
        assert!(parse_relay_message("not json".into()).is_err());
        assert_eq!(
            tunnel_close_meaning(4001, true).close,
            TunnelClose::PairingCodeUsed
        );
        assert_eq!(
            tunnel_close_meaning(4001, false),
            CloseMeaning {
                close: TunnelClose::Unauthorized,
                retry: false
            }
        );
        assert!(tunnel_close_meaning(4008, false).retry);
        for code in [4001, 4002, 4003, 4004, 4006, 4026, 4040, 4041, 4042] {
            assert!(
                !tunnel_close_meaning(code, false).retry,
                "{code} is terminal for the phone"
            );
        }
        assert_eq!(
            tunnel_connect_url(
                "https://relay.example.com/base".into(),
                "2LGZFj2lCKlo49_pwPzGjw".into()
            )
            .unwrap(),
            "wss://relay.example.com/base/v1/tunnel/connect?host=2LGZFj2lCKlo49_pwPzGjw"
        );
        assert!(tunnel_connect_url("ftp://x".into(), "2LGZFj2lCKlo49_pwPzGjw".into()).is_err());
    }
}
