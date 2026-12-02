//! The direct path (spec §9.1): the same end-to-end session a relay splice
//! carries, run straight over the box's own HTTP listener.
//!
//! A paired phone on the LAN (or a VPN) dials `GET /v1/tunnel/local` as a
//! WebSocket offering `hive-tunnel.1`. There is no relay layer: right after
//! the 101 the binary messages are the session-mode Noise handshake (§7.3,
//! keyed by the host static the phone pinned at pairing), then the stream
//! mux (§8) carrying the API (§9). Nothing on the wire is plaintext, and no
//! bearer token is sent. Enrollment isn't offered here.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use hyper_util::rt::TokioIo;
use tokio::sync::watch;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::{Role, WebSocketConfig};
use tokio_tungstenite::WebSocketStream;

use super::session::{self, Mode, Routers, Timeouts};
use super::{TunnelHost, SUBPROTOCOL};

/// The path the phone dials on the box's listener.
pub const PATH: &str = "/v1/tunnel/local";
/// Direct sessions one box serves at once; the next upgrade gets 503.
pub const MAX_DIRECT_SESSIONS: usize = 16;

#[derive(Clone)]
pub struct DirectState {
    /// `None` when remote access is off: the route answers 404 (there is
    /// no host static a phone could have pinned).
    pub host: Option<Arc<TunnelHost>>,
    /// The API the sessions dispatch into (never this route itself).
    pub api: Router,
    pub stop: watch::Receiver<bool>,
    pub active: Arc<AtomicUsize>,
    pub max: usize,
    pub timeouts: Timeouts,
}

impl DirectState {
    pub fn new(host: Option<Arc<TunnelHost>>, api: Router, stop: watch::Receiver<bool>) -> Self {
        Self {
            host,
            api,
            stop,
            active: Arc::new(AtomicUsize::new(0)),
            max: MAX_DIRECT_SESSIONS,
            timeouts: Timeouts::default(),
        }
    }
}

/// The route, with its own state and no bearer auth (the Noise handshake
/// authenticates both ends). Merge it beside the API router.
pub fn router(state: DirectState) -> Router {
    Router::new().route(PATH, get(upgrade)).with_state(state)
}

/// One slot among [`DirectState::max`]; freed on drop.
struct Slot(Arc<AtomicUsize>);

impl Slot {
    fn take(active: &Arc<AtomicUsize>, max: usize) -> Option<Self> {
        let mut n = active.load(Ordering::SeqCst);
        loop {
            if n >= max {
                return None;
            }
            match active.compare_exchange(n, n + 1, Ordering::SeqCst, Ordering::SeqCst) {
                Ok(_) => return Some(Self(active.clone())),
                Err(now) => n = now,
            }
        }
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn plain(status: StatusCode, msg: &'static str) -> Response {
    (status, msg).into_response()
}

fn has_token(headers: &HeaderMap, name: header::HeaderName, token: &str) -> bool {
    headers
        .get_all(name)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|t| t.trim().eq_ignore_ascii_case(token))
}

async fn upgrade(State(st): State<DirectState>, mut req: Request) -> Response {
    let Some(host) = st.host.clone() else {
        return plain(
            StatusCode::NOT_FOUND,
            "remote access is off on this box: no encrypted direct path",
        );
    };
    let h = req.headers();
    if !has_token(h, header::CONNECTION, "upgrade") || !has_token(h, header::UPGRADE, "websocket") {
        return plain(StatusCode::BAD_REQUEST, "expected a WebSocket upgrade");
    }
    if h.get(header::SEC_WEBSOCKET_VERSION)
        .and_then(|v| v.to_str().ok())
        != Some("13")
    {
        return plain(StatusCode::BAD_REQUEST, "unsupported WebSocket version");
    }
    let Some(key) = h.get(header::SEC_WEBSOCKET_KEY).cloned() else {
        return plain(StatusCode::BAD_REQUEST, "missing Sec-WebSocket-Key");
    };
    if !has_token(h, header::SEC_WEBSOCKET_PROTOCOL, SUBPROTOCOL) {
        return plain(
            StatusCode::UPGRADE_REQUIRED,
            "offer the hive-tunnel.1 subprotocol",
        );
    }
    let Some(on_upgrade) = req.extensions_mut().remove::<hyper::upgrade::OnUpgrade>() else {
        return plain(StatusCode::BAD_REQUEST, "this connection can't be upgraded");
    };
    let Some(slot) = Slot::take(&st.active, st.max) else {
        return plain(
            StatusCode::SERVICE_UNAVAILABLE,
            "too many direct sessions; try again shortly",
        );
    };
    let accept = derive_accept_key(key.as_bytes());
    tokio::spawn(async move {
        let _slot = slot;
        let upgraded = match on_upgrade.await {
            Ok(u) => u,
            Err(e) => {
                eprintln!("serve: direct session upgrade failed: {e}");
                return;
            }
        };
        let limit = Some(super::noise::MAX_MSG);
        let config = WebSocketConfig::default()
            .max_message_size(limit)
            .max_frame_size(limit);
        let ws =
            WebSocketStream::from_raw_socket(TokioIo::new(upgraded), Role::Server, Some(config))
                .await;
        let routers = Routers {
            api: st.api,
            provisional: None,
        };
        if let Err(e) = session::run(host, routers, ws, Mode::Direct, st.stop, st.timeouts).await {
            eprintln!("serve: direct session ended: {e:#}");
        }
    });
    let mut resp = Response::new(Body::empty());
    *resp.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    let hm = resp.headers_mut();
    hm.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
    hm.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    hm.insert(
        header::SEC_WEBSOCKET_PROTOCOL,
        HeaderValue::from_static(SUBPROTOCOL),
    );
    if let Ok(v) = HeaderValue::from_str(&accept) {
        hm.insert(header::SEC_WEBSOCKET_ACCEPT, v);
    }
    resp
}
