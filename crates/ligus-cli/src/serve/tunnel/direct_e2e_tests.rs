//! The encrypted direct path (spec §9.1) end to end: a real `ligus serve`
//! listener, a phone paired the normal way (through the fake relay), then
//! the same phone dialling `/v1/tunnel/local` on the box itself. Also what a
//! sniffer on the LAN sees, the refusals, and the deprecated plain path
//! (included from `serve/tests.rs` for its harness).

use std::sync::{Arc, Mutex};

use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::tunnel_e2e::{host_info, pair_link, parse_link, serve_with_relay, WAIT};
use super::*;
use crate::serve::tunnel::frame::{self, ResponseHead};
use crate::serve::tunnel::testkit::{self, ClientWs, FakeRelay, HostInfo, PhoneConn, PhoneKeys};

/// Pair a phone through the relay (as the app does at first) and return
/// its keys, pid and what it pinned from the link.
async fn paired_phone(h: &Harness, relay: &FakeRelay) -> (PhoneKeys, String, HostInfo) {
    let link = pair_link(h);
    let (_, _, _, ps) = parse_link(&link);
    relay
        .wait_for("enroll", |m| m["eid"] == ps.eid, WAIT)
        .await
        .unwrap();
    let info = host_info(h, &relay.url);
    let phone = PhoneKeys::generate();
    let (c, pid, _) = testkit::phone_enroll(&info, &phone, &ps, "Test iPhone")
        .await
        .unwrap();
    drop(c);
    (phone, pid, info)
}

async fn dial_local(addr: &str) -> anyhow::Result<ClientWs> {
    crate::serve::tunnel::control::dial(&format!("ws://{addr}/v1/tunnel/local")).await
}

async fn direct_session(
    addr: &str,
    phone: &PhoneKeys,
    info: &HostInfo,
) -> anyhow::Result<PhoneConn<ClientWs>> {
    let ws = dial_local(addr).await?;
    tokio::time::timeout(WAIT, PhoneConn::handshake(ws, phone, info))
        .await
        .map_err(|_| anyhow::anyhow!("handshake hung"))?
}

fn addr_of(h: &Harness) -> String {
    h.handle.addr.to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn direct_path_carries_the_api_end_to_end() {
    let relay = FakeRelay::start().await;
    let h = serve_with_relay(&relay.url).await;
    relay.wait_connected(WAIT).await.unwrap();
    let t = h.handle.shared.tunnel.clone().unwrap();
    let (phone, pid, info) = paired_phone(&h, &relay).await;

    let mut c = direct_session(&addr_of(&h), &phone, &info).await.unwrap();
    let health = c.request("GET", "/v1/health", None).await.unwrap();
    assert_eq!(health.status, 200);
    assert_eq!(
        health.json()["workspace"],
        json!(h.handle.shared.cfg.room),
        "a direct Noise peer counts as authorized"
    );
    let agents = c.request("GET", "/v1/agents", None).await.unwrap();
    assert_eq!(
        agents.status,
        200,
        "{}",
        String::from_utf8_lossy(&agents.body)
    );
    let chats = c.request("GET", "/v1/chats", None).await.unwrap();
    assert_eq!(chats.status, 200);
    // The phone's own direct token is handed out here too: it is inside Noise.
    let direct = c.request("GET", "/v1/tunnel/direct", None).await.unwrap();
    assert_eq!(direct.status, 200);

    // SSE over the direct session.
    let sse = c
        .open(
            "GET",
            "/v1/events",
            &[("accept", "text/event-stream")],
            None,
            true,
        )
        .await
        .unwrap();
    let head = c.recv_timeout(WAIT).await.unwrap();
    assert_eq!((head.ty, head.stream), (frame::RESPONSE, sse));
    let head: ResponseHead = serde_json::from_slice(&head.payload).unwrap();
    assert_eq!(head.status, 200);
    h.handle
        .shared
        .hub
        .emit("turn.status", json!({ "canary": "direct-sse" }));
    let mut text = String::new();
    while !text.contains("direct-sse") {
        let f = c.recv_timeout(WAIT).await.unwrap();
        if f.ty == frame::DATA && f.stream == sse {
            text.push_str(&String::from_utf8_lossy(&f.payload));
        }
    }
    c.send(frame::Frame::reset(sse, frame::reset::CANCEL, ""))
        .await
        .unwrap();

    // Revoked mid-session: the next request is refused (401, or the
    // session ends with GOAWAY revoked), and a new handshake gets no msg2.
    t.registry.revoke(&pid).unwrap();
    if let Ok(r) = c.request("GET", "/v1/chats", None).await {
        assert_eq!(r.status, 401);
    }
    assert!(
        direct_session(&addr_of(&h), &phone, &info).await.is_err(),
        "a revoked phone's static is refused"
    );
    h.handle.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn direct_path_refusals() {
    let relay = FakeRelay::start().await;
    let h = serve_with_relay(&relay.url).await;
    relay.wait_connected(WAIT).await.unwrap();
    let (_, _, info) = paired_phone(&h, &relay).await;
    let addr = addr_of(&h);

    // An unpaired static: closed without msg2.
    let err = direct_session(&addr, &PhoneKeys::generate(), &info)
        .await
        .err()
        .expect("unknown static refused");
    assert!(
        testkit::close_code(&err).is_some() || err.to_string().contains("closed"),
        "{err:#}"
    );

    // Pinned the wrong host key (another box, or a man in the middle): msg2
    // never decrypts, so the phone stops before sending anything.
    let other = HostInfo {
        hs: PhoneKeys::generate().static_pub(),
        ..info.clone()
    };
    assert!(direct_session(&addr, &PhoneKeys::generate(), &other)
        .await
        .is_err());

    // No subprotocol offered: 426, nothing upgraded.
    match tokio_tungstenite::connect_async(format!("ws://{addr}/v1/tunnel/local")).await {
        Err(tokio_tungstenite::tungstenite::Error::Http(r)) => assert_eq!(r.status(), 426),
        other => panic!("expected 426, got {:?}", other.map(|(_, r)| r.status())),
    }
    // Not an upgrade at all: 400 (and no bearer needed to be told so).
    let r = h
        .client
        .get(format!("{}/v1/tunnel/local", h.base))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);
    h.handle.shutdown();

    // A box without remote access has no host key: 404.
    let (endpoint, _) = spawn_model(vec![]).await;
    let plain = harness(&endpoint, "m", &[("README.md", "hi\n")]).await;
    let r = plain
        .client
        .get(format!("{}/v1/tunnel/local", plain.base))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 404);
    plain.handle.shutdown();
}

/// Everything that crossed a TCP proxy, both directions.
type Capture = Arc<Mutex<Vec<u8>>>;

/// A recording TCP proxy to `upstream`: what a sniffer on the Wi-Fi sees.
async fn sniffing_proxy(upstream: String) -> (String, Capture) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let cap: Capture = Arc::default();
    let seen = cap.clone();
    tokio::spawn(async move {
        while let Ok((down, _)) = listener.accept().await {
            let Ok(up) = TcpStream::connect(&upstream).await else {
                continue;
            };
            let (mut dr, mut dw) = down.into_split();
            let (mut ur, mut uw) = up.into_split();
            let a = seen.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16 * 1024];
                while let Ok(n) = dr.read(&mut buf).await {
                    if n == 0 || uw.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                    a.lock().unwrap().extend_from_slice(&buf[..n]);
                }
                let _ = uw.shutdown().await;
            });
            let b = seen.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16 * 1024];
                while let Ok(n) = ur.read(&mut buf).await {
                    if n == 0 || dw.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                    b.lock().unwrap().extend_from_slice(&buf[..n]);
                }
                let _ = dw.shutdown().await;
            });
        }
    });
    (addr, cap)
}

fn contains(hay: &[u8], needle: &str) -> bool {
    hay.windows(needle.len()).any(|w| w == needle.as_bytes())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lan_sniffer_sees_no_plaintext_on_the_direct_path() {
    let relay = FakeRelay::start().await;
    let h = serve_with_relay(&relay.url).await;
    relay.wait_connected(WAIT).await.unwrap();
    let (phone, pid, info) = paired_phone(&h, &relay).await;
    let own_token = h.handle.shared.direct_token_for(&pid);
    let title = "zebra-canary-7431 secret plans";

    // The encrypted direct path, through the sniffer.
    let (proxy, cap) = sniffing_proxy(addr_of(&h)).await;
    let mut c = direct_session(&proxy, &phone, &info).await.unwrap();
    let made = c
        .request("POST", "/v1/chats", Some(json!({ "title": title })))
        .await
        .unwrap();
    assert_eq!(made.status, 200, "{}", String::from_utf8_lossy(&made.body));
    let chats = c.request("GET", "/v1/chats", None).await.unwrap();
    assert!(
        String::from_utf8_lossy(&chats.body).contains("zebra-canary-7431"),
        "the phone reads the title"
    );
    let direct = c.request("GET", "/v1/tunnel/direct", None).await.unwrap();
    assert!(
        String::from_utf8_lossy(&direct.body).contains(&own_token),
        "the phone reads its token"
    );
    drop(c);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let seen = cap.lock().unwrap().clone();
    assert!(
        seen.len() > 1000,
        "the sniffer saw the session ({} bytes)",
        seen.len()
    );
    for secret in [
        own_token.as_str(),
        "ld1.",
        h.handle.shared.token().as_str(),
        "zebra-canary-7431",
        "/v1/chats",
        "/v1/tunnel/direct",
        "authorization",
        "Bearer",
        "\"chats\"",
        "workspace",
    ] {
        assert!(
            !contains(&seen, secret),
            "the LAN capture exposes {secret:?}"
        );
    }
    // Only the upgrade itself is plain: a path, and the protocol name.
    assert!(contains(&seen, "/v1/tunnel/local") && contains(&seen, "hive-tunnel.1"));

    // Control: the old plain path through the same kind of sniffer exposes
    // the token and the content (so the assertions above are meaningful),
    // still answers, and is marked deprecated.
    let (proxy, cap) = sniffing_proxy(addr_of(&h)).await;
    let r = h
        .client
        .get(format!("http://{proxy}/v1/chats"))
        .bearer_auth(&own_token)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(
        r.headers()
            .get(crate::serve::api::DIRECT_DEPRECATED_HEADER)
            .and_then(|v| v.to_str().ok()),
        Some("noise")
    );
    let body = r.text().await.unwrap();
    assert!(body.contains("zebra-canary-7431"));
    tokio::time::sleep(Duration::from_millis(200)).await;
    let seen = cap.lock().unwrap().clone();
    assert!(
        contains(&seen, &own_token) && contains(&seen, "zebra-canary-7431"),
        "the plain path is readable on the wire"
    );
    // The shared token isn't a phone's: no deprecation mark on it.
    let r = h
        .client
        .get(format!("{}/v1/chats", h.base))
        .bearer_auth(h.handle.shared.token())
        .send()
        .await
        .unwrap();
    assert!(r
        .headers()
        .get(crate::serve::api::DIRECT_DEPRECATED_HEADER)
        .is_none());
    h.handle.shutdown();
}
