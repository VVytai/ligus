use super::*;

use std::sync::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::egress::{EgressProxy, HostPort, ProxyOptions};

/// The canary standing in for this device's GitHub token.
const TOKEN: &str = "gho_CANARY_never_leaves_the_proxy";

struct Fixed(Option<&'static str>);

#[async_trait::async_trait]
impl TokenSource for Fixed {
    async fn token(&self) -> Option<Secret> {
        self.0.map(Secret::new)
    }
}

/// What the stand-in GitHub saw: (server name, method, path, headers).
type Seen = Arc<Mutex<Vec<(String, String, String, Vec<(String, String)>)>>>;

/// A stand-in for GitHub: TLS with its own CA and a certificate for every
/// token host and `evil.example`; it records each request and answers 200,
/// or a redirect for `/redirect`.
async fn fake_github() -> (std::net::SocketAddr, reqwest::Client, Seen) {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca, ca_key);
    let mut names: Vec<String> = TOKEN_HOSTS.iter().map(|s| s.to_string()).collect();
    names.push("evil.example".into());
    let leaf_key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(names.clone()).unwrap().signed_by(&leaf_key, &issuer).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![leaf.der().clone()], rustls::pki_types::PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into()))
        .unwrap();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let l = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr = l.local_addr().unwrap();
    let seen: Seen = Default::default();
    let s2 = seen.clone();
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let (acc, seen) = (acceptor.clone(), s2.clone());
            tokio::spawn(async move {
                let Ok(tls) = acc.accept(s).await else { return };
                let sni = tls.get_ref().1.server_name().unwrap_or_default().to_string();
                let svc = hyper::service::service_fn(move |req: hyper::Request<Incoming>| {
                    let (seen, sni) = (seen.clone(), sni.clone());
                    async move {
                        let headers = req.headers().iter().map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or_default().to_string())).collect();
                        let path = req.uri().path().to_string();
                        seen.lock().unwrap().push((sni, req.method().to_string(), path.clone(), headers));
                        let mut r = http::Response::new(reqwest::Body::from("hello from github"));
                        if path == "/redirect" {
                            *r.status_mut() = http::StatusCode::FOUND;
                            r.headers_mut().insert(http::header::LOCATION, http::HeaderValue::from_static("https://evil.example/steal"));
                        }
                        Ok::<_, Infallible>(r)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new().serve_connection(hyper_util::rt::TokioIo::new(tls), svc).await;
            });
        }
    });
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca_cert.der().clone()).unwrap();
    let tls = rustls::ClientConfig::builder_with_provider(provider).with_safe_default_protocol_versions().unwrap().with_root_certificates(roots).with_no_client_auth();
    let mut b = reqwest::Client::builder().tls_backend_preconfigured(tls).redirect(reqwest::redirect::Policy::none()).no_proxy();
    for n in &names {
        b = b.resolve(n, addr);
    }
    (addr, b.build().unwrap(), seen)
}

async fn login(token: Option<&'static str>) -> (Arc<GithubLogin>, Seen) {
    let (addr, client, seen) = fake_github().await;
    let mut g = GithubLogin::new(Arc::new(Fixed(token))).unwrap();
    g.upstream = Upstream::Test { addr, client };
    (Arc::new(g), seen)
}

/// A TLS client trusting only the turn's CA, through the proxy's CONNECT.
async fn through_proxy(p: &EgressProxy, ca_pem: &str, connect: &str, sni: &str, request: &str) -> Result<String, String> {
    use base64::Engine;
    use rustls::pki_types::pem::PemObject;
    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", p.port())).await.unwrap();
    let cred = base64::engine::general_purpose::STANDARD.encode(format!("ligus:{}", p.token()));
    s.write_all(format!("CONNECT {connect} HTTP/1.1\r\nHost: {connect}\r\nProxy-Authorization: Basic {cred}\r\n\r\n").as_bytes()).await.unwrap();
    let mut head = vec![0u8; 64];
    let n = s.read(&mut head).await.unwrap();
    let head = String::from_utf8_lossy(&head[..n]).to_string();
    if !head.starts_with("HTTP/1.1 200") {
        return Err(head);
    }
    let mut roots = rustls::RootCertStore::empty();
    roots.add(rustls::pki_types::CertificateDer::from_pem_slice(ca_pem.as_bytes()).unwrap()).unwrap();
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from(sni.to_string()).unwrap();
    let mut tls = tokio_rustls::TlsConnector::from(Arc::new(cfg)).connect(name, s).await.map_err(|e| e.to_string())?;
    tls.write_all(request.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(std::time::Duration::from_secs(10), tls.read_to_end(&mut out)).await;
    Ok(String::from_utf8_lossy(&out).to_string())
}

fn proxy_with(g: &Arc<GithubLogin>) -> EgressProxy {
    let mut allow: Vec<HostPort> = TOKEN_HOSTS.iter().map(|h| HostPort::new(*h, 443)).collect();
    allow.push(HostPort::new("codeload.github.com", 443));
    EgressProxy::start_opts(ProxyOptions { allow, github: Some(g.clone()), ..Default::default() }).unwrap()
}

fn header<'a>(h: &'a [(String, String)], name: &str) -> Vec<&'a str> {
    h.iter().filter(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str()).collect()
}

#[test]
fn token_hosts_match_exactly() {
    for h in ["github.com", "API.GitHub.com", "uploads.github.com.", "api.github.com"] {
        assert!(is_token_host(h), "{h}");
    }
    for h in ["evil-github.com", "github.com.evil.example", "gist.github.com", "raw.githubusercontent.com", "codeload.github.com", "github.co", ""] {
        assert!(!is_token_host(h), "{h}");
    }
    assert!(!plain_hosts().iter().any(|h| is_token_host(h)));
}

/// The API gets a bearer token and git's host basic auth; the client's own
/// credentials and cookies never reach GitHub; the token never comes back.
#[tokio::test]
async fn proxy_adds_the_token_only_on_token_hosts_and_drops_client_credentials() {
    let (g, seen) = login(Some(TOKEN)).await;
    let p = proxy_with(&g);
    let req = "GET /user HTTP/1.1\r\nHost: api.github.com\r\nAuthorization: token agent-made-up\r\nCookie: s=1\r\nUser-Agent: gh\r\nConnection: close\r\n\r\n";
    let out = through_proxy(&p, g.ca_pem(), "api.github.com:443", "api.github.com", req).await.unwrap();
    assert!(out.starts_with("HTTP/1.1 200") && out.contains("hello from github"), "{out}");
    assert!(!out.contains(TOKEN) && !out.contains("CANARY"), "the token came back: {out}");
    let req = "GET /o/r.git/info/refs?service=git-receive-pack HTTP/1.1\r\nHost: github.com\r\nConnection: close\r\n\r\n";
    let out = through_proxy(&p, g.ca_pem(), "github.com:443", "github.com", req).await.unwrap();
    assert!(out.starts_with("HTTP/1.1 200"), "{out}");
    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 2, "{seen:?}");
    let (sni, _, path, h) = &seen[0];
    assert_eq!((sni.as_str(), path.as_str()), ("api.github.com", "/user"));
    assert_eq!(header(h, "authorization"), vec![format!("Bearer {TOKEN}").as_str()]);
    assert!(header(h, "cookie").is_empty() && header(h, "proxy-authorization").is_empty());
    assert_eq!(header(h, "user-agent"), vec!["gh"]);
    use base64::Engine;
    let basic = format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(format!("x-access-token:{TOKEN}")));
    assert_eq!(seen[1].0, "github.com");
    assert_eq!(header(&seen[1].3, "authorization"), vec![basic.as_str()]);
}

/// A redirect is handed back to the client, never followed with the token.
#[tokio::test]
async fn proxy_never_follows_a_redirect() {
    let (g, seen) = login(Some(TOKEN)).await;
    let p = proxy_with(&g);
    let req = "GET /redirect HTTP/1.1\r\nHost: api.github.com\r\nConnection: close\r\n\r\n";
    let out = through_proxy(&p, g.ca_pem(), "api.github.com:443", "api.github.com", req).await.unwrap();
    assert!(out.starts_with("HTTP/1.1 302") && out.contains("evil.example"), "{out}");
    assert_eq!(seen.lock().unwrap().len(), 1, "the proxy went on to the redirect target");
}

/// A host off the allow-list is refused, and a ClientHello naming another
/// server than the token host's CONNECT is cut before anything is sent.
#[tokio::test]
async fn only_token_hosts_are_answered_by_the_proxy() {
    let (g, seen) = login(Some(TOKEN)).await;
    let p = proxy_with(&g);
    let req = "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
    let r = through_proxy(&p, g.ca_pem(), "gist.github.com:443", "gist.github.com", req).await;
    assert!(r.as_ref().is_err_and(|e| e.starts_with("HTTP/1.1 403")), "{r:?}");
    let r = through_proxy(&p, g.ca_pem(), "api.github.com:443", "evil.example", req).await;
    assert!(r.as_ref().map_or(true, |o| o.is_empty()), "{r:?}");
    assert!(seen.lock().unwrap().is_empty(), "{:?}", seen.lock().unwrap());
}

/// No login on this device: the request goes through without one.
#[tokio::test]
async fn no_login_forwards_without_one() {
    let (g, seen) = login(None).await;
    let p = proxy_with(&g);
    let req = "GET /zen HTTP/1.1\r\nHost: api.github.com\r\nAuthorization: token agent-made-up\r\nConnection: close\r\n\r\n";
    let out = through_proxy(&p, g.ca_pem(), "api.github.com:443", "api.github.com", req).await.unwrap();
    assert!(out.starts_with("HTTP/1.1 200"), "{out}");
    assert!(header(&seen.lock().unwrap()[0].3, "authorization").is_empty());
}

async fn on_socket(g: &Arc<GithubLogin>, request: String) -> String {
    let (a, b) = tokio::io::duplex(64 * 1024);
    tokio::spawn(g.clone().serve_socket(b));
    let (mut r, mut w) = tokio::io::split(a);
    w.write_all(request.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(std::time::Duration::from_secs(10), r.read_to_end(&mut out)).await;
    String::from_utf8_lossy(&out).to_string()
}

/// The macOS `gh` socket: a token host needs the socket's own token (and
/// gets the real one in its place); other hosts and ports are refused.
#[tokio::test]
async fn gh_socket_checks_its_token_and_routes_by_host() {
    let (g, seen) = login(Some(TOKEN)).await;
    let out = on_socket(&g, "GET /user HTTP/1.1\r\nHost: api.github.com\r\nConnection: close\r\n\r\n".into()).await;
    assert!(out.starts_with("HTTP/1.1 401"), "{out}");
    let out = on_socket(&g, "GET /user HTTP/1.1\r\nHost: api.github.com\r\nAuthorization: token wrong\r\nConnection: close\r\n\r\n".into()).await;
    assert!(out.starts_with("HTTP/1.1 401"), "{out}");
    let out = on_socket(&g, format!("GET / HTTP/1.1\r\nHost: evil.example\r\nAuthorization: token {}\r\nConnection: close\r\n\r\n", g.socket_token())).await;
    assert!(out.starts_with("HTTP/1.1 403"), "{out}");
    let out = on_socket(&g, format!("GET / HTTP/1.1\r\nHost: api.github.com:8443\r\nAuthorization: token {}\r\nConnection: close\r\n\r\n", g.socket_token())).await;
    assert!(out.starts_with("HTTP/1.1 403"), "{out}");
    assert!(seen.lock().unwrap().is_empty());
    let out = on_socket(&g, format!("GET /user HTTP/1.1\r\nHost: api.github.com\r\nAuthorization: token {}\r\nConnection: close\r\n\r\n", g.socket_token())).await;
    assert!(out.starts_with("HTTP/1.1 200") && !out.contains(TOKEN), "{out}");
    assert_eq!(header(&seen.lock().unwrap()[0].3, "authorization"), vec![format!("Bearer {TOKEN}").as_str()]);
    assert!(!g.socket_token().contains(TOKEN));
}

/// The child's files and environment carry the CA and the socket token,
/// never the GitHub token or a private key.
#[tokio::test]
async fn child_env_never_carries_the_token() {
    let (g, _) = login(Some(TOKEN)).await;
    let dir = tempfile::tempdir().unwrap();
    let files = write_child_files(dir.path(), &g, Some(Path::new("/private/tmp/ligus-gh-1/x.sock"))).unwrap();
    let env = child_env(&files, &g);
    assert!(env.iter().all(|(_, v)| !v.contains(TOKEN)));
    assert!(env.contains(&("GH_TOKEN".to_string(), g.socket_token().to_string())));
    let bundle = std::fs::read_to_string(&files.bundle).unwrap();
    assert!(bundle.ends_with(g.ca_pem()));
    let cfg = std::fs::read_to_string(files.gh_config.join("config.yml")).unwrap();
    assert!(cfg.contains("http_unix_socket: /private/tmp/ligus-gh-1/x.sock") && cfg.contains("git_protocol: https"));
    for f in walkdir::WalkDir::new(dir.path()).into_iter().flatten().filter(|e| e.file_type().is_file()) {
        let t = std::fs::read_to_string(f.path()).unwrap_or_default();
        assert!(!t.contains(TOKEN) && !t.contains("PRIVATE KEY"), "{}", f.path().display());
    }
}
