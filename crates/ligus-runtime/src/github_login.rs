//! "Let agents use my GitHub login on this device": a device-local opt-in,
//! off by default, that lets `gh`, `git push` and GitHub API calls work inside
//! a turn while the agent never sees the token.
//!
//! How it works: a turn's egress proxy ([`crate::egress`]) normally splices
//! TLS through untouched. With the opt-in on for a turn, the proxy instead
//! answers `CONNECT` to exactly [`TOKEN_HOSTS`] itself: it terminates TLS with
//! a certificate from a **per-turn CA** (made in memory when the turn starts,
//! name-constrained to `github.com`, its private key never written anywhere),
//! adds this device's GitHub token to each request, and forwards it to the
//! real host over a verified TLS connection. The child trusts that CA through
//! the usual CA-bundle variables ([`child_env`]), so `git`, `curl`, Python,
//! Node and (on Linux) `gh` work unchanged.
//!
//! `gh` on macOS doesn't read those variables (Go uses the system verifier
//! there), so it gets `http_unix_socket` in a per-turn `gh` config instead: a
//! socket the proxy serves as plain HTTP, the only extra socket the Seatbelt
//! profile lets the turn reach. Requests on it must carry the socket's own
//! random token (`GH_TOKEN` in the child), which the proxy replaces.
//!
//! Rules that keep the token in:
//! - it is added only to requests whose host is exactly one of
//!   [`TOKEN_HOSTS`] (never a subdomain, a lookalike, or a redirect target:
//!   the proxy never follows redirects, the client does, and a redirect to
//!   another host goes through as an ordinary splice without the token);
//! - the client's own `Authorization`, `Proxy-Authorization` and `Cookie`
//!   are dropped first;
//! - it never appears in a response, an error, a log line or the child's
//!   environment;
//! - the source is asked once per turn, on first use ([`TokenSource`]).
//!
//! Whether a turn gets it at all is decided elsewhere: the device's opt-in
//! (`TurnPolicy::github_login`), an open, untightened envelope (never under
//! lockdown or dearth mode) and the people behind the turn
//! (`ChatService::trigger_may_use_github_login`).

use std::collections::HashMap;
use std::convert::Infallible;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};

use hyper::body::Incoming;
use ligus_forge::Secret;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// The hosts a GitHub-login turn's requests get the token on (port 443,
/// matched exactly).
pub const TOKEN_HOSTS: &[&str] = &["github.com", "api.github.com", "uploads.github.com"];

/// Whether `host` gets the token (exact match, case-insensitive, a trailing
/// dot ignored).
pub fn is_token_host(host: &str) -> bool {
    let h = host.trim().trim_end_matches('.');
    TOKEN_HOSTS.iter().any(|t| h.eq_ignore_ascii_case(t))
}

/// The hosts a GitHub-login turn reaches besides [`TOKEN_HOSTS`] (downloads
/// and raw files; spliced, never given the token): the `github` preset's.
pub fn plain_hosts() -> Vec<&'static str> {
    crate::egress::EgressPreset::Github.host_names().iter().copied().filter(|h| !is_token_host(h)).collect()
}

/// Where a turn's GitHub token comes from.
#[async_trait::async_trait]
pub trait TokenSource: Send + Sync {
    async fn token(&self) -> Option<Secret>;
}

/// This device's own GitHub login: its github.com connection in Settings →
/// Code hosts (`forges.toml` in `data_dir`, its token in the OS secret
/// store), else the GitHub CLI's (`gh auth token`).
pub struct DeviceLogin {
    pub data_dir: Option<PathBuf>,
}

/// Which login [`DeviceLogin`] uses, for Settings and `ligus doctor` (never
/// the token).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginStatus {
    /// `code-host` (Settings → Code hosts) or `gh`; `None` when there's none.
    pub source: Option<String>,
    /// One line for the person.
    pub detail: String,
}

impl DeviceLogin {
    fn code_host(&self) -> Option<Arc<dyn ligus_forge::CredentialSource>> {
        let dir = self.data_dir.as_deref()?;
        let all = ligus_forge::Connections::load(dir);
        let c = all.forges.iter().find(|c| c.id == ligus_forge::ForgeId::github_com() && c.auth != ligus_forge::AuthSource::None)?;
        Some(c.credentials(crate::forge_secrets::ForgeSecrets::for_data_dir(dir), None, Some(dir)))
    }

    /// Which login a turn would use, checked now.
    pub async fn status(&self) -> LoginStatus {
        if let Some(c) = self.code_host() {
            if c.source() != ligus_forge::AuthSource::Gh && c.signed_out_reason().is_none() {
                return LoginStatus { source: Some("code-host".into()), detail: "Uses your GitHub connection in Settings → Code hosts.".into() };
            }
        }
        let gh = ligus_forge::tokens::GhCredentials::new("github.com");
        let probe = tokio::task::spawn_blocking(move || gh.probe().map(|_| ())).await.unwrap_or_else(|e| Err(e.to_string()));
        match probe {
            Ok(()) => LoginStatus { source: Some("gh".into()), detail: "Uses the GitHub CLI's login on this device (gh auth login).".into() },
            Err(_) => LoginStatus {
                source: None,
                detail: "No GitHub login on this device yet: run gh auth login here, or connect GitHub in Settings → Code hosts.".into(),
            },
        }
    }
}

#[async_trait::async_trait]
impl TokenSource for DeviceLogin {
    async fn token(&self) -> Option<Secret> {
        if let Some(c) = self.code_host() {
            for p in [ligus_forge::Purpose::Write, ligus_forge::Purpose::Read] {
                if let Ok(Some(t)) = c.token(p).await {
                    if !t.is_empty() {
                        return Some(t);
                    }
                }
            }
        }
        let gh = ligus_forge::tokens::GhCredentials::new("github.com");
        tokio::task::spawn_blocking(move || gh.probe().ok()).await.ok().flatten()
    }
}

/// One turn's GitHub login: the per-turn CA, a TLS acceptor per token host,
/// and the token (asked for once).
pub struct GithubLogin {
    ca_pem: String,
    acceptors: HashMap<&'static str, tokio_rustls::TlsAcceptor>,
    source: Arc<dyn TokenSource>,
    token: tokio::sync::OnceCell<Option<Secret>>,
    client: OnceLock<reqwest::Client>,
    /// What a request on the macOS `gh` socket must carry (`GH_TOKEN` in
    /// the child; replaced by the real token).
    socket_token: String,
    /// Where the upstream requests go (tests point it at a local server).
    upstream: Upstream,
}

/// Where forwarded requests go: the real GitHub, or (tests) one local
/// server with its own CA.
#[derive(Clone)]
enum Upstream {
    Real,
    #[cfg(test)]
    Test { addr: std::net::SocketAddr, client: reqwest::Client },
}

/// How long the per-turn certificates are valid (a turn is far shorter).
const CERT_DAYS: i64 = 7;

impl GithubLogin {
    /// A fresh per-turn CA (name-constrained to `github.com`) and a leaf
    /// certificate for each of [`TOKEN_HOSTS`].
    pub fn new(source: Arc<dyn TokenSource>) -> std::io::Result<Self> {
        use rcgen::{BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, GeneralSubtree, IsCa, Issuer, KeyPair, KeyUsagePurpose, NameConstraints};
        let io = |e: rcgen::Error| std::io::Error::other(format!("couldn't make the turn's GitHub certificate: {e}"));
        let now = time::OffsetDateTime::now_utc();
        let (from, until) = (now - time::Duration::hours(1), now + time::Duration::days(CERT_DAYS));
        let mut ca = CertificateParams::new(Vec::<String>::new()).map_err(io)?;
        ca.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        ca.distinguished_name.push(DnType::CommonName, "Ligus turn CA (GitHub login, this turn only)");
        ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::DigitalSignature, KeyUsagePurpose::CrlSign];
        ca.name_constraints = Some(NameConstraints { permitted_subtrees: vec![GeneralSubtree::DnsName("github.com".into())], excluded_subtrees: Vec::new() });
        ca.not_before = from;
        ca.not_after = until;
        let ca_key = KeyPair::generate().map_err(io)?;
        let ca_cert = ca.self_signed(&ca_key).map_err(io)?;
        let ca_pem = ca_cert.pem();
        let issuer = Issuer::new(ca, ca_key);
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut acceptors = HashMap::new();
        for host in TOKEN_HOSTS {
            let mut p = CertificateParams::new(vec![host.to_string()]).map_err(io)?;
            p.distinguished_name.push(DnType::CommonName, *host);
            p.use_authority_key_identifier_extension = true;
            p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
            p.not_before = from;
            p.not_after = until;
            let key = KeyPair::generate().map_err(io)?;
            let cert = p.signed_by(&key, &issuer).map_err(io)?;
            let der = rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()));
            let mut cfg = rustls::ServerConfig::builder_with_provider(provider.clone())
                .with_safe_default_protocol_versions()
                .map_err(|e| std::io::Error::other(e.to_string()))?
                .with_no_client_auth()
                .with_single_cert(vec![cert.der().clone()], der)
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
            acceptors.insert(*host, tokio_rustls::TlsAcceptor::from(Arc::new(cfg)));
        }
        let mut raw = [0u8; 24];
        getrandom::fill(&mut raw).map_err(|e| std::io::Error::other(e.to_string()))?;
        let socket_token = format!("ligus_{}", raw.iter().map(|b| format!("{b:02x}")).collect::<String>());
        Ok(Self { ca_pem, acceptors, source, token: Default::default(), client: OnceLock::new(), socket_token, upstream: Upstream::Real })
    }

    /// The per-turn CA certificate (public; the child trusts it).
    pub fn ca_pem(&self) -> &str {
        &self.ca_pem
    }

    /// What `GH_TOKEN` is set to in the child: the `gh` socket's own token,
    /// never the GitHub token.
    pub fn socket_token(&self) -> &str {
        &self.socket_token
    }

    /// Whether the proxy answers this `CONNECT` itself.
    pub fn intercepts(&self, hp: &crate::egress::HostPort) -> bool {
        hp.port == 443 && is_token_host(&hp.host)
    }

    async fn token(&self) -> Option<Secret> {
        self.token.get_or_init(|| async { self.source.token().await }).await.clone()
    }

    fn client(&self) -> Result<reqwest::Client, String> {
        #[cfg(test)]
        if let Upstream::Test { client, .. } = &self.upstream {
            return Ok(client.clone());
        }
        if let Some(c) = self.client.get() {
            return Ok(c.clone());
        }
        let c = ligus_forge::http_client_builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(std::time::Duration::from_secs(30))
            .build()
            .map_err(|e| e.to_string())?;
        Ok(self.client.get_or_init(|| c).clone())
    }

    /// Serve a `CONNECT` to `host` (one of [`TOKEN_HOSTS`]): terminate TLS
    /// with the turn's certificate for it, then forward each request with
    /// the token. A ClientHello naming another server is cut.
    pub async fn serve_tls<S>(self: Arc<Self>, io: S, host: String)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let Some(acc) = self.acceptors.get(host.as_str()).cloned() else { return };
        let Ok(Ok(tls)) = tokio::time::timeout(std::time::Duration::from_secs(30), acc.accept(io)).await else { return };
        if tls.get_ref().1.server_name().is_some_and(|s| !s.trim_end_matches('.').eq_ignore_ascii_case(&host)) {
            return;
        }
        let me = self.clone();
        let svc = hyper::service::service_fn(move |req: hyper::Request<Incoming>| {
            let (me, host) = (me.clone(), host.clone());
            async move { Ok::<_, Infallible>(me.forward(req, &host, true).await) }
        });
        let _ = hyper::server::conn::http1::Builder::new().serve_connection(hyper_util::rt::TokioIo::new(tls), svc).await;
    }

    /// Serve the macOS `gh` socket: plain HTTP, routed by `Host`. A token
    /// host needs the socket's token (and gets the real one instead); the
    /// `github` preset's download hosts go through without one; anything
    /// else is refused.
    pub async fn serve_socket<S>(self: Arc<Self>, io: S)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let me = self.clone();
        let svc = hyper::service::service_fn(move |req: hyper::Request<Incoming>| {
            let me = me.clone();
            async move {
                let host = request_host(&req);
                let resp = match host {
                    Some(h) if is_token_host(&h) => {
                        if me.socket_authorized(&req) {
                            me.forward(req, &h.to_ascii_lowercase(), true).await
                        } else {
                            text(http::StatusCode::UNAUTHORIZED, "this socket answers only the turn's own gh")
                        }
                    }
                    Some(h) if plain_hosts().iter().any(|p| h.eq_ignore_ascii_case(p)) => me.forward(req, &h.to_ascii_lowercase(), false).await,
                    _ => text(http::StatusCode::FORBIDDEN, "only GitHub is reachable through this socket"),
                };
                Ok::<_, Infallible>(resp)
            }
        });
        let _ = hyper::server::conn::http1::Builder::new().serve_connection(hyper_util::rt::TokioIo::new(io), svc).await;
    }

    fn socket_authorized(&self, req: &hyper::Request<Incoming>) -> bool {
        req.headers().get_all(http::header::AUTHORIZATION).iter().any(|v| {
            let v = v.to_str().unwrap_or_default().trim();
            let cred = v.split_once(' ').map(|(scheme, c)| (scheme.to_ascii_lowercase(), c.trim()));
            matches!(cred, Some((s, c)) if (s == "token" || s == "bearer") && crate::egress::constant_eq(c.as_bytes(), self.socket_token.as_bytes()))
        })
    }

    /// Forward one request to `https://{host}`: hop-by-hop headers and the
    /// client's own credentials dropped, the token added when `add_token`,
    /// no redirect followed, the answer streamed back as is.
    async fn forward(&self, req: hyper::Request<Incoming>, host: &str, add_token: bool) -> http::Response<reqwest::Body> {
        let (parts, body) = req.into_parts();
        let pq = parts.uri.path_and_query().map(|p| p.as_str().to_string()).unwrap_or_else(|| "/".into());
        if !pq.starts_with('/') {
            return text(http::StatusCode::BAD_REQUEST, "bad request target");
        }
        let client = match self.client() {
            Ok(c) => c,
            Err(e) => return text(http::StatusCode::BAD_GATEWAY, &format!("couldn't reach GitHub: {e}")),
        };
        let url = match &self.upstream {
            Upstream::Real => format!("https://{host}{pq}"),
            #[cfg(test)]
            Upstream::Test { addr, .. } => format!("https://{host}:{}{pq}", addr.port()),
        };
        let mut rb = client.request(parts.method, url);
        for (k, v) in parts.headers.iter() {
            if dropped_request_header(k.as_str()) {
                continue;
            }
            rb = rb.header(k, v);
        }
        if add_token && is_token_host(host) {
            if let Some(t) = self.token().await {
                if let Some(v) = auth_value(host, &t) {
                    rb = rb.header(http::header::AUTHORIZATION, v);
                }
            } else {
                tracing::info!(target: "sandbox", "no GitHub login on this device; forwarding a turn's GitHub request without one");
            }
        }
        rb = rb.body(reqwest::Body::wrap(body));
        match rb.send().await {
            Ok(r) => {
                let mut resp: http::Response<reqwest::Body> = r.into();
                let drop: Vec<http::HeaderName> = resp.headers().keys().filter(|k| hop_by_hop(k.as_str())).cloned().collect();
                for k in drop {
                    resp.headers_mut().remove(k);
                }
                resp
            }
            Err(e) => text(http::StatusCode::BAD_GATEWAY, &format!("couldn't reach {host}: {}", crate::provider::http::root_cause(&e))),
        }
    }
}

/// The `Authorization` value for `host`: git over HTTPS on github.com takes
/// basic auth with the token as the password; the API hosts a bearer token.
/// Marked sensitive (never logged by the HTTP stack).
fn auth_value(host: &str, token: &Secret) -> Option<http::HeaderValue> {
    use base64::Engine;
    let raw = if host.eq_ignore_ascii_case("github.com") {
        let basic = zeroize::Zeroizing::new(format!("x-access-token:{}", token.expose()));
        zeroize::Zeroizing::new(format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(basic.as_bytes())))
    } else {
        zeroize::Zeroizing::new(format!("Bearer {}", token.expose()))
    };
    let mut v = http::HeaderValue::from_str(&raw).ok()?;
    v.set_sensitive(true);
    Some(v)
}

/// Request headers never forwarded: hop-by-hop, the client's own
/// credentials (the token replaces them), and what the HTTP stack sets.
fn dropped_request_header(name: &str) -> bool {
    hop_by_hop(name) || matches!(name.to_ascii_lowercase().as_str(), "authorization" | "proxy-authorization" | "cookie" | "host" | "content-length" | "expect")
}

fn hop_by_hop(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "connection" | "keep-alive" | "proxy-connection" | "proxy-authenticate" | "te" | "trailer" | "transfer-encoding" | "upgrade"
    )
}

/// The request's host (from `Host`, else an absolute-form target), without
/// a `:443`.
fn request_host(req: &hyper::Request<Incoming>) -> Option<String> {
    let raw = req.headers().get(http::header::HOST).and_then(|v| v.to_str().ok()).map(str::to_string).or_else(|| req.uri().authority().map(|a| a.to_string()))?;
    let raw = raw.trim().to_ascii_lowercase();
    let host = match raw.rsplit_once(':') {
        Some((h, "443")) => h.to_string(),
        Some((_, _)) => return None,
        None => raw,
    };
    Some(host.trim_end_matches('.').to_string())
}

fn text(status: http::StatusCode, msg: &str) -> http::Response<reqwest::Body> {
    let body = format!("{{\"message\":{}}}", serde_json::Value::String(format!("Ligus: {msg}")));
    let mut r = http::Response::new(reqwest::Body::from(body));
    *r.status_mut() = status;
    r.headers_mut().insert(http::header::CONTENT_TYPE, http::HeaderValue::from_static("application/json"));
    r
}

// ---------------------------------------------------------------------------
// The child's side
// ---------------------------------------------------------------------------

/// This host's trusted roots as PEM (the OS store; on Linux it honours
/// `SSL_CERT_FILE`), read once.
fn native_roots_pem() -> &'static str {
    static P: OnceLock<String> = OnceLock::new();
    P.get_or_init(|| {
        use base64::Engine;
        let mut out = String::new();
        for c in rustls_native_certs::load_native_certs().certs {
            let b64 = base64::engine::general_purpose::STANDARD.encode(c.as_ref());
            out.push_str("-----BEGIN CERTIFICATE-----\n");
            for chunk in b64.as_bytes().chunks(64) {
                out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
                out.push('\n');
            }
            out.push_str("-----END CERTIFICATE-----\n");
        }
        out
    })
}

/// The files a GitHub-login turn's child reads, under its scratch dir.
#[derive(Debug, Clone)]
pub struct ChildFiles {
    /// This host's roots plus the turn's CA.
    pub bundle: PathBuf,
    /// The turn's CA alone (Node's extra CA).
    pub ca: PathBuf,
    /// A `gh` config dir (HTTPS for git, no prompts, and on macOS the
    /// socket).
    pub gh_config: PathBuf,
}

/// Write the child's files into `dir` (the turn's scratch dir).
pub fn write_child_files(dir: &Path, login: &GithubLogin, socket: Option<&Path>) -> std::io::Result<ChildFiles> {
    let base = dir.join(".ligus-github");
    let gh = base.join("gh");
    std::fs::create_dir_all(&gh)?;
    let bundle = base.join("ca-bundle.pem");
    let ca = base.join("turn-ca.pem");
    std::fs::write(&bundle, format!("{}{}", native_roots_pem(), login.ca_pem()))?;
    std::fs::write(&ca, login.ca_pem())?;
    let mut cfg = String::from("# Written by Ligus for this turn: your GitHub login is added by Ligus, never stored here.\ngit_protocol: https\nprompt: disabled\n");
    if let Some(s) = socket {
        cfg.push_str(&format!("http_unix_socket: {}\n", s.display()));
    }
    std::fs::write(gh.join("config.yml"), cfg)?;
    Ok(ChildFiles { bundle, ca, gh_config: gh })
}

/// The child's environment for a GitHub-login turn: the CA bundle for every
/// TLS stack that reads one, `gh`'s config and its socket token. Never the
/// GitHub token.
pub fn child_env(files: &ChildFiles, login: &GithubLogin) -> Vec<(String, String)> {
    let b = files.bundle.to_string_lossy().into_owned();
    vec![
        ("SSL_CERT_FILE".into(), b.clone()),
        ("CURL_CA_BUNDLE".into(), b.clone()),
        ("GIT_SSL_CAINFO".into(), b.clone()),
        ("REQUESTS_CA_BUNDLE".into(), b),
        ("NODE_EXTRA_CA_CERTS".into(), files.ca.to_string_lossy().into_owned()),
        ("GH_CONFIG_DIR".into(), files.gh_config.to_string_lossy().into_owned()),
        ("GH_TOKEN".into(), login.socket_token().to_string()),
        ("GH_PROMPT_DISABLED".into(), "1".into()),
        ("GH_NO_UPDATE_NOTIFIER".into(), "1".into()),
        ("GIT_TERMINAL_PROMPT".into(), "0".into()),
    ]
}

/// A short path for the macOS `gh` socket (a unix socket path is limited to
/// 104 bytes there, and the turn's scratch dir is deeper than that):
/// `/private/tmp/ligus-gh-<uid>/<random>.sock`, in a 0700 dir this user owns.
#[cfg(target_os = "macos")]
pub fn socket_path() -> std::io::Result<PathBuf> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    // SAFETY: `getuid` has no preconditions and can't fail.
    let uid = unsafe { libc::getuid() };
    let dir = PathBuf::from(format!("/private/tmp/ligus-gh-{uid}"));
    match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    let m = std::fs::symlink_metadata(&dir)?;
    if !m.is_dir() || m.uid() != uid || m.mode() & 0o077 != 0 {
        return Err(std::io::Error::other(format!("{} isn't a private dir of this user", dir.display())));
    }
    let mut raw = [0u8; 8];
    getrandom::fill(&mut raw).map_err(|e| std::io::Error::other(e.to_string()))?;
    Ok(dir.join(format!("{}.sock", raw.iter().map(|b| format!("{b:02x}")).collect::<String>())))
}

// ---------------------------------------------------------------------------
// A stream with bytes already read in front
// ---------------------------------------------------------------------------

/// `inner` with `pre` (bytes read past a `CONNECT` head) served first.
pub(crate) struct Rewind<S> {
    pre: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S> Rewind<S> {
    pub(crate) fn new(pre: Vec<u8>, inner: S) -> Self {
        Self { pre, pos: 0, inner }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Rewind<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        if self.pos < self.pre.len() {
            let n = (self.pre.len() - self.pos).min(buf.remaining());
            let start = self.pos;
            buf.put_slice(&self.pre[start..start + n]);
            self.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Rewind<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
#[path = "github_login_tests.rs"]
mod tests;
