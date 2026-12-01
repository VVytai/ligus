//! Links and addresses the phone is handed by someone else: `ligus://` deep
//! links (a pairing link from a QR code or a paste, a chat or proposal from
//! a notification), the relay URL inside a pairing link, and a host address
//! a person types. Each is read strictly here before the app uses any part
//! of it.

use std::net::{Ipv4Addr, Ipv6Addr};

use ligus_core::tunnel::{
    b64u, b64u_decode, b64u_fixed, is_id22, pairing::PairingSecret, SKEW_SECS,
};

use crate::CoreResult;

/// The scheme of every link the app accepts and writes.
pub const SCHEME: &str = "ligus";
/// `ligus serve`'s default port, used when only a host was typed.
pub const DEFAULT_PORT: u16 = 8787;

// ── Host addresses ───────────────────────────────────────────────────────────

/// What kind of host an address names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum HostKind {
    Ipv4,
    Ipv6,
    Name,
}

/// A host address, validated, and the base URL the API client uses.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ServerAddress {
    /// `scheme://host[:port][/prefix]`, IPv6 bracketed (zone as `%25…`).
    pub url: String,
    /// `http` or `https`.
    pub scheme: String,
    /// The host without brackets or zone, lower-case.
    pub host: String,
    pub kind: HostKind,
    pub port: Option<u16>,
    /// Whether the app may use plain HTTP to it (always true for https): a
    /// private, loopback, link-local, CGNAT/Tailscale or ULA address, or a
    /// `.ts.net`, `.home.arpa`, `.internal`, `.lan`, `.local` or unqualified
    /// name. The direct path refuses any other `http://` address.
    pub plain_http_allowed: bool,
}

/// Why an address isn't one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum AddressError {
    #[error("Enter the address of the computer running ligus serve.")]
    Empty,
    #[error("“{scheme}://” isn't supported. Use http:// or https://.")]
    UnsupportedScheme { scheme: String },
    #[error("The address has no host name or IP address.")]
    MissingHost,
    #[error("“{port}” isn't a valid port. Use a number from 1 to 65535.")]
    InvalidPort { port: String },
    #[error("“{host}” isn't a valid host name. Use letters, digits, hyphens and dots.")]
    InvalidHost { host: String },
    #[error("“{host}” isn't a valid IPv4 address.")]
    InvalidIpv4 { host: String },
    #[error("“{host}” isn't a valid IPv6 address.")]
    InvalidIpv6 { host: String },
    #[error(
        "Leave the user name and password out of the address; the token goes in its own field."
    )]
    Credentials,
    #[error("The address can't contain “?” or “#”.")]
    QueryOrFragment,
}

/// RFC 1123 host names: dot-separated labels of ASCII letters, digits and
/// inner hyphens, each 1–63 characters, 253 in all; the last label isn't all
/// digits.
fn is_valid_host_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 253 {
        return false;
    }
    let labels: Vec<&str> = name.split('.').collect();
    for l in &labels {
        if l.is_empty()
            || l.len() > 63
            || !l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || l.starts_with('-')
            || l.ends_with('-')
        {
            return false;
        }
    }
    !labels
        .last()
        .is_some_and(|l| l.bytes().all(|b| b.is_ascii_digit()))
}

/// Whether plain HTTP is allowed to `host` (see [`ServerAddress::plain_http_allowed`]).
pub fn plain_http_allowed(host: &str, kind: HostKind) -> bool {
    match kind {
        HostKind::Name => {
            let h = host.to_ascii_lowercase();
            if !h.contains('.') || h == "local" || h.ends_with(".local") {
                return true;
            }
            ["ts.net", "home.arpa", "internal", "lan"]
                .iter()
                .any(|s| h == *s || h.ends_with(&format!(".{s}")))
        }
        HostKind::Ipv4 => host.parse::<Ipv4Addr>().is_ok_and(|a| {
            let b = a.octets();
            b[0] == 10
                || b[0] == 127
                || (b[0] == 172 && (16..=31).contains(&b[1]))
                || (b[0] == 192 && b[1] == 168)
                || (b[0] == 169 && b[1] == 254)
                || (b[0] == 100 && (64..=127).contains(&b[1]))
        }),
        HostKind::Ipv6 => host.parse::<Ipv6Addr>().is_ok_and(|a| {
            let b = a.octets();
            a.is_loopback() || (b[0] & 0xfe) == 0xfc || (b[0] == 0xfe && (b[1] & 0xc0) == 0x80)
        }),
    }
}

/// Parse a host address as a person types it: `http://` or `https://` (none
/// means `http://`), a host name, an IPv4 literal or an IPv6 literal
/// (bracketed or bare, with an optional zone), an optional port and an
/// optional path prefix. With no scheme and no port, `default_port` is
/// added.
#[uniffi::export]
pub fn parse_server_address(
    raw: String,
    default_port: Option<u16>,
) -> Result<ServerAddress, AddressError> {
    let text = raw.trim();
    if text.is_empty() {
        return Err(AddressError::Empty);
    }
    let mut scheme = "http".to_string();
    let mut rest = text;
    let mut implied_scheme = true;
    if let Some(i) = text.find("://") {
        let s = text[..i].to_ascii_lowercase();
        if s != "http" && s != "https" {
            return Err(AddressError::UnsupportedScheme { scheme: s });
        }
        scheme = s;
        rest = &text[i + 3..];
        implied_scheme = false;
    } else if let Some(colon) = text.find(':') {
        let before = &text[..colon];
        if !before.is_empty() && before.chars().all(char::is_alphabetic) {
            let lower = before.to_lowercase();
            if ["ftp", "ws", "wss", "file", "hive", "ligus", "mailto"].contains(&lower.as_str()) {
                return Err(AddressError::UnsupportedScheme { scheme: lower });
            }
        }
    }
    if rest.chars().any(char::is_whitespace) {
        return Err(AddressError::InvalidHost {
            host: rest.to_string(),
        });
    }
    if rest.contains('?') || rest.contains('#') {
        return Err(AddressError::QueryOrFragment);
    }
    let (authority, mut path) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].to_string()),
        None => (rest, String::new()),
    };
    while path.ends_with('/') {
        path.pop();
    }
    if path.chars().any(|c| c.is_control() || c == '\\') {
        return Err(AddressError::InvalidHost {
            host: rest.to_string(),
        });
    }
    if authority.contains('@') {
        return Err(AddressError::Credentials);
    }
    if authority.is_empty() {
        return Err(AddressError::MissingHost);
    }

    let (host_part, port_text, bracketed) = if let Some(inner) = authority.strip_prefix('[') {
        let close = inner.find(']').ok_or_else(|| AddressError::InvalidIpv6 {
            host: authority.to_string(),
        })?;
        let after = &inner[close + 1..];
        let port = if after.is_empty() {
            None
        } else {
            Some(
                after
                    .strip_prefix(':')
                    .ok_or_else(|| AddressError::InvalidIpv6 {
                        host: authority.to_string(),
                    })?
                    .to_string(),
            )
        };
        (inner[..close].to_string(), port, true)
    } else if authority.matches(':').count() >= 2 {
        (authority.to_string(), None, true)
    } else if let Some(c) = authority.find(':') {
        (
            authority[..c].to_string(),
            Some(authority[c + 1..].to_string()),
            false,
        )
    } else {
        (authority.to_string(), None, false)
    };
    if host_part.is_empty() {
        return Err(AddressError::MissingHost);
    }

    let port = match port_text {
        Some(p) => {
            if p.is_empty() || p.len() > 5 || !p.bytes().all(|b| b.is_ascii_digit()) {
                return Err(AddressError::InvalidPort { port: p });
            }
            match p.parse::<u32>() {
                Ok(n) if (1..=65535).contains(&n) => Some(n as u16),
                _ => return Err(AddressError::InvalidPort { port: p }),
            }
        }
        None if implied_scheme => default_port,
        None => None,
    };

    let (kind, host, url_host) = if bracketed {
        let (addr, zone) = match host_part.find('%') {
            Some(i) => {
                let mut z = host_part[i + 1..].to_string();
                if z.starts_with("25") && z.len() > 2 {
                    z.drain(..2);
                }
                if z.is_empty() || !z.chars().all(|c| c.is_ascii_alphanumeric()) {
                    return Err(AddressError::InvalidIpv6 {
                        host: host_part.clone(),
                    });
                }
                (host_part[..i].to_string(), Some(z))
            }
            None => (host_part.clone(), None),
        };
        if addr.parse::<Ipv6Addr>().is_err() {
            return Err(AddressError::InvalidIpv6 {
                host: host_part.clone(),
            });
        }
        let host = addr.to_ascii_lowercase();
        let url_host = format!(
            "[{host}{}]",
            zone.map(|z| format!("%25{z}")).unwrap_or_default()
        );
        (HostKind::Ipv6, host, url_host)
    } else if host_part.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        if host_part.parse::<Ipv4Addr>().is_err() {
            return Err(AddressError::InvalidIpv4 {
                host: host_part.clone(),
            });
        }
        (HostKind::Ipv4, host_part.clone(), host_part.clone())
    } else {
        let mut name = host_part.to_ascii_lowercase();
        if name.ends_with('.') {
            name.pop();
        }
        if !is_valid_host_name(&name) {
            return Err(AddressError::InvalidHost {
                host: host_part.clone(),
            });
        }
        (HostKind::Name, name.clone(), name)
    };

    let mut url = format!("{scheme}://{url_host}");
    if let Some(p) = port {
        url.push_str(&format!(":{p}"));
    }
    url.push_str(&path);
    let plain_http_allowed = scheme == "https" || plain_http_allowed(&host, kind);
    Ok(ServerAddress {
        url,
        scheme,
        host,
        kind,
        port,
        plain_http_allowed,
    })
}

// ── Pairing links (relay-tunnel.md §4) ──────────────────────────────────────

/// The direct path of a pairing link: plain HTTP inside the LAN or tailnet,
/// with a bearer token.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DirectServer {
    pub base_url: String,
    pub token: String,
    /// Whether the app may use plain HTTP to it; a direct path with `false`
    /// is refused.
    pub plain_http_allowed: bool,
}

/// The relay half of a v2 pairing link: who the host is, how to reach it
/// through a relay, and the one-time pairing secret.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct TunnelInvite {
    pub host_id: String,
    /// The host's Noise static public key (32 bytes): the trust anchor.
    pub host_static: Vec<u8>,
    /// The relay base URL (`https://…`, no trailing `/`).
    pub relay_url: String,
    /// The pairing secret `ps` (32 bytes). Secret: keep it only for the
    /// enrollment.
    pub pairing_secret: Vec<u8>,
    /// Expiry of `ps`, Unix seconds.
    pub expires: i64,
}

/// Everything a pairing link offers: a direct path, a relay path, or both.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PairingOffer {
    pub direct: Option<DirectServer>,
    pub tunnel: Option<TunnelInvite>,
}

/// Why a pairing link can't be used.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum PairingLinkError {
    #[error("This isn't a Ligus pairing link.")]
    NotAPairingLink,
    #[error("The pairing link is missing “{param}”.")]
    Missing { param: String },
    #[error("The pairing link has an invalid “{param}”.")]
    Invalid { param: String },
    #[error("The relay address in the pairing link must use https://.")]
    InsecureRelay,
    #[error("This pairing link is version {version}; update the app.")]
    UnsupportedVersion { version: String },
}

/// A `ligus://…` link split into its parts. Query values are
/// percent-decoded (`+` stays `+`); the first of a repeated name wins.
struct RawLink {
    host: String,
    path: String,
    query: Vec<(String, String)>,
}

fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let h = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(h, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn raw_link(text: &str) -> Option<RawLink> {
    let t = text.trim();
    if t.len() > 8192 || t.chars().any(|c| c.is_control() || c == ' ') {
        return None;
    }
    let i = t.find("://")?;
    if !t[..i].eq_ignore_ascii_case(SCHEME) {
        return None;
    }
    let rest = &t[i + 3..];
    let rest = rest.split('#').next().unwrap_or("");
    let (before_q, query) = match rest.find('?') {
        Some(q) => (&rest[..q], &rest[q + 1..]),
        None => (rest, ""),
    };
    let (host, path) = match before_q.find('/') {
        Some(s) => (&before_q[..s], &before_q[s..]),
        None => (before_q, ""),
    };
    let mut items = Vec::new();
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        items.push((percent_decode(k)?, percent_decode(v)?));
    }
    Some(RawLink {
        host: host.to_ascii_lowercase(),
        path: path.to_string(),
        query: items,
    })
}

impl RawLink {
    fn value(&self, name: &str) -> Option<&str> {
        self.query
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

fn is_loopback_host(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    h == "localhost" || h == "127.0.0.1" || h == "::1" || h == "[::1]"
}

/// The relay base URL inside a v2 link: `https://host[:port][/prefix]` (no
/// query, fragment, credentials or trailing `/`); `http://` only for
/// loopback, or anywhere when `allow_insecure` (debug builds).
fn relay_url(raw: &str, allow_insecure: bool) -> Result<String, PairingLinkError> {
    let invalid = || PairingLinkError::Invalid {
        param: "relay".into(),
    };
    if raw.ends_with('/') || raw.contains('?') || raw.contains('#') || raw.contains('@') {
        return Err(invalid());
    }
    let i = raw.find("://").ok_or_else(invalid)?;
    let scheme = raw[..i].to_ascii_lowercase();
    if scheme != "https" && scheme != "http" {
        return Err(invalid());
    }
    let a = parse_server_address(raw.to_string(), None).map_err(|_| invalid())?;
    if scheme == "http" && !allow_insecure && !is_loopback_host(&a.host) {
        return Err(PairingLinkError::InsecureRelay);
    }
    Ok(a.url)
}

fn pairing_offer(
    link: &RawLink,
    allow_insecure_relay: bool,
) -> Result<PairingOffer, PairingLinkError> {
    use PairingLinkError::*;
    let missing = |p: &str| Missing { param: p.into() };
    let invalid = |p: &str| Invalid { param: p.into() };
    let mut direct = None;
    if let Some(encoded) = link.value("url") {
        let token = link
            .value("token")
            .filter(|t| !t.is_empty())
            .ok_or_else(|| missing("token"))?;
        if token.len() > 512 || !token.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(invalid("token"));
        }
        let decoded = lenient_b64u_text(encoded).ok_or_else(|| invalid("url"))?;
        let server = parse_server_address(decoded, None).map_err(|_| invalid("url"))?;
        direct = Some(DirectServer {
            base_url: server.url,
            token: token.to_string(),
            plain_http_allowed: server.plain_http_allowed,
        });
    }
    let Some(v) = link.value("v") else {
        return direct
            .map(|d| PairingOffer {
                direct: Some(d),
                tunnel: None,
            })
            .ok_or_else(|| missing("url"));
    };
    if v != "2" {
        return Err(UnsupportedVersion {
            version: v.chars().take(16).collect(),
        });
    }
    let hid = link.value("hid").ok_or_else(|| missing("hid"))?;
    if !is_id22(hid) {
        return Err(invalid("hid"));
    }
    let hs: [u8; 32] =
        b64u_fixed(link.value("hs").ok_or_else(|| missing("hs"))?).map_err(|_| invalid("hs"))?;
    let relay_raw = b64u_decode(link.value("relay").ok_or_else(|| missing("relay"))?)
        .map_err(|_| invalid("relay"))?;
    let relay_raw = String::from_utf8(relay_raw).map_err(|_| invalid("relay"))?;
    let relay = relay_url(&relay_raw, allow_insecure_relay)?;
    let ps: [u8; 32] =
        b64u_fixed(link.value("ps").ok_or_else(|| missing("ps"))?).map_err(|_| invalid("ps"))?;
    let exp_text = link.value("exp").ok_or_else(|| missing("exp"))?;
    let exp: i64 = exp_text
        .parse()
        .ok()
        .filter(|e| *e > 0 && exp_text.bytes().all(|b| b.is_ascii_digit()))
        .ok_or_else(|| invalid("exp"))?;
    Ok(PairingOffer {
        direct,
        tunnel: Some(TunnelInvite {
            host_id: hid.to_string(),
            host_static: hs.to_vec(),
            relay_url: relay,
            pairing_secret: ps.to_vec(),
            expires: exp,
        }),
    })
}

/// The v1 `url` parameter: base64url of the server URL, padding tolerated
/// (older hosts wrote it either way).
fn lenient_b64u_text(s: &str) -> Option<String> {
    let trimmed = s.trim_end_matches('=');
    String::from_utf8(b64u_decode(trimmed).ok()?).ok()
}

/// Read a pairing link (`ligus://pair?…`, from a QR code or a paste;
/// surrounding whitespace is ignored). v1 links (`url` + `token`) offer a
/// direct path; `v=2` adds the relay path, every field required. Expiry is
/// checked separately ([`pairing_expired`]) so an expired link can say so.
#[uniffi::export]
pub fn parse_pairing_link(
    text: String,
    allow_insecure_relay: bool,
) -> Result<PairingOffer, PairingLinkError> {
    let link = raw_link(&text)
        .filter(|l| l.host == "pair")
        .ok_or(PairingLinkError::NotAPairingLink)?;
    pairing_offer(&link, allow_insecure_relay)
}

/// Whether a link's pairing secret has expired: `exp < now − 300`.
#[uniffi::export]
pub fn pairing_expired(expires: i64, now: i64) -> bool {
    expires < now.saturating_sub(SKEW_SECS as i64)
}

/// What a pairing secret derives (§4): `eid` and `tag` go to the relay,
/// `psk` keys the enrollment's Noise handshake.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PairingKeys {
    pub eid: String,
    /// base64url of `tag` (what the phone sends in `enroll`).
    pub tag: String,
    /// `b64u(SHA256(tag))`.
    pub tag_hash: String,
    pub psk: Vec<u8>,
}

#[uniffi::export]
pub fn pairing_derive(pairing_secret: Vec<u8>) -> CoreResult<PairingKeys> {
    let ps = crate::identity::secret(pairing_secret);
    let ps: [u8; 32] = crate::fixed("pairing secret", &ps)?;
    let s = PairingSecret::from_bytes(ps);
    Ok(PairingKeys {
        eid: s.eid.clone(),
        tag: b64u(s.tag),
        tag_hash: s.tag_hash(),
        psk: s.psk.to_vec(),
    })
}

// ── Deep links ───────────────────────────────────────────────────────────────

/// A `ligus://` link the app opens.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum DeepLink {
    Pair {
        offer: PairingOffer,
    },
    Chat {
        id: String,
    },
    Proposal {
        id: String,
    },
    /// A join request waiting for number matching.
    Approval {
        rid: String,
    },
}

/// Whether `id` is safe as one API path segment: 1–128 characters, not `.`
/// or `..`, no `/ ? # \` and no control characters. Every id a link or a
/// notification names is checked with this before it is used.
#[uniffi::export]
pub fn is_safe_id(id: String) -> bool {
    !id.is_empty()
        && id.chars().count() <= 128
        && id != "."
        && id != ".."
        && !id.chars().any(|c| "/?#\\".contains(c) || c.is_control())
}

fn segment_id(path: &str) -> Option<String> {
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if segs.len() != 1 {
        return None;
    }
    let id = percent_decode(segs[0])?;
    is_safe_id(id.clone()).then_some(id)
}

/// Read a deep link. `None` for anything the app doesn't open (another
/// scheme, an unknown route, a bad id, a pairing link that doesn't parse).
#[uniffi::export]
pub fn parse_deep_link(text: String, allow_insecure_relay: bool) -> Option<DeepLink> {
    let link = raw_link(&text)?;
    match link.host.as_str() {
        "pair" => pairing_offer(&link, allow_insecure_relay)
            .ok()
            .map(|offer| DeepLink::Pair { offer }),
        "chat" => segment_id(&link.path).map(|id| DeepLink::Chat { id }),
        "proposal" => segment_id(&link.path).map(|id| DeepLink::Proposal { id }),
        "approval" => segment_id(&link.path).map(|rid| DeepLink::Approval { rid }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_parse_as_the_phone_reads_them() {
        let a = parse_server_address("my-mac.local".into(), Some(DEFAULT_PORT)).unwrap();
        assert_eq!(a.url, "http://my-mac.local:8787");
        assert!(a.plain_http_allowed);
        let a = parse_server_address(
            "https://ligus.example.com/prefix/".into(),
            Some(DEFAULT_PORT),
        )
        .unwrap();
        assert_eq!(
            (a.url.as_str(), a.port),
            ("https://ligus.example.com/prefix", None)
        );
        let a = parse_server_address("[fd7a:115c:a1e0::1]:8787".into(), None).unwrap();
        assert_eq!(
            (a.kind, a.url.as_str(), a.plain_http_allowed),
            (HostKind::Ipv6, "http://[fd7a:115c:a1e0::1]:8787", true)
        );
        let a = parse_server_address("fe80::1%en0".into(), None).unwrap();
        assert_eq!(a.url, "http://[fe80::1%25en0]");
        let a = parse_server_address("http://8.8.8.8:8787".into(), None).unwrap();
        assert!(
            !a.plain_http_allowed,
            "a public address isn't allowed plain HTTP"
        );
        assert!(
            parse_server_address("100.101.102.103".into(), None)
                .unwrap()
                .plain_http_allowed
        );
        assert_eq!(
            parse_server_address("ftp://x".into(), None),
            Err(AddressError::UnsupportedScheme {
                scheme: "ftp".into()
            })
        );
        assert_eq!(
            parse_server_address("u:p@host".into(), None),
            Err(AddressError::Credentials)
        );
        assert_eq!(
            parse_server_address("host?x".into(), None),
            Err(AddressError::QueryOrFragment)
        );
        assert_eq!(
            parse_server_address("host:0".into(), None),
            Err(AddressError::InvalidPort { port: "0".into() })
        );
        assert_eq!(
            parse_server_address("256.1.1.1".into(), None),
            Err(AddressError::InvalidIpv4 {
                host: "256.1.1.1".into()
            })
        );
        assert_eq!(
            parse_server_address("-bad".into(), None),
            Err(AddressError::InvalidHost {
                host: "-bad".into()
            })
        );
        assert_eq!(
            parse_server_address("   ".into(), None),
            Err(AddressError::Empty)
        );
    }

    #[test]
    fn deep_links_name_one_safe_id() {
        assert_eq!(
            parse_deep_link("ligus://chat/abc".into(), false),
            Some(DeepLink::Chat { id: "abc".into() })
        );
        assert_eq!(
            parse_deep_link("LIGUS://proposal/p1".into(), false),
            Some(DeepLink::Proposal { id: "p1".into() })
        );
        for bad in [
            "ligus://chat/a/b",
            "ligus://chat/..",
            "ligus://chat/%2F",
            "ligus://chat/",
            "ligus://chat/a%00",
            "hive://chat/a",
            "https://chat/a",
            "ligus://other/a",
        ] {
            assert_eq!(parse_deep_link(bad.into(), false), None, "{bad}");
        }
        assert!(!is_safe_id("x".repeat(129)));
    }

    #[test]
    fn relay_urls_must_be_https() {
        let enc = |s: &str| b64u(s);
        let link = |relay: &str| {
            format!(
                "ligus://pair?v=2&hid=2LGZFj2lCKlo49_pwPzGjw&hs={}&relay={}&ps={}&exp=1793000600",
                b64u([7u8; 32]),
                enc(relay),
                b64u([9u8; 32])
            )
        };
        assert!(parse_pairing_link(link("https://relay.example.com"), false).is_ok());
        assert!(parse_pairing_link(link("https://relay.example.com/base"), false).is_ok());
        assert_eq!(
            parse_pairing_link(link("http://relay.example.com"), false),
            Err(PairingLinkError::InsecureRelay)
        );
        assert!(parse_pairing_link(link("http://relay.example.com"), true).is_ok());
        assert!(parse_pairing_link(link("http://127.0.0.1:8080"), false).is_ok());
        for bad in [
            "https://relay.example.com/",
            "https://u@relay.example.com",
            "https://relay.example.com?x",
            "wss://relay.example.com",
            "relay.example.com",
        ] {
            assert_eq!(
                parse_pairing_link(link(bad), true),
                Err(PairingLinkError::Invalid {
                    param: "relay".into()
                }),
                "{bad}"
            );
        }
    }

    #[test]
    fn expiry_allows_five_minutes_of_skew() {
        assert!(!pairing_expired(1000, 1300));
        assert!(pairing_expired(1000, 1301));
    }
}
