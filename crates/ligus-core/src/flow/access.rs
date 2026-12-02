//! Agent access requests: an agent asks for one narrow grant (a public host,
//! a network preset, web search, read-only GitHub, ...) with a reason, the
//! host that runs the turn checks it and posts a grant card (a
//! [`super::HumanAsk`] whose effect kind is [`super::EFFECT_ACCESS`]), and
//! the person at the root of the turn answers it.
//!
//! This module is what every device agrees on: the request's items and
//! their wire form, the **never-requestable** list (checked by the host
//! when it posts and again by every reader when it folds, so a forged
//! record draws as a plain question), and how a counted answer reads as a
//! grant. Which grants a host applies, and when they lapse, is the host's
//! own business (`ligus-runtime`), from its own fold and clock.

use std::net::{IpAddr, Ipv4Addr};

use serde::{Deserialize, Deserializer, Serialize};
use uuid::Uuid;

use super::AskState;

/// [`AccessEffect::v`] this build writes and reads.
pub const ACCESS_V1: u8 = 1;
/// [`super::HumanAnswered::grant_v`] a device writes once it drew the
/// access effect from the verified ask (an older device never writes it,
/// so its answer never counts).
pub const GRANT_V1: u8 = 1;
/// The most items one request names.
pub const MAX_ITEMS: usize = 3;
/// The longest reason (characters, after cleaning).
pub const MAX_REASON_CHARS: usize = 140;
/// How long a chat grant lasts at most: 7 days.
pub const CHAT_GRANT_MS: i64 = 7 * 24 * 60 * 60 * 1000;
/// Option indexes of an access card (Ligus's labels by index).
pub const OPT_TURN: u32 = 0;
pub const OPT_CHAT: u32 = 1;
pub const OPT_NOT_NOW: u32 = 2;
/// The presets an agent may name.
pub const PRESETS: [&str; 3] = ["github", "package-registries", "claude-connectors"];
/// The longest host name (DNS).
const MAX_HOST_LEN: usize = 253;
/// The longest path an item names.
const MAX_PATH_LEN: usize = 512;
/// The longest MCP server id an item names.
const MAX_MCP_ID_LEN: usize = 128;

/// What an access card grants (`AskEffect::access`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccessEffect {
    /// [`ACCESS_V1`].
    pub v: u8,
    /// 1 to [`MAX_ITEMS`] items, each passing [`check_item`].
    pub items: Vec<AccessItem>,
    /// The requesting agent (`None`: the chat's primary runtime).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<Uuid>,
    /// The member the card is put to: the person at the root of the turn.
    pub grantee: String,
    /// How long a chat grant lasts (at most [`CHAT_GRANT_MS`]).
    #[serde(default)]
    pub expires_after_ms: i64,
}

/// One thing an agent asks for. Exactly one of the kind fields is set.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccessItem {
    /// An exact public host, reached on [`AccessItem::port`] (443) through
    /// the turn's proxy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// The host's registrable domain, as the card emphasizes it (display;
    /// every reader recomputes it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site: Option<String>,
    /// `linked` (the person linked it earlier in this chat) or `agent` (the
    /// agent found it). Computed by the host, never by the agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub found: Option<String>,
    /// A network preset ([`PRESETS`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset: Option<String>,
    /// `search` or `fetch`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web: Option<String>,
    /// `read` (the anonymous github preset) or `login-read`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub github: Option<String>,
    /// An MCP server already configured on the host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shell: Option<bool>,
    /// A path outside the repository, with [`AccessItem::mode`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// `read` or `write`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
}

/// An item, by kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ItemKind<'a> {
    Host { host: &'a str, port: u16 },
    Preset(&'a str),
    Web(&'a str),
    Github(&'a str),
    Mcp(&'a str),
    Shell,
    Path { path: &'a str, write: bool },
}

impl AccessItem {
    /// A host item on 443.
    pub fn host(host: &str) -> Self {
        Self { host: Some(host.into()), port: Some(443), ..Default::default() }
    }

    /// The item's kind, when exactly one kind is set and its value is one
    /// this build knows.
    pub fn kind(&self) -> Result<ItemKind<'_>, &'static str> {
        let set = [
            self.host.is_some(),
            self.preset.is_some(),
            self.web.is_some(),
            self.github.is_some(),
            self.mcp.is_some(),
            self.shell.is_some(),
            self.path.is_some(),
        ]
        .iter()
        .filter(|b| **b)
        .count();
        if set != 1 {
            return Err("an item names exactly one thing");
        }
        if self.mode.is_some() && self.path.is_none() {
            return Err("only a path takes a mode");
        }
        if (self.port.is_some() || self.site.is_some() || self.found.is_some()) && self.host.is_none() {
            return Err("only a host takes a port");
        }
        if let Some(h) = &self.host {
            let port = self.port.unwrap_or(443);
            if port != 443 {
                return Err("a host is reached on port 443 only");
            }
            if self.found.as_deref().is_some_and(|f| f != "linked" && f != "agent") {
                return Err("unknown provenance");
            }
            return Ok(ItemKind::Host { host: h, port });
        }
        if let Some(p) = &self.preset {
            return PRESETS.iter().find(|x| *x == p).map(|x| ItemKind::Preset(x)).ok_or("unknown preset");
        }
        if let Some(w) = &self.web {
            return match w.as_str() {
                "search" | "fetch" => Ok(ItemKind::Web(w)),
                _ => Err("web is search or fetch"),
            };
        }
        if let Some(g) = &self.github {
            return match g.as_str() {
                "read" | "login-read" => Ok(ItemKind::Github(g)),
                _ => Err("github is read or login-read"),
            };
        }
        if let Some(m) = &self.mcp {
            let ok = !m.is_empty() && m.len() <= MAX_MCP_ID_LEN && m.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
            return if ok { Ok(ItemKind::Mcp(m)) } else { Err("an MCP server is named by its id") };
        }
        if let Some(s) = self.shell {
            return if s { Ok(ItemKind::Shell) } else { Err("shell is true") };
        }
        if let Some(p) = &self.path {
            let write = match self.mode.as_deref().unwrap_or("read") {
                "read" => false,
                "write" => true,
                _ => return Err("a path's mode is read or write"),
            };
            if p.is_empty() || p.len() > MAX_PATH_LEN || p.chars().any(|c| c.is_control() || ligus_proto::names::is_hidden_name_char(c)) {
                return Err("a path is plain text");
            }
            if !(p.starts_with('/') || p.starts_with("~/")) || p.split('/').any(|s| s == "..") {
                return Err("a path is absolute (or under ~) with no ..");
            }
            return Ok(ItemKind::Path { path: p, write });
        }
        Err("an item names exactly one thing")
    }

    /// The same item in its one canonical form (what a card and the ledger
    /// compare): host lowercased with its site, defaults filled in.
    pub fn canonical(&self) -> Result<Self, &'static str> {
        Ok(match self.kind()? {
            ItemKind::Host { host, .. } => {
                let h = normalize_host(host)?;
                Self { site: Some(site_of(&h)), host: Some(h), port: Some(443), found: self.found.clone(), ..Default::default() }
            }
            ItemKind::Path { path, write } => Self { path: Some(path.into()), mode: Some(if write { "write" } else { "read" }.into()), ..Default::default() },
            _ => Self { site: None, found: None, port: None, ..self.clone() },
        })
    }

    /// Whether `self` and `other` name the same thing (provenance and
    /// display aside).
    pub fn same_as(&self, other: &AccessItem) -> bool {
        match (self.canonical(), other.canonical()) {
            (Ok(a), Ok(b)) => Self { found: None, site: None, ..a } == Self { found: None, site: None, ..b },
            _ => false,
        }
    }

    /// Whether answering for this item needs the person's passkey: the
    /// shell, writes outside the repository, lending a credential (a GitHub
    /// login, an MCP server's sign-in, the claude.ai connectors), and a host
    /// the agent found itself.
    pub fn needs_passkey(&self) -> bool {
        match self.kind() {
            Ok(ItemKind::Shell | ItemKind::Mcp(_)) => true,
            Ok(ItemKind::Path { write, .. }) => write,
            Ok(ItemKind::Github(g)) => g == "login-read",
            Ok(ItemKind::Preset(p)) => p == "claude-connectors",
            Ok(ItemKind::Host { .. }) => self.found.as_deref() != Some("linked"),
            Ok(ItemKind::Web(_)) => false,
            Err(_) => true,
        }
    }

    /// Ligus's own words for the item, as a card's grant line says it
    /// ("Read www.amazon.com (site: amazon.com)"). Never the agent's.
    pub fn line(&self) -> String {
        match self.kind() {
            Ok(ItemKind::Host { host, .. }) => {
                let h = normalize_host(host).unwrap_or_else(|_| host.to_string());
                let site = site_of(&h);
                if site == h { format!("Reach {h}") } else { format!("Reach {h} (site: {site})") }
            }
            Ok(ItemKind::Preset(p)) => format!("Use the {p} network preset"),
            Ok(ItemKind::Web("search")) => "Search the web".into(),
            Ok(ItemKind::Web(_)) => "Fetch pages from sites already allowed".into(),
            Ok(ItemKind::Github("read")) => "Read GitHub (no login)".into(),
            Ok(ItemKind::Github(_)) => "Read GitHub with your login".into(),
            Ok(ItemKind::Mcp(m)) => format!("Use the MCP server {m}"),
            Ok(ItemKind::Shell) => "Use the shell".into(),
            Ok(ItemKind::Path { path, write }) => format!("{} {path}", if write { "Write" } else { "Read" }),
            Err(_) => "Something this version can't show".into(),
        }
    }
}

/// Why an item can't be requested: a code the agent is told, and a plain
/// sentence it passes on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotRequestable {
    pub why: &'static str,
}

/// Check an item against the request rules and the never-requestable list.
/// The host runs it before it posts; every reader runs it again on the
/// effect it folds.
pub fn check_item(item: &AccessItem) -> Result<(), NotRequestable> {
    match item.kind().map_err(|why| NotRequestable { why })? {
        ItemKind::Host { host, .. } => normalize_host(host).map(|_| ()).map_err(|why| NotRequestable { why }),
        _ => Ok(()),
    }
}

/// Check a whole effect as a reader folds it: its version, 1 to
/// [`MAX_ITEMS`] items each passing [`check_item`], no item twice, a
/// grantee, and a chat grant's lifetime within [`CHAT_GRANT_MS`].
pub fn check_effect(e: &AccessEffect) -> Result<(), &'static str> {
    if e.v != ACCESS_V1 {
        return Err("an access effect this build can't read");
    }
    if e.items.is_empty() || e.items.len() > MAX_ITEMS {
        return Err("1 to 3 items");
    }
    for (i, item) in e.items.iter().enumerate() {
        check_item(item).map_err(|n| n.why)?;
        if e.items[..i].iter().any(|x| x.same_as(item)) {
            return Err("an item twice");
        }
    }
    if e.grantee.is_empty() {
        return Err("no grantee");
    }
    if e.expires_after_ms <= 0 || e.expires_after_ms > CHAT_GRANT_MS {
        return Err("a chat grant lasts at most 7 days");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Host names
// ---------------------------------------------------------------------------

/// Suffixes that name this machine or a private network.
const PRIVATE_SUFFIXES: &[&str] = &[
    "localhost", "local", "internal", "lan", "home", "home.arpa", "intranet", "corp", "private", "test", "invalid", "example", "onion",
    "ts.net", "localdomain", "arpa",
];

/// Telemetry and error reporting: blocked on purpose (every egress
/// telemetry suffix, and the known error-reporting hosts).
pub const TELEMETRY: &[&str] = &[
    "datadoghq.com", "datadoghq.eu", "sentry.io", "statsigapi.net", "featuregates.org", "featureassets.org", "prodregistryv2.org",
    "statsig.anthropic.com", "statsig.com", "bugsnag.com", "rollbar.com", "honeybadger.io", "segment.io", "segment.com", "mixpanel.com",
    "amplitude.com", "posthog.com", "nr-data.net", "newrelic.com", "launchdarkly.com", "logs.datadoghq.com", "o.ingest.sentry.io",
];

/// Hosts reachable only through a preset that carries its own warning.
const PRESET_ONLY: &[&str] = &["mcp-proxy.anthropic.com"];

/// Sites anyone can post to and read from: paste and file drops, gists,
/// tunnels, webhook catchers and interaction loggers, URL shorteners and
/// dynamic DNS (some of which resolve to any address, loopback included).
/// A person may still link these themselves.
pub const USER_CONTENT: &[&str] = &[
    // Paste and file drops.
    "pastebin.com", "paste.ee", "hastebin.com", "dpaste.org", "dpaste.com", "ghostbin.co", "termbin.com", "0x0.st", "transfer.sh",
    "paste.rs", "ix.io", "sprunge.us", "rentry.co", "rentry.org", "privatebin.net", "controlc.com", "justpaste.it", "pastes.dev", "bpa.st",
    "paste.debian.net", "file.io", "tmpfiles.org", "catbox.moe", "pastebin.pl", "paste.mozilla.org", "glot.io", "jsfiddle.net",
    "gist.github.com", "gist.githubusercontent.com",
    // Tunnels.
    "ngrok.io", "ngrok.app", "ngrok.dev", "ngrok-free.app", "ngrok-free.dev", "ngrok.pizza", "trycloudflare.com", "loca.lt",
    "localtunnel.me", "serveo.net", "localhost.run", "lhr.life", "pagekite.me", "telebit.io", "tunnelto.dev", "bore.pub", "localxpose.io",
    "loclx.io", "playit.gg", "devtunnels.ms", "tunnelmole.net", "pinggy.io", "pinggy.link",
    // Webhook catchers and interaction loggers.
    "webhook.site", "requestbin.com", "requestbin.net", "pipedream.net", "hookbin.com", "requestcatcher.com", "beeceptor.com",
    "ptsv2.com", "ptsv3.com", "webhook.cool", "mockbin.org", "postb.in", "burpcollaborator.net", "oastify.com", "interact.sh",
    "oast.fun", "oast.live", "oast.me", "oast.online", "oast.pro", "oast.site", "canarytokens.com", "canarytokens.org", "dnslog.cn",
    "ceye.io", "requestinspector.com", "webhookrelay.com", "smee.io",
    // URL shorteners.
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy", "t.ly",
    "tiny.cc", "s.id", "v.gd", "lnkd.in", "bl.ink", "short.gy", "git.io", "tinyurl.is", "shorturl.com",
    // Dynamic DNS and names that resolve to any address.
    "duckdns.org", "no-ip.com", "no-ip.org", "noip.com", "ddns.net", "hopto.org", "zapto.org", "sytes.net", "dynu.com", "dynu.net",
    "afraid.org", "mooo.com", "dyndns.org", "dynv6.net", "nip.io", "sslip.io", "xip.io", "traefik.me", "localtest.me", "lvh.me",
    "vcap.me", "lacolhost.com", "fbi.com", "dnsalias.com", "dnsalias.net", "freeddns.org", "changeip.com", "dyn.com", "servebeer.com",
];

/// Whether `host` is `d` or under it.
fn under(host: &str, d: &str) -> bool {
    host == d || host.strip_suffix(d).is_some_and(|p| p.ends_with('.'))
}

/// Why `host` (lowercase ASCII) is never requestable, if it is.
pub fn never_requestable(host: &str) -> Option<&'static str> {
    if TELEMETRY.iter().any(|d| under(host, d)) {
        return Some("telemetry and error-reporting hosts are blocked on purpose");
    }
    if PRESET_ONLY.contains(&host) {
        return Some("reachable only through the claude-connectors preset");
    }
    if USER_CONTENT.iter().any(|d| under(host, d)) {
        return Some("sites anyone can post to (paste, tunnels, webhook catchers, shorteners, dynamic DNS) can't be requested; the person may link it themselves");
    }
    None
}

/// The one form a requested host takes: trimmed, lowercase, without a
/// trailing dot, non-ASCII labels as punycode. Refused: IP literals,
/// wildcards, ports, single-label and private names, a numeric last label,
/// mixed-script labels and the never-requestable list.
pub fn normalize_host(raw: &str) -> Result<String, &'static str> {
    let raw = raw.trim();
    if raw.is_empty() || raw.len() > MAX_HOST_LEN {
        return Err("a host name is required");
    }
    if raw.contains('*') {
        return Err("wildcards can't be requested; name the exact host");
    }
    if raw.contains(['/', ':', '@', '?', '#', '[', ']', '\\', ' ']) || raw.chars().any(|c| c.is_control() || ligus_proto::names::is_hidden_name_char(c)) {
        return Err("name a host only (no scheme, port, path or address)");
    }
    if raw.parse::<IpAddr>().is_ok() {
        return Err("IP addresses can't be requested; name the host");
    }
    let raw = raw.trim_end_matches('.');
    // Mixed scripts in a label (`аmazon` with a Cyrillic а) are refused;
    // a label in one other script is shown as punycode.
    let unicode = if raw.is_ascii() {
        let (u, r) = idna::domain_to_unicode(raw);
        if r.is_err() {
            return Err("not a valid host name");
        }
        u
    } else {
        raw.to_string()
    };
    if unicode.split('.').any(mixed_script) {
        return Err("a host name that mixes scripts can't be requested");
    }
    let ascii = idna::domain_to_ascii(raw).map_err(|_| "not a valid host name")?.to_ascii_lowercase();
    let ascii = ascii.trim_end_matches('.').to_string();
    if ascii.is_empty() || ascii.len() > MAX_HOST_LEN {
        return Err("not a valid host name");
    }
    let labels: Vec<&str> = ascii.split('.').collect();
    if labels.len() < 2 {
        return Err("single-label names are private; name a public host");
    }
    if labels.iter().any(|l| l.is_empty() || l.len() > 63 || !l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') || l.starts_with('-') || l.ends_with('-')) {
        return Err("not a valid host name");
    }
    if labels.last().is_some_and(|l| l.bytes().all(|b| b.is_ascii_digit())) || ascii.parse::<IpAddr>().is_ok() {
        return Err("IP addresses can't be requested; name the host");
    }
    // A numeric-looking name (`0x7f.1`, `127.1`) that resolvers read as an
    // address.
    let numeric = |l: &str| l.bytes().all(|b| b.is_ascii_digit()) || l.strip_prefix("0x").is_some_and(|h| h.bytes().all(|b| b.is_ascii_hexdigit()));
    if labels.iter().all(|l| numeric(l)) {
        return Err("IP addresses can't be requested; name the host");
    }
    if PRIVATE_SUFFIXES.iter().any(|s| under(&ascii, s)) {
        return Err("names of this machine or a private network can't be requested");
    }
    if let Some(why) = never_requestable(&ascii) {
        return Err(why);
    }
    Ok(ascii)
}

/// The script bucket of a letter: ASCII and Latin, Greek, Cyrillic, other.
fn script_of(c: char) -> Option<u8> {
    let u = c as u32;
    if c.is_ascii_digit() || c == '-' {
        return None;
    }
    Some(match u {
        0x0041..=0x007A | 0x00C0..=0x024F | 0x1E00..=0x1EFF => 0,
        0x0370..=0x03FF | 0x1F00..=0x1FFF => 1,
        0x0400..=0x052F | 0x2DE0..=0x2DFF | 0xA640..=0xA69F => 2,
        _ => 3,
    })
}

/// A label with letters from more than one script.
fn mixed_script(label: &str) -> bool {
    let mut seen: Option<u8> = None;
    for s in label.chars().filter_map(script_of) {
        match seen {
            None => seen = Some(s),
            Some(x) if x != s => return true,
            _ => {}
        }
    }
    false
}

/// Second-level labels under a two-letter country TLD that are public
/// suffixes (`co.uk`, `com.au`).
const CC_SLDS: &[&str] = &["co", "com", "net", "org", "gov", "edu", "ac", "ne", "or", "go", "gob", "nic", "mil", "ltd", "plc", "sch", "nhs", "info", "biz", "gen"];
/// Platforms whose subdomains belong to different people.
const SHARED_SUFFIXES: &[&str] = &[
    "github.io", "githubusercontent.com", "pages.dev", "workers.dev", "vercel.app", "netlify.app", "herokuapp.com", "azurewebsites.net",
    "cloudfront.net", "appspot.com", "firebaseapp.com", "web.app", "s3.amazonaws.com", "blogspot.com", "fly.dev", "onrender.com",
    "glitch.me", "repl.co", "replit.app", "gitlab.io", "readthedocs.io", "substack.com", "wordpress.com", "medium.com",
];

/// The registrable domain (eTLD+1) of a normalized host, as a card
/// emphasizes it: `www.amazon.com.evil.net` → `evil.net`,
/// `shop.example.co.uk` → `example.co.uk`. A display aid, computed from a
/// small built-in list; never a security check.
pub fn site_of(host: &str) -> String {
    let labels: Vec<&str> = host.split('.').collect();
    let n = labels.len();
    if n <= 2 {
        return host.to_string();
    }
    for s in SHARED_SUFFIXES {
        if under(host, s) && host != *s {
            let k = s.split('.').count() + 1;
            return labels[n - k.min(n)..].join(".");
        }
    }
    let tld = labels[n - 1];
    let sld = labels[n - 2];
    let k = if tld.len() == 2 && CC_SLDS.contains(&sld) { 3 } else { 2 };
    labels[n - k.min(n)..].join(".")
}

/// Whether `ip` is a public address an agent-granted host may reach: never
/// this machine, a private or carrier-grade NAT range (a tailnet's
/// `100.64/10`), unique-local IPv6, link-local, metadata, documentation,
/// multicast, broadcast or unspecified.
pub fn public_addr(ip: IpAddr) -> bool {
    fn v4(a: Ipv4Addr) -> bool {
        let o = a.octets();
        !(a.is_unspecified()
            || a.is_loopback()
            || a.is_private()
            || a.is_link_local()
            || a.is_broadcast()
            || a.is_multicast()
            || a.is_documentation()
            || o[0] == 0
            || (o[0] == 100 && (o[1] & 0xc0) == 64)
            || (o[0] == 192 && o[1] == 0 && o[2] == 0)
            || (o[0] == 198 && (o[1] & 0xfe) == 18)
            || o[0] >= 240)
    }
    match ip {
        IpAddr::V4(a) => v4(a),
        IpAddr::V6(a) => {
            if let Some(m) = a.to_ipv4_mapped() {
                return v4(m);
            }
            let s = a.segments();
            // NAT64 (64:ff9b::/96) and 6to4 (2002::/16) embed an IPv4 address.
            if s[0] == 0x64 && s[1] == 0xff9b && s[2..6] == [0, 0, 0, 0] {
                return v4(Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8));
            }
            if s[0] == 0x2002 {
                return v4(Ipv4Addr::new((s[1] >> 8) as u8, s[1] as u8, (s[2] >> 8) as u8, s[2] as u8));
            }
            !(s[0..6] == [0, 0, 0, 0, 0, 0]
                || a.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] & 0xffc0) == 0xfec0
                || (s[0] == 0x2001 && s[1] == 0x0db8)
                || (s[0] == 0x2001 && s[1] < 0x0200 && s[1] != 0x0db8))
        }
    }
}

// ---------------------------------------------------------------------------
// Answers as grants
// ---------------------------------------------------------------------------

/// How long a counted answer allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantScope {
    /// The asking turn only.
    Turn,
    /// Later turns of the same agent on the same host that the grantor
    /// starts, until it expires.
    Chat,
}

/// A settled access card read as a grant (what the fold says; the host
/// decides whether it applies).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessGrant {
    pub ask_id: Uuid,
    pub turn_id: Uuid,
    pub agent_key: String,
    /// The device that posted the card and applies it.
    pub host: Uuid,
    pub scope: GrantScope,
    pub items: Vec<AccessItem>,
    /// The member who allowed it (the card's single grantee).
    pub grantor: String,
    /// The answer that allowed it.
    pub answer_event: Option<Uuid>,
    /// The device that signed that answer.
    pub answer_device: Option<Uuid>,
    /// When the host posted the card (its own clock): a chat grant lapses
    /// [`AccessEffect::expires_after_ms`] after it.
    pub posted_at_ms: i64,
    pub expires_after_ms: i64,
    /// Revoked by the grantor.
    pub revoked: bool,
}

impl AccessGrant {
    /// When a chat grant lapses on the host's clock.
    pub fn expires_at_ms(&self) -> i64 {
        self.posted_at_ms.saturating_add(self.expires_after_ms.clamp(0, CHAT_GRANT_MS))
    }
}

/// The access effect of `st` that counts, if any.
pub fn effect_of(st: &AskState) -> Option<&AccessEffect> {
    st.ask.effect.as_ref().filter(|e| e.kind == super::EFFECT_ACCESS).and_then(|e| e.access.as_ref())
}

/// `st` as a grant: an access card the fold kept as one, settled by a
/// counted "this turn" or "this chat" answer.
pub fn grant_of(st: &AskState) -> Option<AccessGrant> {
    let e = effect_of(st)?;
    let host = st.ask.effect.as_ref()?.host_device_id?;
    let ans = st.answer.as_ref()?;
    let scope = match ans.option_index? {
        OPT_TURN => GrantScope::Turn,
        OPT_CHAT => GrantScope::Chat,
        _ => return None,
    };
    let by = st.answered_by.first()?;
    if by.member_id != e.grantee {
        return None;
    }
    Some(AccessGrant {
        ask_id: st.ask.ask_id,
        turn_id: st.ask.turn_id,
        agent_key: st.ask.agent_key.clone(),
        host,
        scope,
        items: e.items.clone(),
        grantor: by.member_id.clone(),
        answer_event: by.event_id,
        answer_device: by.device_id,
        posted_at_ms: st.ask.at_ms,
        expires_after_ms: e.expires_after_ms,
        revoked: st.revoked.is_some(),
    })
}

/// Whether `st` is an access card its grantee turned down ("Not now").
pub fn declined(st: &AskState) -> bool {
    effect_of(st).is_some() && (st.declined || st.answer.as_ref().is_some_and(|a| a.option_index == Some(OPT_NOT_NOW)))
}

/// The answer's own deserializer for [`super::AskEffect::access`]: a value
/// this build can't read folds as absent (the effect is then inert).
pub(super) fn lenient_access<'de, D: Deserializer<'de>>(d: D) -> Result<Option<AccessEffect>, D::Error> {
    let v = serde_json::Value::deserialize(d)?;
    Ok(serde_json::from_value(v).ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_are_normalized_and_the_never_list_holds() {
        assert_eq!(normalize_host("WWW.Amazon.com.").unwrap(), "www.amazon.com");
        for bad in [
            "", "*.amazon.com", "amazon", "10.0.0.5", "::1", "[::1]", "127.1", "0x7f.1", "1.2.3.4.5", "localhost", "printer.local",
            "box.internal", "nas.lan", "x.home.arpa", "mbp.tail1234.ts.net", "amazon.com:8443", "https://amazon.com", "amazon.com/x",
            "u@amazon.com", "http-intake.logs.us5.datadoghq.com", "o1.ingest.sentry.io", "mcp-proxy.anthropic.com", "pastebin.com",
            "gist.github.com", "gist.githubusercontent.com", "abc.ngrok-free.app", "x.trycloudflare.com", "webhook.site", "eo1.m.pipedream.net",
            "bit.ly", "me.duckdns.org", "10.0.0.1.nip.io", "statsig.anthropic.com", "\u{0430}mazon.com", "ama\u{200B}zon.com", "-bad-.com",
        ] {
            assert!(normalize_host(bad).is_err(), "{bad:?} must be refused");
        }
        // The wildcard rule on its own (a `*` the label rule would also stop).
        assert_eq!(normalize_host("*.amazon.com").unwrap_err(), "wildcards can't be requested; name the exact host");
        assert_eq!(normalize_host("10.0.0.5").unwrap_err(), "IP addresses can't be requested; name the host");
        // One other script, whole: shown as punycode.
        assert_eq!(normalize_host("пример.рф").unwrap(), "xn--e1afmkfd.xn--p1ai");
        // A punycode label that decodes to mixed scripts is refused too.
        let mixed = idna::domain_to_ascii("\u{0430}mazon.com").unwrap();
        assert!(normalize_host(&mixed).is_err());
        assert_eq!(normalize_host("api.github.com").unwrap(), "api.github.com");
        assert_eq!(normalize_host("mcp-proxy.anthropic.com.evil.net").unwrap(), "mcp-proxy.anthropic.com.evil.net");
    }

    #[test]
    fn site_emphasizes_the_registrable_domain() {
        assert_eq!(site_of("www.amazon.com"), "amazon.com");
        assert_eq!(site_of("www.amazon.com.evil.net"), "evil.net");
        assert_eq!(site_of("shop.example.co.uk"), "example.co.uk");
        assert_eq!(site_of("someone.github.io"), "someone.github.io");
        assert_eq!(site_of("amazon.com"), "amazon.com");
    }

    #[test]
    fn items_name_exactly_one_thing() {
        let ok = |v: serde_json::Value| serde_json::from_value::<AccessItem>(v).ok().map(|i| i.kind().is_ok()).unwrap_or(false);
        assert!(ok(serde_json::json!({"host": "www.amazon.com"})));
        assert!(!ok(serde_json::json!({"host": "www.amazon.com", "port": 8443})));
        assert!(!ok(serde_json::json!({"host": "a.com", "preset": "github"})));
        assert!(!ok(serde_json::json!({})));
        assert!(!ok(serde_json::json!({"preset": "everything"})));
        assert!(!ok(serde_json::json!({"web": "all"})));
        assert!(!ok(serde_json::json!({"shell": false})));
        assert!(!ok(serde_json::json!({"path": "../etc", "mode": "read"})));
        assert!(!ok(serde_json::json!({"path": "~/x", "mode": "exec"})));
        assert!(ok(serde_json::json!({"path": "~/datasets/x", "mode": "write"})));
        assert!(ok(serde_json::json!({"github": "read"})));
        assert!(!ok(serde_json::json!({"mcp": "a b"})));
    }

    #[test]
    fn passkey_items() {
        let linked = AccessItem { found: Some("linked".into()), ..AccessItem::host("www.amazon.com") };
        assert!(!linked.needs_passkey());
        assert!(AccessItem { found: Some("agent".into()), ..AccessItem::host("www.amazon.com") }.needs_passkey());
        assert!(!AccessItem { preset: Some("github".into()), ..Default::default() }.needs_passkey());
        assert!(AccessItem { preset: Some("claude-connectors".into()), ..Default::default() }.needs_passkey());
        assert!(AccessItem { shell: Some(true), ..Default::default() }.needs_passkey());
        assert!(AccessItem { github: Some("login-read".into()), ..Default::default() }.needs_passkey());
        assert!(!AccessItem { web: Some("search".into()), ..Default::default() }.needs_passkey());
    }

    #[test]
    fn public_addresses_only() {
        for a in ["192.168.1.10", "10.1.2.3", "172.16.0.1", "100.101.1.1", "127.0.0.1", "169.254.169.254", "100.100.100.200", "0.0.0.0", "fd12::1", "fd00:ec2::254", "fe80::1", "::1", "::ffff:10.0.0.1", "64:ff9b::a00:1", "2002:c0a8:0101::1", "224.0.0.1"] {
            assert!(!public_addr(a.parse().unwrap()), "{a}");
        }
        for a in ["93.184.216.34", "2606:4700::6810:84e5", "8.8.8.8"] {
            assert!(public_addr(a.parse().unwrap()), "{a}");
        }
    }
}
