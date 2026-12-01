//! Whether a host can run an agent's harness at all, from the host's
//! operating system and agent sandbox tier.
//!
//! Most harnesses run on any confined host. Google Antigravity (`agy`) is the
//! exception: it listens on 127.0.0.1 for its own helper server, which is
//! only safe where each turn gets a private network namespace: a Linux host
//! on the bubblewrap tier, or a Mac whose Linux sandbox is on (each turn in
//! a Linux VM, bubblewrap inside; the tier word [`LINUX_VM_TIER`]). macOS's
//! Seatbelt can't keep a listener loopback-only, and the Landlock tier (no
//! namespaces) can't either.
//!
//! One check, used everywhere an agent is placed: the setup engine's "Runs
//! on" picker (desktop, lt, the CLI and the setup tools), the placement
//! write's refusal ([`can_host_runtime`] says `Unsupported`: refused), and the
//! calm one-line note on an agent already placed on such a host.

use crate::runtime::ModelProviderKind;

/// What to do instead, in one line.
pub const AGY_SUGGESTION: &str = "Place it on a Linux host with bubblewrap, or pick another harness.";

/// The sandbox tier a Mac reports while its Linux sandbox is on and ready
/// (a beat word: lowercase letters and digits only).
pub const LINUX_VM_TIER: &str = "linuxvm";

/// What to do on a Mac without its Linux sandbox, in one line.
pub const MAC_VM_SUGGESTION: &str = "Turn on the Linux sandbox on that Mac (Settings → Sandbox, or ligus sandbox vm enable), place it on a Linux host with bubblewrap, or pick another harness.";

/// How to get bubblewrap on a Linux host that runs on Landlock only.
pub const BWRAP_FIX: &str = "install bubblewrap (bwrap); on Ubuntu 24.04 and later also add the AppArmor profile for bwrap \
     (https://docs.langstroth.ai/operate/ops/linux-sandbox/#apparmor-profile), then restart Ligus";

/// The note a Landlock-only Linux host shows where it reports its sandbox
/// tier (`ligus doctor --sandbox`, the setup checks): what needs
/// bubblewrap, and how to get it.
pub fn landlock_note() -> String {
    format!("agy needs the bubblewrap tier, which this host lacks: {BWRAP_FIX}")
}

/// A host's fitness for a harness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostFit {
    /// It runs there.
    Ok,
    /// It may not run there: the host hasn't said enough to tell. Placing it
    /// is allowed, with this note.
    Warn { reason: String, suggestion: String },
    /// It can't run there. Placing it is refused.
    Unsupported { reason: String, suggestion: String },
}

impl HostFit {
    pub fn is_ok(&self) -> bool {
        matches!(self, HostFit::Ok)
    }
    pub fn is_unsupported(&self) -> bool {
        matches!(self, HostFit::Unsupported { .. })
    }
    /// Why, in a few plain words (empty when it runs there).
    pub fn reason(&self) -> &str {
        match self {
            HostFit::Ok => "",
            HostFit::Warn { reason, .. } | HostFit::Unsupported { reason, .. } => reason,
        }
    }
    /// What to do instead (empty when it runs there).
    pub fn suggestion(&self) -> &str {
        match self {
            HostFit::Ok => "",
            HostFit::Warn { suggestion, .. } | HostFit::Unsupported { suggestion, .. } => suggestion,
        }
    }
}

/// The harness of a setup or offer name (`antigravity`, `agy`) or a provider
/// wire name, when it is one this check knows.
pub fn harness_kind(name: &str) -> Option<ModelProviderKind> {
    match name.trim().to_ascii_lowercase().replace(['_', '-'], "").as_str() {
        "antigravity" | "agy" => Some(ModelProviderKind::Antigravity),
        "claudecode" | "claude" => Some(ModelProviderKind::ClaudeCode),
        "codex" => Some(ModelProviderKind::Codex),
        "copilot" | "githubcopilot" => Some(ModelProviderKind::Copilot),
        "aider" => Some(ModelProviderKind::Aider),
        "pi" => Some(ModelProviderKind::Pi),
        "hermes" => Some(ModelProviderKind::Hermes),
        _ => None,
    }
}

/// Whether a harness needs a host where each turn gets a private network
/// namespace (its own loopback listener).
pub fn needs_private_network(kind: ModelProviderKind) -> bool {
    kind == ModelProviderKind::Antigravity
}

/// Whether a host whose OS is `host_os` (`macos`, `linux`, `windows`, as
/// `std::env::consts::OS` says; empty: unknown) and whose agent sandbox tier
/// is `sandbox_tier` (`seatbelt`, `bwrap`, `landlock`, `unconfined`; empty:
/// unknown) can run harness `kind`.
///
/// - Any harness but agy: [`HostFit::Ok`] (the sandbox check at turn time
///   still applies).
/// - agy on a Mac with its Linux sandbox on ([`LINUX_VM_TIER`]): [`HostFit::Ok`].
/// - agy on macOS otherwise (the Seatbelt tier), Windows, the Landlock tier
///   or no sandbox: [`HostFit::Unsupported`] (on a Mac, the fix is turning
///   on its Linux sandbox, [`MAC_VM_SUGGESTION`]).
/// - agy on Linux with bubblewrap: [`HostFit::Ok`].
/// - agy where the tier isn't known (an older host, or one that hasn't
///   reported yet): [`HostFit::Warn`].
pub fn can_host_runtime(kind: ModelProviderKind, host_os: &str, sandbox_tier: &str) -> HostFit {
    if !needs_private_network(kind) {
        return HostFit::Ok;
    }
    let os = host_os.trim().to_ascii_lowercase();
    let tier = sandbox_tier.trim().to_ascii_lowercase();
    let unsupported = |reason: &str, suggestion: &str| HostFit::Unsupported { reason: reason.into(), suggestion: suggestion.into() };
    if tier == LINUX_VM_TIER || tier == "linux-vm" {
        return HostFit::Ok;
    }
    if os == "macos" || tier == "seatbelt" {
        return unsupported(
            "agy needs the Linux sandbox on a Mac: the Mac's own sandbox can't keep agy's helper server private to the turn",
            MAC_VM_SUGGESTION,
        );
    }
    if os == "windows" {
        return unsupported("agy can't run on Windows: there's no agent sandbox there", AGY_SUGGESTION);
    }
    match tier.as_str() {
        "bwrap" => HostFit::Ok,
        "landlock" => unsupported(
            "agy can't run on a Linux host with the Landlock sandbox only (no bubblewrap): it can't keep agy's helper server private to the turn",
            &format!("To fix it on that host: {BWRAP_FIX}. Or place it on a Linux host with bubblewrap, or pick another harness."),
        ),
        "unconfined" => unsupported("agy can't run on a host with no agent sandbox", AGY_SUGGESTION),
        _ => HostFit::Warn {
            reason: "this host hasn't reported its sandbox, so Ligus can't tell whether agy runs there".into(),
            suggestion: "agy needs a Linux host with bubblewrap.".into(),
        },
    }
}

/// Why agy can't run on a host with `os` and sandbox `tier`, in a few
/// words for a picker's dimmed row or a host's refusal (empty when it can,
/// or when that isn't known).
pub fn short_reason(kind: ModelProviderKind, host_os: &str, sandbox_tier: &str) -> &'static str {
    if !can_host_runtime(kind, host_os, sandbox_tier).is_unsupported() {
        return "";
    }
    match (host_os.trim(), sandbox_tier.trim()) {
        ("macos", _) | (_, "seatbelt") => "agy needs the Mac's Linux sandbox",
        ("windows", _) => "agy can't run on Windows",
        (_, "landlock") => "agy needs bubblewrap: Landlock only here",
        _ => "agy needs a sandboxed Linux host",
    }
}

/// This machine's OS name, as hosts report it.
pub fn this_os() -> &'static str {
    std::env::consts::OS
}

#[cfg(test)]
mod tests {
    use super::*;
    use ModelProviderKind::*;

    #[test]
    fn agy_on_a_mac_needs_its_linux_sandbox() {
        // Without it: refused, and the fix is turning it on.
        let f = can_host_runtime(Antigravity, "macos", "seatbelt");
        assert!(f.is_unsupported(), "{f:?}");
        assert!(f.reason().contains("Linux sandbox on a Mac"), "{}", f.reason());
        assert_eq!(f.suggestion(), MAC_VM_SUGGESTION);
        assert!(f.suggestion().contains("Turn on the Linux sandbox") && f.suggestion().contains("ligus sandbox vm enable"));
        assert_eq!(short_reason(Antigravity, "macos", "seatbelt"), "agy needs the Mac's Linux sandbox");
        // With it on and ready: agy runs there.
        assert_eq!(can_host_runtime(Antigravity, "macos", LINUX_VM_TIER), HostFit::Ok);
        assert_eq!(can_host_runtime(Antigravity, "macos", "linux-vm"), HostFit::Ok);
        assert_eq!(short_reason(Antigravity, "macos", LINUX_VM_TIER), "");
        // The OS alone decides, whatever the tier says.
        assert!(can_host_runtime(Antigravity, "macos", "").is_unsupported());
        assert!(can_host_runtime(Antigravity, "", "seatbelt").is_unsupported());
    }

    #[test]
    fn agy_on_linux_with_bubblewrap_is_ok() {
        assert_eq!(can_host_runtime(Antigravity, "linux", "bwrap"), HostFit::Ok);
        assert_eq!(can_host_runtime(Antigravity, "", "bwrap"), HostFit::Ok);
    }

    #[test]
    fn agy_on_landlock_only_linux_is_refused_with_the_bubblewrap_fix() {
        let f = can_host_runtime(Antigravity, "linux", "landlock");
        assert!(f.is_unsupported(), "{f:?}");
        assert!(f.reason().contains("Landlock"));
        assert!(f.suggestion().contains("bubblewrap") && f.suggestion().contains("AppArmor"), "{}", f.suggestion());
        assert!(can_host_runtime(Antigravity, "linux", "unconfined").is_unsupported());
        assert!(can_host_runtime(Antigravity, "windows", "").is_unsupported());
        assert_eq!(short_reason(Antigravity, "linux", "landlock"), "agy needs bubblewrap: Landlock only here");
        assert_eq!(short_reason(Antigravity, "linux", "bwrap"), "");
        assert_eq!(short_reason(Antigravity, "", ""), "");
    }

    #[test]
    fn agy_where_the_tier_is_unknown_is_a_warning() {
        for (os, tier) in [("", ""), ("linux", ""), ("linux", "later-tier")] {
            let f = can_host_runtime(Antigravity, os, tier);
            assert!(matches!(f, HostFit::Warn { .. }), "{os}/{tier}: {f:?}");
            assert!(!f.is_unsupported() && !f.is_ok());
        }
    }

    #[test]
    fn other_harnesses_run_anywhere() {
        for k in [ClaudeCode, Codex, Copilot, Aider, Pi, Anthropic, Ollama] {
            for (os, tier) in [("macos", "seatbelt"), ("linux", "landlock"), ("", "")] {
                assert_eq!(can_host_runtime(k, os, tier), HostFit::Ok);
            }
        }
    }

    #[test]
    fn harness_names_map_to_kinds() {
        assert_eq!(harness_kind("antigravity"), Some(Antigravity));
        assert_eq!(harness_kind("agy"), Some(Antigravity));
        assert_eq!(harness_kind("claude-code"), Some(ClaudeCode));
        assert_eq!(harness_kind("gateway"), None);
    }
}
