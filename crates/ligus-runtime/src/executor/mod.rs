//! The TurnExecutor seam: every child Ligus starts for an agent turn (CLI
//! agents, stdio MCP servers, `run_command`, pre-flight tests) is spawned
//! through here, confined by the OS.
//!
//! 1. [`EnvelopeEnforcer::plan`] turns the turn's inputs (the workspace's
//!    [`SandboxEnvelope`], the runtime, the author gate's [`GatePlan`], the
//!    turn's directories and this host's paths) into an [`EnforcementPlan`]:
//!    what the child may write and read, where it may connect, and its exact
//!    environment. It is a pure function, so the desktop, `ligus worker`,
//!    `ligus serve` and `ligus agent` get the same plan for the same turn.
//! 2. A [`TurnExecutor`] confines a command to the plan: Seatbelt
//!    (`sandbox-exec`) on macOS; on Linux, bubblewrap + Landlock + seccomp,
//!    or (where bubblewrap can't create namespaces) Landlock + seccomp
//!    alone ([`ExecutorKind::Landlock`]); or [`Unconfined`] where none is
//!    available (then nothing is spawned for a model at any tier, and only
//!    tool-less HTTP model chat runs; see [`refuses_writes`] and
//!    [`turn_allowed_on`]). [`sandbox_status`] says which, and why.
//! 3. [`prepare`] is what spawn sites call: it resolves the plan from the
//!    turn scope ([`with_turn`]) or the safe default, starts the per-turn
//!    egress proxy ([`crate::egress`]), creates the turn's scratch dir, and
//!    returns the confined command plus a guard that tears it all down.
//!
//! Phase C: the user's home dir is default-deny for every child. Each one
//! runs with a per-turn home (its scratch dir's `home`), and under the real
//! home it reaches only its worktree, the turn's dirs, the runtime's
//! allow-list ([`runtime_home_read`]), this host's toolchain install dirs
//! ([`toolchain_allow`], read-only) and the workspace's signed grants
//! ([`ligus_core::sandbox::SandboxGrants`]); [`effective_policy`] lists it all
//! with reasons.
//!
//! The sandbox is one control among several (authorization, the author gate,
//! the owner-only shell, the MCP role gate, the human gate); none of them
//! relies on it alone.

use std::ffi::{OsStr, OsString};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock, RwLock};

use ligus_core::sandbox::{EgressPolicy, SandboxEnvelope};
use ligus_core::ModelProviderKind;

use crate::author_gate::GatePlan;
use crate::egress::{EgressPreset, EgressProxy, HostPort};

pub mod apparmor;
pub mod cli_home;
#[cfg(unix)]
pub mod landlock_rules;
#[cfg(target_os = "linux")]
pub mod linux;
pub mod seatbelt;

/// Which mechanism confines a turn. On Linux the tiers rank
/// `Bwrap` (namespaces + Landlock + seccomp) > `Landlock` (Landlock +
/// seccomp, no namespaces) > `Unconfined` (write-capable turns refused).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutorKind {
    Unconfined,
    Seatbelt,
    Bwrap,
    /// Linux without usable user namespaces: Landlock (filesystem, TCP
    /// ports, scoping) and seccomp, no namespaces.
    Landlock,
}

/// What still confines a turn this device's person runs without the sandbox
/// ([`crate::sandbox_off`]). Chosen by the host's tier, never by the turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OffGuard {
    /// Everything is open except Ligus's own data dir and token files (and,
    /// on Linux, the session bus that reaches the Secret Service), which the
    /// OS keeps the turn out of: Seatbelt on macOS, bubblewrap on Linux.
    DataDirGuard,
    /// Nothing: the Landlock tier (its rules only allow, so "everything but
    /// the data dir" can't be said safely), native Windows, and a host with
    /// no sandbox at all.
    Unguarded,
}

impl OffGuard {
    /// The `MessageCompleted.outcome.sandbox` value
    /// ([`ligus_core::outcome::SANDBOX_DATA_DIR_GUARD`] or
    /// [`ligus_core::outcome::SANDBOX_OFF`]).
    pub fn wire(self) -> &'static str {
        match self {
            OffGuard::DataDirGuard => ligus_core::outcome::SANDBOX_DATA_DIR_GUARD,
            OffGuard::Unguarded => ligus_core::outcome::SANDBOX_OFF,
        }
    }

    /// The turn footer's words.
    pub fn footer(self) -> &'static str {
        match self {
            OffGuard::DataDirGuard => "unsandboxed · Ligus data guarded",
            OffGuard::Unguarded => "unsandboxed",
        }
    }
}

/// What an unsandboxed turn's child is still kept out of, and what inside
/// that it may reach again (its own directories). Built by [`prepare_in`]
/// from the plan and this host's paths ([`unsandboxed_guard`]); used only by
/// an executor whose [`TurnExecutor::off_guard`] is
/// [`OffGuard::DataDirGuard`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UnsandboxedGuard {
    /// Denied for reading and writing: Ligus's data dirs, its token files,
    /// the other turns' scratch dirs and (Linux) `XDG_RUNTIME_DIR`.
    pub deny: Vec<PathBuf>,
    /// Inside a denied path, writable again: the turn's scratch dir, its
    /// worktree when the turn may write, and the Ligus MCP socket's dir.
    pub reopen_rw: Vec<PathBuf>,
    /// Inside a denied path, readable again: a read-only worktree and the
    /// host's readable paths (a worker's checkouts under its data dir).
    pub reopen_ro: Vec<PathBuf>,
}

/// The guard for an unsandboxed turn with `plan` on a host with `host`.
pub fn unsandboxed_guard(plan: &EnforcementPlan, host: &HostPaths) -> UnsandboxedGuard {
    let mut deny: Vec<PathBuf> = host.data_dirs.iter().chain(host.secret_files.iter()).map(|p| canonical(p)).collect();
    if let Some(root) = sibling_turns_root(&plan.tmp) {
        deny.push(root);
    }
    // The session bus is how a process reaches the Secret Service, which
    // holds Ligus's keys on a Linux desktop.
    #[cfg(target_os = "linux")]
    if let Some(run) = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from).filter(|p| p.is_absolute()) {
        deny.push(canonical(&run));
    }
    deny.sort();
    deny.dedup();
    let mut reopen_rw = vec![canonical(&plan.tmp)];
    let mut reopen_ro = Vec::new();
    if plan.worktree_writable {
        reopen_rw.push(canonical(&plan.worktree));
    } else {
        reopen_ro.push(canonical(&plan.worktree));
    }
    if let Some(dir) = plan.ligus_mcp_socket.as_ref().and_then(|s| s.parent()) {
        reopen_rw.push(canonical(dir));
    }
    reopen_ro.extend(plan.allow_read.iter().map(|p| canonical(p)));
    let inside = |p: &PathBuf| deny.iter().any(|d| path_under(p, d));
    reopen_rw.retain(inside);
    reopen_ro.retain(inside);
    reopen_ro.retain(|p| !reopen_rw.contains(p));
    reopen_rw.sort();
    reopen_rw.dedup();
    reopen_ro.sort();
    reopen_ro.dedup();
    UnsandboxedGuard { deny, reopen_rw, reopen_ro }
}

/// Where a child may connect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EgressPlan {
    /// Only through the per-turn proxy, to these endpoints.
    Proxy { allow: Vec<HostPort> },
    /// No network at all.
    Closed,
    /// The OS doesn't restrict the network. Only for a stdio MCP server the
    /// user enabled on this device (it is the user's own tool, filtered by
    /// the envelope before it is ever spawned); never for an agent.
    Open,
}

/// What a child spawned for a turn is allowed. A pure function of the turn's
/// inputs ([`EnvelopeEnforcer::plan`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnforcementPlan {
    /// The turn's directory (its worktree, or a scratch dir).
    pub worktree: PathBuf,
    /// Whether the child may write in `worktree` (protected dirs excepted).
    pub worktree_writable: bool,
    /// Paths inside `worktree` that stay read-only (`.git`, the envelope's
    /// protected dirs, protected root files).
    pub read_only: Vec<PathBuf>,
    /// Paths the child may not read (Ligus's data dir, `serve.token`, key
    /// files, `~/.ssh`, keychains …).
    pub deny_read: Vec<PathBuf>,
    /// Paths readable even inside a denied one (a repository checked out
    /// under the data dir).
    pub allow_read: Vec<PathBuf>,
    /// The user's home dir, unreadable and unwritable by default (Phase C):
    /// only the worktree, the turn's own dirs, `write_extra` and
    /// [`EnforcementPlan::home_read`] are reachable under it. `None` when
    /// the host has no home.
    pub home: Option<PathBuf>,
    /// Paths under the home dir the child may read (never write): the
    /// runtime's allow-list ([`runtime_home_read`]), this host's toolchains
    /// ([`HostPaths::toolchain_read`]) and the read-only grants. Paths in
    /// [`EnforcementPlan::deny_read`] stay denied inside them.
    pub home_read: Vec<PathBuf>,
    /// Extra writable paths: the runtime's own state dirs and the turn's
    /// scratch dir.
    pub write_extra: Vec<PathBuf>,
    /// The turn's scratch dir (`TMPDIR`).
    pub tmp: PathBuf,
    pub egress: EgressPlan,
    /// The child's whole environment, before the proxy variables (which are
    /// added once the proxy is running).
    pub env: Vec<(OsString, OsString)>,
    /// Extra CLI args the envelope adds for this runtime.
    pub args: Vec<String>,
    /// MCP servers the turn may reach (ids). The Ligus server (`ligus`) is
    /// always among them when the turn has one: it is local and needs no
    /// network, so it holds its slot under every egress policy.
    pub mcp: Vec<String>,
    /// The turn's Ligus MCP unix socket: the one extra path an agent child
    /// may connect to (D.3.2).
    pub ligus_mcp_socket: Option<PathBuf>,
    /// The operator-listed model gateway an agent child reaches its model
    /// through: only via the proxy's gateway route, which adds the
    /// credential (docs/design/v2/model-gateways.md §7).
    pub gateway: Option<GatewayRoute>,
    /// An agent child may run local servers (its agent's signed
    /// `localServers` grant): listen on and connect to this machine's own
    /// addresses. Held on macOS (Seatbelt can't keep a listener on
    /// loopback, so the profile ignores it); the bubblewrap tier's private
    /// network namespace already has its own loopback; the Landlock tier
    /// (no namespace) can't confine it and keeps refusing. Never set for an
    /// open-egress child, a tool or a pre-flight test.
    pub local_servers: bool,
}

/// A CLI agent's model gateway route: which gateway, its wire, and the CLI
/// (which base-URL variables it reads).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayRoute {
    pub name: String,
    pub api: crate::model_gateway::Api,
    pub kind: ModelProviderKind,
}

/// The MCP server id the Ligus server holds in a plan's MCP list.
pub const LIGUS_MCP_ID: &str = "ligus";

/// What kind of child is being spawned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    /// A CLI agent (claude, codex, agy, copilot, aider, pi, hermes).
    Agent(ModelProviderKind),
    /// A stdio MCP server.
    McpServer,
    /// Ligus's own `run_command` tool.
    Tool,
    /// A proposal pre-flight test.
    Preflight,
}

/// This host's paths that no agent child may read, plus device-local
/// widenings. Set once at startup by each host ([`configure_host`]).
#[derive(Debug, Clone, Default)]
pub struct HostPaths {
    /// Ligus data dirs (the desktop's app data dir, `~/.ligus`, a serve or
    /// worker `LIGUS_DATA_DIR`).
    pub data_dirs: Vec<PathBuf>,
    /// Single secret files outside those dirs (a `--token-file`).
    pub secret_files: Vec<PathBuf>,
    /// Readable inside a denied dir (a worker's checked-out repos dir).
    pub allow_read: Vec<PathBuf>,
    /// Device-local extra endpoints for agents under an open envelope
    /// (`LIGUS_SANDBOX_EGRESS_ALLOW`, comma-separated `host[:port]`).
    pub extra_egress: Vec<HostPort>,
    /// Device-local egress presets on for every turn on this host
    /// (`LIGUS_SANDBOX_EGRESS_PRESETS`, comma-separated names such as
    /// `package-registries`). Same rule as `extra_egress`: only under an
    /// open envelope.
    pub egress_presets: Vec<EgressPreset>,
    /// Device-local extra writable paths (`LIGUS_SANDBOX_WRITE_ALLOW`).
    pub extra_write: Vec<PathBuf>,
    /// Paths under `~` the user lets agents read (`LIGUS_SANDBOX_READ_ALLOW`,
    /// e.g. `~/.aws` for a runtime that needs it). Device-local, so unlike a
    /// signed grant it may open a credential dir.
    pub home_read_allow: Vec<PathBuf>,
    /// Toolchain install dirs under `~` on this host, read-only to every
    /// child (Phase C; [`toolchain_allow`]): what the tools a turn runs need
    /// to start, never a credential store.
    pub toolchain_read: Vec<PathBuf>,
    /// Toolchain root variables (`RUSTUP_HOME`, `PYENV_ROOT`, ...) pointing at
    /// the real dirs, set for children whose `HOME` is a per-turn home.
    pub toolchain_env: Vec<(String, PathBuf)>,
    /// Every absolute `PATH` entry of this host: a signed read-write grant
    /// never makes one writable (a planted `git` there runs as the user).
    pub path_dirs: Vec<PathBuf>,
    /// Dirs outside the fixed list whose contents run as the user: git's
    /// global `core.hooksPath` and `init.templateDir` (a hook planted there
    /// runs on the user's next commit in any repository). A signed
    /// read-write grant is read-only there too.
    pub exec_dirs: Vec<PathBuf>,
    /// The user's home from the password database when `HOME` names another
    /// dir (or none): denied as a whole too, with its credential dirs, so a
    /// wrong or unset `HOME` never leaves the real home open.
    pub other_homes: Vec<PathBuf>,
    /// The binary that carries the Linux pre-exec helper (default: this
    /// executable).
    pub helper_exe: Option<PathBuf>,
}

fn host_slot() -> &'static RwLock<HostPaths> {
    static H: OnceLock<RwLock<HostPaths>> = OnceLock::new();
    H.get_or_init(|| RwLock::new(HostPaths::from_env()))
}

impl HostPaths {
    /// The defaults every host has: `~/.ligus`, the desktop app-data dir, a
    /// `LIGUS_DATA_DIR`, and the device-local widenings from the env.
    pub fn from_env() -> Self {
        let mut h = HostPaths::default();
        if let Some(home) = home_dir() {
            h.data_dirs.push(home.join(ligus_core::names::HOME_DATA_DIR));
            #[cfg(target_os = "macos")]
            h.data_dirs.push(home.join("Library/Application Support").join(ligus_core::names::DESKTOP_APP_ID));
            #[cfg(target_os = "linux")]
            {
                h.data_dirs.push(home.join(".local/share").join(ligus_core::names::DESKTOP_APP_ID));
                h.data_dirs.push(home.join(".config").join(ligus_core::names::DESKTOP_APP_ID));
            }
        }
        if let Ok(d) = ligus_core::names::var("LIGUS_DATA_DIR") {
            if !d.trim().is_empty() {
                h.data_dirs.push(PathBuf::from(d.trim()));
            }
        }
        let list = |name: &str| -> Vec<String> {
            ligus_core::names::var(name)
                .map(|v| v.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect())
                .unwrap_or_default()
        };
        h.extra_egress = list("LIGUS_SANDBOX_EGRESS_ALLOW").iter().filter_map(|s| HostPort::parse(s)).collect();
        h.egress_presets = EgressPreset::parse_list(list("LIGUS_SANDBOX_EGRESS_PRESETS").iter().map(String::as_str));
        h.extra_write = list("LIGUS_SANDBOX_WRITE_ALLOW").into_iter().map(|p| expand_home(&p)).collect();
        h.home_read_allow = list("LIGUS_SANDBOX_READ_ALLOW").into_iter().map(|p| expand_home(&p)).collect();
        if let Some(home) = home_dir() {
            let t = toolchain_allow(&home, std::env::var_os("PATH").as_deref(), &|k| std::env::var_os(k), &|p| p.exists());
            h.toolchain_read = t.read.into_iter().map(|(p, _)| p).collect();
            h.toolchain_env = t.env;
        }
        h.path_dirs = std::env::var_os("PATH").map(|v| std::env::split_paths(&v).filter(|d| d.is_absolute()).collect()).unwrap_or_default();
        h.other_homes = other_homes(home_dir().as_deref(), passwd_home().as_deref());
        if let Some(home) = home_dir() {
            h.exec_dirs = cli_home::git_exec_dirs(&home);
        }
        h
    }
}

/// Toolchain dirs under the home that every child may read, with why.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ToolchainAllow {
    /// (path, reason) for `ligus doctor --sandbox` and the UI.
    pub read: Vec<(PathBuf, String)>,
    /// Root variables a per-turn home would otherwise point into itself.
    pub env: Vec<(String, PathBuf)>,
}

/// The fixed toolchain allow-list (relative to the home), each with the
/// reason it is safe to read. Install dirs only: binaries, libraries and
/// version files, never a tool's config or credentials (`~/.cargo` itself
/// holds `credentials.toml`, so only `~/.cargo/bin` is here; `~/.npmrc`,
/// `~/.gitconfig`, `~/.config/*` are not).
pub const TOOLCHAIN_DIRS: &[(&str, &str)] = &[
    (".cargo/bin", "rustup proxies and cargo-installed tools (binaries only; ~/.cargo holds registry credentials and stays denied)"),
    (".rustup", "Rust toolchains (rustc, cargo, std) and the default-toolchain setting; no credentials"),
    (".local/bin", "user-level launchers (pipx, uv tool, pip --user, the Claude Code installer)"),
    (".local/share/claude", "Claude Code's native install (the versions ~/.local/bin/claude points to)"),
    (".claude/local", "Claude Code's local npm install"),
    (".nvm/versions", "nvm's Node versions and their global packages (codex, copilot, pi)"),
    (".volta", "Volta's Node toolchains and shims"),
    (".local/share/fnm", "fnm's Node versions"),
    (".fnm", "fnm's Node versions (older layout)"),
    (".npm-global", "a user npm prefix for global packages (npm i -g without sudo)"),
    (".bun/bin", "Bun"),
    (".deno/bin", "Deno"),
    (".pyenv", "pyenv's Python versions, shims and version file"),
    (".local/share/uv/python", "Python builds uv manages (a venv links to its interpreter)"),
    (".local/share/uv/tools", "tools installed with uv tool (aider)"),
    (".local/pipx/venvs", "pipx's app venvs (aider), older layout"),
    (".local/share/pipx/venvs", "pipx's app venvs (aider)"),
    (".asdf", "asdf's installs and shims"),
    (".local/share/mise", "mise's installs and shims"),
    (".sdkman/candidates", "SDKMAN's JDKs and build tools"),
    ("Library/pnpm", "pnpm's home on macOS"),
    (".local/share/pnpm", "pnpm's home on Linux"),
    ("go/bin", "Go tools installed with go install"),
];

/// Toolchain root variables: (variable, default dir under the home). Set to
/// the real dir when the child's `HOME` is a per-turn home, so the shims and
/// proxies find their toolchains (read-only); a value the user set is kept.
pub const TOOLCHAIN_VARS: &[(&str, &str)] = &[
    ("RUSTUP_HOME", ".rustup"),
    ("PYENV_ROOT", ".pyenv"),
    ("VOLTA_HOME", ".volta"),
    ("NVM_DIR", ".nvm"),
    ("ASDF_DATA_DIR", ".asdf"),
    ("MISE_DATA_DIR", ".local/share/mise"),
    ("UV_PYTHON_INSTALL_DIR", ".local/share/uv/python"),
    ("SDKMAN_DIR", ".sdkman"),
    ("PNPM_HOME", if cfg!(target_os = "macos") { "Library/pnpm" } else { ".local/share/pnpm" }),
];

/// This host's toolchain allow-list: [`TOOLCHAIN_DIRS`] that exist, every
/// `PATH` entry under the home (the user put its binaries on `PATH`), and
/// the dirs [`TOOLCHAIN_VARS`] name. Never the home itself or anything in a
/// credential dir ([`home_secret_dirs`]). A pure function of its inputs.
pub fn toolchain_allow(home: &Path, path_var: Option<&OsStr>, env: &dyn Fn(&str) -> Option<OsString>, exists: &dyn Fn(&Path) -> bool) -> ToolchainAllow {
    let mut t = ToolchainAllow::default();
    let secrets = home_secret_dirs(home, Purpose::Tool);
    let ok = |p: &Path| p.starts_with(home) && p != home && !secrets.iter().any(|s| p.starts_with(s) || s.starts_with(p));
    let push = |t: &mut ToolchainAllow, p: PathBuf, why: String| {
        if ok(&p) && exists(&p) && !t.read.iter().any(|(x, _)| *x == p) {
            t.read.push((p, why));
        }
    };
    for (rel, why) in TOOLCHAIN_DIRS {
        push(&mut t, home.join(rel), (*why).to_string());
    }
    if let Some(pv) = path_var {
        for d in std::env::split_paths(pv) {
            if d.is_absolute() {
                push(&mut t, d, "on PATH".into());
            }
        }
    }
    for (var, rel) in TOOLCHAIN_VARS {
        let set = env(var).filter(|v| !v.is_empty()).map(PathBuf::from).filter(|p| p.is_absolute());
        let dir = set.clone().unwrap_or_else(|| home.join(rel));
        if exists(&dir) && (set.is_some() || ok(&dir)) {
            if dir.starts_with(home) {
                push(&mut t, dir.clone(), (*var).to_string());
            }
            t.env.push((var.to_string(), dir));
        }
    }
    t
}

/// Paths under the home whose contents run as the user outside the sandbox:
/// shell startup files, login items and autostart entries, and the config of
/// tools that run commands from it (git aliases and hooks, npm's
/// `script-shell`, cargo's `rustc-wrapper`, editors). A signed read-write
/// grant that names one, or a dir holding one, is read-only
/// ([`EnvelopeEnforcer::plan`]); so are the toolchain and `PATH` dirs.
pub fn home_exec_paths(home: &Path) -> Vec<PathBuf> {
    [
        ".profile",
        ".bashrc",
        ".bash_profile",
        ".bash_login",
        ".bash_logout",
        ".zshrc",
        ".zshenv",
        ".zprofile",
        ".zlogin",
        ".zlogout",
        ".config/fish",
        ".config/nushell",
        ".config/powershell",
        ".config/autostart",
        ".config/systemd",
        ".config/environment.d",
        ".config/git",
        ".config/direnv",
        ".config/nvim",
        ".config/pip",
        ".gitconfig",
        ".npmrc",
        ".cargo/config",
        ".cargo/config.toml",
        ".envrc",
        ".pam_environment",
        ".xprofile",
        ".xinitrc",
        ".xsession",
        ".vimrc",
        ".vim",
        ".emacs",
        ".emacs.d",
        ".tmux.conf",
        ".local/share/applications",
        "Library/LaunchAgents",
        // More shell startup: aliases, drop-in dirs, frameworks and prompts.
        ".bash_aliases",
        ".bashrc.d",
        ".zsh",
        ".config/zsh",
        ".oh-my-zsh",
        ".config/starship.toml",
        ".config/tmux",
        ".inputrc",
        // Interpreters' startup and user site dirs (a `.pth` file runs on
        // every Python start; `~/.local/lib` is the user site on Linux,
        // `~/Library/Python` on macOS).
        ".local/lib",
        "Library/Python",
        ".pythonrc",
        ".pythonrc.py",
        ".pdbrc",
        ".ipython",
        ".irbrc",
        ".pryrc",
        ".gemrc",
        ".gem",
        ".bundle",
        ".node_modules",
        ".node_libraries",
        "perl5",
        // User bin dirs that aren't on this process's `PATH` but are on the
        // user's shell's.
        "bin",
        ".bin",
        "Applications",
        // Package managers' config, and caches a build compiles or installs
        // from (`~/.cargo/registry/src/*/build.rs` runs on the next build).
        ".cargo",
        ".pip",
        ".pydistutils.cfg",
        ".config/npm",
        ".config/pnpm",
        ".config/yarn",
        ".yarnrc",
        ".yarnrc.yml",
        ".m2",
        ".gradle",
        ".ivy2",
        ".sbt",
        "go/pkg",
        ".deno",
        ".bun",
        // Tool plugins: docker CLI plugins, gh extensions, Terraform
        // providers, version control hooks.
        ".docker/cli-plugins",
        ".local/share/gh",
        ".terraform.d",
        ".terraformrc",
        ".hgrc",
        ".config/hg",
        // Editors and terminals that run commands from their config (VS Code
        // and Cursor tasks and extensions, Zed tasks, terminal startup
        // commands), and macOS automation.
        ".vscode",
        ".vscode-server",
        ".cursor",
        ".config/Code",
        ".config/Cursor",
        ".config/VSCodium",
        "Library/Application Support/Code",
        "Library/Application Support/Cursor",
        "Library/Application Support/VSCodium",
        ".config/zed",
        "Library/Application Support/Zed",
        ".config/kitty",
        ".config/wezterm",
        ".wezterm.lua",
        ".config/alacritty",
        ".config/ghostty",
        "Library/Application Support/com.mitchellh.ghostty",
        ".hammerspoon",
        "Library/Services",
        "Library/Scripts",
        "Library/Application Scripts",
        "Library/Preferences",
        ".ssh",
    ]
    .iter()
    .map(|r| home.join(r))
    .collect()
}

/// Absolute install prefixes the user can often write (Homebrew, MacPorts,
/// `/Applications` for an admin): a read-write grant of one, or of a dir in
/// it, is read-only too.
pub const EXEC_PREFIXES: &[&str] = &["/opt/homebrew", "/usr/local", "/opt/local", "/Applications"];

/// Whether `p` is `base` or under it. On macOS and Windows, whose default
/// file systems ignore case, the comparison does too (`~/.SSH` is `~/.ssh`,
/// even before either exists).
pub fn path_under(p: &Path, base: &Path) -> bool {
    if !cfg!(any(target_os = "macos", target_os = "windows")) {
        return p.starts_with(base);
    }
    let fold = |x: &Path| x.components().map(|c| c.as_os_str().to_string_lossy().to_lowercase()).collect::<Vec<_>>();
    let (p, b) = (fold(p), fold(base));
    p.len() >= b.len() && p[..b.len()] == b[..]
}

/// The paths under the home a runtime reads on top of the toolchains, with
/// why (read-only). With a per-turn home a CLI's own config is copied in, so
/// this is only what can't be copied: its install dir, its keychain sign-in
/// (macOS), and with the workspace's opt-in the user's own Claude Code
/// plugins, skills, agents and commands.
pub fn runtime_home_read(purpose: Purpose, home: &Path, user_config: bool) -> Vec<(PathBuf, &'static str)> {
    let mut v: Vec<(PathBuf, &'static str)> = Vec::new();
    let Purpose::Agent(k) = purpose else { return v };
    #[cfg(target_os = "macos")]
    if matches!(k, ModelProviderKind::ClaudeCode | ModelProviderKind::Codex | ModelProviderKind::Copilot | ModelProviderKind::Antigravity) {
        // The login keychain (denied again for a turn signed in by file or
        // by a hosted key: `EnvelopeEnforcer::plan`).
        v.push((home.join("Library/Keychains"), "the login keychain, where this CLI keeps its sign-in"));
        v.push((home.join("Library/Preferences/com.apple.security.plist"), "the keychain search list"));
        v.push((home.join("Library/Preferences/com.apple.security.KCN.plist"), "the keychain search list"));
    }
    if k == ModelProviderKind::ClaudeCode && user_config {
        for d in cli_home::CLAUDE_USER_DIRS {
            v.push((home.join(".claude").join(d), "your own Claude Code setup (the workspace opted in)"));
        }
    }
    let _ = (k, home);
    v
}

/// Expand a grant path (`~/rel` or `/abs`) against `home`.
pub fn expand_grant(p: &str, home: &Path) -> Option<PathBuf> {
    ligus_core::sandbox::grant_path_ok(p).ok()?;
    Some(match p.strip_prefix("~/") {
        Some(rest) => home.join(rest),
        None => PathBuf::from(p),
    })
}

fn expand_home(p: &str) -> PathBuf {
    match (p.strip_prefix("~/"), home_dir()) {
        (Some(rest), Some(h)) => h.join(rest),
        _ => PathBuf::from(p),
    }
}

/// Add this host's own data dir and secret files to the deny list (and
/// paths readable inside it). Each host calls it at startup.
pub fn configure_host(data_dir: &Path, secret_files: &[PathBuf], allow_read: &[PathBuf]) {
    let mut h = host_slot().write().unwrap_or_else(|e| e.into_inner());
    if !h.data_dirs.iter().any(|d| d == data_dir) {
        h.data_dirs.push(data_dir.to_path_buf());
    }
    for f in secret_files {
        if !h.secret_files.contains(f) {
            h.secret_files.push(f.clone());
        }
    }
    for a in allow_read {
        if !h.allow_read.contains(a) {
            h.allow_read.push(a.clone());
        }
    }
}

/// Let agent processes work in `dir` although it is inside a data dir (a
/// scratch repository under `<data dir>/scratch`): only that folder, never
/// the data dir around it. A path that isn't its own canonical form (it
/// goes through a symlink) is ignored.
pub fn allow_agent_dir(dir: &Path) {
    let c = canonical(dir);
    if c != dir || std::fs::symlink_metadata(dir).map(|m| !m.is_dir()).unwrap_or(true) {
        return;
    }
    let mut h = host_slot().write().unwrap_or_else(|e| e.into_inner());
    if !h.allow_read.contains(&c) {
        h.allow_read.push(c);
    }
}

/// Add files (or dirs) no agent child may read: a model gateway's token,
/// API key, client key and CA (`model_gateway::install`).
pub fn configure_secret_files(paths: &[PathBuf]) {
    let mut h = host_slot().write().unwrap_or_else(|e| e.into_inner());
    for f in paths {
        if !h.secret_files.contains(f) {
            h.secret_files.push(f.clone());
        }
    }
}

/// Use `exe` as the Linux pre-exec helper (tests; a host whose own binary
/// doesn't carry it).
pub fn set_helper_exe(exe: PathBuf) {
    host_slot().write().unwrap_or_else(|e| e.into_inner()).helper_exe = Some(exe);
}

pub fn host_paths() -> HostPaths {
    host_slot().read().unwrap_or_else(|e| e.into_inner()).clone()
}

/// The home dir: `HOME` (`USERPROFILE` on Windows), else the user's entry
/// in the password database.
pub fn home_dir() -> Option<PathBuf> {
    env_home().or_else(passwd_home)
}

fn env_home() -> Option<PathBuf> {
    std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")).map(PathBuf::from).filter(|p| !p.as_os_str().is_empty())
}

/// This user's home from the password database (`getpwuid_r`), whatever
/// `HOME` says.
#[cfg(unix)]
pub fn passwd_home() -> Option<PathBuf> {
    use std::ffi::CStr;
    use std::os::unix::ffi::OsStrExt;
    // SAFETY: `getpwuid_r` writes only into `pwd` and `buf`, both owned
    // here and sized as passed; `result` points at `pwd` or is null, and the
    // strings it holds live in `buf`, read before it goes out of scope.
    unsafe {
        let uid = libc::getuid();
        let mut size = 4096usize;
        loop {
            let mut buf = vec![0 as libc::c_char; size];
            let mut pwd: libc::passwd = std::mem::zeroed();
            let mut result: *mut libc::passwd = std::ptr::null_mut();
            let rc = libc::getpwuid_r(uid, &mut pwd, buf.as_mut_ptr(), buf.len(), &mut result);
            if rc == libc::ERANGE && size < 1 << 20 {
                size *= 4;
                continue;
            }
            if rc != 0 || result.is_null() || pwd.pw_dir.is_null() {
                return None;
            }
            let dir = CStr::from_ptr(pwd.pw_dir).to_bytes();
            return (!dir.is_empty() && dir != b"/").then(|| PathBuf::from(std::ffi::OsStr::from_bytes(dir)));
        }
    }
}

#[cfg(not(unix))]
pub fn passwd_home() -> Option<PathBuf> {
    None
}

/// The password database's home when it isn't `home` (what the plan
/// denies as the home): denied on top.
pub fn other_homes(home: Option<&Path>, passwd: Option<&Path>) -> Vec<PathBuf> {
    match (home, passwd) {
        (Some(h), Some(p)) if canonical(h) != canonical(p) => vec![p.to_path_buf()],
        (None, Some(p)) => vec![p.to_path_buf()],
        _ => Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// The plan
// ---------------------------------------------------------------------------

/// The host asking for a plan. It must not change the plan
/// (`prop_enforcement_plan_host_independent`); it exists so the property is
/// stated, and for logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostKind {
    Desktop,
    Worker,
    Serve,
    Agent,
}

/// Everything a plan is computed from.
#[derive(Debug, Clone)]
pub struct PlanInputs<'a> {
    pub host: HostKind,
    pub envelope: &'a SandboxEnvelope,
    pub purpose: Purpose,
    pub gate: &'a GatePlan,
    /// The turn's directory, and whether it is an isolated worktree the turn
    /// may write (a read-only turn's directory is never writable).
    pub worktree: &'a Path,
    pub worktree_is_isolated: bool,
    /// Whether the turn's runtime/tier can write at all (a CLI at a raised
    /// tier or one that always edits; any tool or pre-flight run).
    pub write_capable: bool,
    pub tmp: &'a Path,
    pub home: &'a Path,
    pub host_paths: &'a HostPaths,
    /// Hosts of the MCP servers this chat may reach (already filtered by the
    /// envelope).
    pub mcp_hosts: &'a [HostPort],
    pub mcp_ids: &'a [String],
    /// A configured model base URL (an API runtime behind `pi`, a gateway).
    pub model_base_url: Option<&'a str>,
    /// Caller env (git attribution, the pi config dir).
    pub extra_env: &'a [(String, String)],
    /// The runtime's Ligus-configured key, if any.
    pub provider_key: Option<&'a str>,
    /// The runtime's `model_provider_id` (which key variable aider/pi read).
    pub model_provider_id: Option<&'a str>,
    /// Extra args from the envelope for this runtime (`sandbox::enforce`).
    pub envelope_args: &'a [String],
    /// The turn's Ligus MCP socket, if the turn offers the Ligus server.
    pub ligus_mcp_socket: Option<&'a Path>,
    /// Egress presets this chat opted into (workspace or chat setting), on
    /// top of the host's own (`HostPaths::egress_presets`). Ignored unless
    /// the envelope's egress is open.
    pub egress_presets: &'a [EgressPreset],
    /// A CLI agent's per-turn home (C-9): its real state dirs are then not
    /// writable, and `HOME` points here.
    pub cli_home: Option<&'a Path>,
    /// The model gateway the agent's model traffic goes through (name and
    /// wire). Its vendor endpoints and key are then left out.
    pub gateway: Option<(&'a str, crate::model_gateway::Api)>,
    /// The per-turn home of a child that isn't a CLI agent (a command, a
    /// pre-flight test, a stdio MCP server): `HOME` and the XDG dirs point
    /// here, so caches and config it writes stay the turn's (Phase C).
    pub turn_home: Option<&'a Path>,
    /// The signed path grants for this agent (workspace and per agent).
    pub grants: &'a ligus_core::sandbox::PathGrants,
    /// More read-only paths the spawn site found (the program's own install
    /// dir under the home).
    pub extra_home_read: &'a [PathBuf],
    /// The workspace opted its CLI agents into the user's own CLI setup.
    pub user_config: bool,
}

/// Model endpoints each subscription CLI must reach (its API, its sign-in
/// refresh).
pub fn provider_endpoints(kind: ModelProviderKind) -> Vec<HostPort> {
    let hosts: &[&str] = match kind {
        // platform.claude.com: OAuth token exchange and refresh for both
        // Console and claude.ai sign-ins (Claude Code's network
        // requirements); without it a signed-in CLI fails when its token
        // needs refreshing. Telemetry and feature-flag hosts (Datadog,
        // Sentry, statsig.anthropic.com) stay out: none is on Claude Code's
        // list of required hosts.
        ModelProviderKind::ClaudeCode => &["api.anthropic.com", "platform.claude.com", "console.anthropic.com", "claude.ai"],
        ModelProviderKind::Codex => &["api.openai.com", "chatgpt.com", "auth.openai.com"],
        ModelProviderKind::Copilot => &["api.githubcopilot.com", "api.individual.githubcopilot.com", "github.com", "api.github.com"],
        ModelProviderKind::Antigravity => &[
            "generativelanguage.googleapis.com",
            "cloudcode-pa.googleapis.com",
            "oauth2.googleapis.com",
            "www.googleapis.com",
            "accounts.google.com",
        ],
        ModelProviderKind::Anthropic => &["api.anthropic.com"],
        ModelProviderKind::OpenAI => &["api.openai.com"],
        ModelProviderKind::OpenRouter => &["openrouter.ai"],
        _ => &[],
    };
    hosts.iter().map(|h| HostPort::new(*h, 443)).collect()
}

/// State dirs a runtime writes (its login, session cache, config).
pub fn runtime_state_dirs(kind: ModelProviderKind, home: &Path) -> Vec<PathBuf> {
    let rel: &[&str] = match kind {
        ModelProviderKind::ClaudeCode => &[".claude", ".claude.json", ".claude.json.backup", ".cache/claude-cli-nodejs", "Library/Caches/claude-cli-nodejs"],
        ModelProviderKind::Codex => &[".codex"],
        ModelProviderKind::Copilot => &[".copilot", ".config/github-copilot", ".cache/github-copilot"],
        ModelProviderKind::Antigravity => &[".gemini", ".antigravity", ".config/agy"],
        ModelProviderKind::Aider => &[".aider", ".aider.chat.history.md", ".cache/aider"],
        ModelProviderKind::Pi => &[".pi"],
        ModelProviderKind::Hermes => &[".hermes"],
        _ => &[],
    };
    let mut v: Vec<PathBuf> = rel.iter().map(|r| home.join(r)).collect();
    let env_dir = |k: &str| std::env::var_os(k).map(PathBuf::from);
    match kind {
        ModelProviderKind::ClaudeCode => v.extend(env_dir("CLAUDE_CONFIG_DIR")),
        ModelProviderKind::Codex => v.extend(env_dir("CODEX_HOME")),
        ModelProviderKind::Copilot => v.extend(env_dir("COPILOT_HOME")),
        _ => {}
    }
    v
}

/// Secrets under `~` that agents never read unless the user allows them.
///
/// The keychain files are denied too, except to a subscription CLI whose
/// login lives in the login keychain (Claude Code, Codex, Copilot,
/// Antigravity): hiding them makes the login keychain vanish for that CLI
/// (checked with `security list-keychains` under the profile). Ligus's own
/// keychain items are protected by their item ACLs, not by the profile.
pub fn home_secret_dirs(home: &Path, purpose: Purpose) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = [
        ".ssh",
        ".gnupg",
        ".aws",
        ".config/gcloud",
        ".kube",
        ".docker/config.json",
        ".netrc",
        ".git-credentials",
        ".config/git/credentials",
        // Package registry tokens, in files beside config a grant may name
        // (a grant of `~/.cargo` or `~/.m2` never opens these).
        ".cargo/credentials.toml",
        ".cargo/credentials",
        ".npmrc",
        ".yarnrc.yml",
        ".pypirc",
        ".gem/credentials",
        ".m2/settings.xml",
        ".m2/settings-security.xml",
        ".gradle/gradle.properties",
        ".composer/auth.json",
        ".config/composer/auth.json",
        ".terraform.d/credentials.tfrc.json",
        // Cloud CLIs, password stores and database logins.
        ".azure",
        ".oci",
        ".config/doctl",
        ".config/op",
        ".password-store",
        ".vault-token",
        ".config/rclone",
        ".s3cfg",
        ".pgpass",
        ".my.cnf",
        ".config/sops",
    ]
    .iter()
        .map(|r| home.join(r))
        .collect();
    let keychain_login = matches!(
        purpose,
        Purpose::Agent(ModelProviderKind::ClaudeCode | ModelProviderKind::Codex | ModelProviderKind::Copilot | ModelProviderKind::Antigravity)
    );
    // Forge CLI logins: gh keeps a write-capable token in hosts.yml on a box
    // with no secret service, glab, tea and hub likewise. The forge tools
    // reach the code host for agents; the Copilot CLI may sign in through
    // the gh login, so it keeps that one.
    if !matches!(purpose, Purpose::Agent(ModelProviderKind::Copilot)) {
        v.push(home.join(".config/gh"));
    }
    v.extend([".config/glab-cli", ".config/tea", ".config/hub"].iter().map(|r| home.join(r)));
    #[cfg(target_os = "macos")]
    if !keychain_login {
        v.push(home.join("Library/Keychains"));
    }
    #[cfg(not(target_os = "macos"))]
    let _ = keychain_login;
    #[cfg(target_os = "linux")]
    v.push(home.join(".local/share/keyrings"));
    v
}

/// The env var a CLI runtime reads its configured key from.
pub fn provider_key_var(kind: ModelProviderKind, model_provider_id: Option<&str>) -> Option<&'static str> {
    match kind {
        ModelProviderKind::ClaudeCode => Some("ANTHROPIC_API_KEY"),
        ModelProviderKind::Codex => Some("OPENAI_API_KEY"),
        ModelProviderKind::Aider | ModelProviderKind::Pi | ModelProviderKind::Hermes => {
            Some(match model_provider_id.map(str::to_ascii_lowercase).as_deref() {
                Some("anthropic") => "ANTHROPIC_API_KEY",
                Some("openrouter") => "OPENROUTER_API_KEY",
                _ => "OPENAI_API_KEY",
            })
        }
        _ => None,
    }
}

/// Builds the plan. Every field of the envelope is consumed here (an
/// exhaustive destructure: a new envelope field fails to compile until it is
/// handled; `prop_every_envelope_field_consumed`).
pub struct EnvelopeEnforcer;

impl EnvelopeEnforcer {
    pub fn plan(i: &PlanInputs<'_>) -> EnforcementPlan {
        let SandboxEnvelope { isolate_writes, protected_dirs, egress, redact_secrets: _, human_gate: _, tightened_by: _ } = i.envelope;
        // `redact_secrets` and `human_gate` act on the turn's output and its
        // proposals (chat_service), not on the process; `tightened_by` only
        // explains the rest. They are named here so a new field can't slip
        // past the enforcer.
        let host_paths = i.host_paths;
        let _ = i.host;

        // Writes: the worktree only when the gate allows writes and (under a
        // tightened envelope) it is an isolated worktree; the turn's scratch
        // dir; the runtime's state dirs; device-local extras.
        let worktree_writable = i.gate.allows_writes()
            && i.write_capable
            && !matches!(i.purpose, Purpose::McpServer)
            && (i.worktree_is_isolated || !*isolate_writes);
        let mut read_only: Vec<PathBuf> = protected_dirs.iter().map(|d| i.worktree.join(d)).collect();
        for f in ["ligus.config.toml", ".envrc"] {
            read_only.push(i.worktree.join(f));
        }
        if !read_only.contains(&i.worktree.join(".git")) {
            read_only.push(i.worktree.join(".git"));
        }
        let mut write_extra = vec![i.tmp.to_path_buf()];
        if let Purpose::Agent(k) = i.purpose {
            // With a per-turn home (inside `tmp`) the CLI's real config is
            // read-only to it: nothing it writes there outlives the turn.
            if i.cli_home.is_none() {
                write_extra.extend(runtime_state_dirs(k, i.home));
            }
        }
        write_extra.extend(host_paths.extra_write.iter().cloned());

        // Reads: never Ligus's data, this host's secret files, or the
        // user's credential dirs (unless allowed device-locally).
        let mut deny_read: Vec<PathBuf> = host_paths.data_dirs.clone();
        deny_read.extend(host_paths.secret_files.iter().cloned());
        deny_read.extend(home_secret_dirs(i.home, i.purpose).into_iter().filter(|p| !host_paths.home_read_allow.contains(p)));
        // `HOME` isn't the password database's home: that one is denied as a
        // whole (a worktree inside it stays reachable, as inside a data dir).
        for other in host_paths.other_homes.iter().filter(|o| o.as_path() != i.home) {
            deny_read.push(other.clone());
            deny_read.extend(home_secret_dirs(other, i.purpose));
        }
        // macOS: a subscription CLI keeps the login keychain only while its
        // sign-in lives there. Anything that can run `/usr/bin/security`
        // reads every item that trusts it (the gh token, git's osxkeychain
        // credentials, other CLIs' logins) without a prompt, so a turn whose
        // sign-in is a file in its turn home (Claude Code's is bridged in
        // from the keychain, `cli_home::populate`) or that runs on a hosted
        // key loses the keychain (`sandbox_denies_login_keychain_search`).
        #[cfg(target_os = "macos")]
        if let Purpose::Agent(k) = i.purpose {
            let kc = i.home.join("Library/Keychains");
            let by_file = i.cli_home.is_some_and(|h| cli_home::signed_in_by_file(k, h));
            let hosted_key = i.provider_key.is_some_and(|x| !x.is_empty()) && provider_key_var(k, i.model_provider_id).is_some();
            if (by_file || hosted_key) && !deny_read.contains(&kc) && !host_paths.home_read_allow.contains(&kc) {
                deny_read.push(kc);
            }
        }
        let mut allow_read = host_paths.allow_read.clone();
        allow_read.push(i.worktree.to_path_buf());

        // Phase C: the home dir is denied as a whole. Readable under it: the
        // runtime's allow-list, this host's toolchains, the device-local
        // read allow-list and the signed read-only grants; writable on top
        // of the turn's own dirs: the signed read-write grants. A signed
        // grant never opens a denied path (Ligus's data, secret files, the
        // credential dirs): only the device-local list may open a credential
        // dir, and nothing opens the data dir.
        //
        // Each path is judged where it resolves too (the executors bind and
        // allow the resolved path): one that resolves to the home or above
        // it, or into a denied path, opens nothing (a symlinked
        // `~/.local/bin` pointing at the home, a grant through a link into
        // `~/.ssh`, a grant of `/home`). And a signed read-write grant never
        // makes writable what runs as the user outside the sandbox
        // ([`home_exec_paths`], the toolchain and `PATH` dirs): it is
        // read-only there.
        let in_denied = |p: &Path| deny_read.iter().any(|d| path_under(p, d));
        // Resolved through the file system only when the home is on this
        // disk (a plan for another host's paths has nothing to resolve).
        // What the plan lets in is the resolved path: the Linux executors
        // drop an entry that resolves elsewhere by the time they bind it (a
        // grant swapped for a symlink after the plan).
        let on_disk = i.home.is_dir();
        let resolve = |p: &Path| if on_disk { canonical(p) } else { p.to_path_buf() };
        let real_home = resolve(i.home);
        let denied_real: Vec<PathBuf> = if on_disk { deny_read.iter().map(|d| resolve(d)).collect() } else { Vec::new() };
        let resolves_ok = |p: &Path| {
            let c = resolve(p);
            !path_under(i.home, p) && !path_under(&real_home, &c) && !denied_real.iter().any(|d| path_under(&c, d))
        };
        let mut home_read: Vec<PathBuf> = Vec::new();
        for (p, _) in runtime_home_read(i.purpose, i.home, i.user_config) {
            home_read.push(p);
        }
        home_read.extend(host_paths.toolchain_read.iter().cloned());
        home_read.extend(i.extra_home_read.iter().cloned());
        let granted = |l: &[String]| -> Vec<PathBuf> {
            l.iter().filter_map(|g| expand_grant(g, i.home)).filter(|p| !in_denied(p) && !path_under(i.home, p)).collect()
        };
        home_read.extend(granted(&i.grants.read_only));
        let rw_granted = granted(&i.grants.read_write);
        let mut exec: Vec<PathBuf> = Vec::new();
        if !rw_granted.is_empty() {
            exec.extend(home_exec_paths(i.home));
            exec.extend(EXEC_PREFIXES.iter().map(PathBuf::from));
            exec.extend(host_paths.toolchain_read.iter().chain(host_paths.path_dirs.iter()).chain(host_paths.exec_dirs.iter()).cloned());
            if on_disk {
                let real: Vec<PathBuf> = exec.iter().map(|x| resolve(x)).collect();
                exec.extend(real);
            }
        }
        let runs_outside = |p: &Path| {
            let c = resolve(p);
            exec.iter().any(|x| path_under(p, x) || path_under(x, p) || path_under(&c, x) || path_under(x, &c))
        };
        let (rw_code, rw_ok): (Vec<PathBuf>, Vec<PathBuf>) = rw_granted.into_iter().partition(|p| runs_outside(p));
        home_read.extend(rw_code);
        home_read.retain(|p| !in_denied(p) && resolves_ok(p));
        // The device-local list is the user's own: it may open a credential dir.
        home_read.extend(host_paths.home_read_allow.iter().cloned());
        let mut home_read: Vec<PathBuf> = home_read.iter().map(|p| resolve(p)).collect();
        home_read.sort();
        home_read.dedup();
        write_extra.extend(rw_ok.into_iter().filter(|p| resolves_ok(p)).map(|p| resolve(&p)));
        // Never write where reading is denied; what is left, as resolved.
        write_extra.retain(|w| !deny_read.iter().any(|d| path_under(w, d)));
        let mut write_extra: Vec<PathBuf> = write_extra.iter().map(|w| resolve(w)).collect();
        write_extra.sort();
        write_extra.dedup();

        // Egress: provider endpoints plus the chat's MCP hosts; lockdown
        // keeps only the provider (the model must be reachable for the turn
        // to run at all; MCP and everything else are cut).
        let gateway = match (i.purpose, i.gateway) {
            (Purpose::Agent(k), Some((name, api))) => Some(GatewayRoute { name: name.to_string(), api, kind: k }),
            _ => None,
        };
        let model_hosts: Vec<HostPort> = match i.purpose {
            // Through a gateway the model is reached only via the proxy's
            // route: no vendor endpoint, no base URL, no gateway host.
            Purpose::Agent(_) if gateway.is_some() => Vec::new(),
            Purpose::Agent(k) => {
                let mut v = provider_endpoints(k);
                v.extend(i.model_base_url.and_then(HostPort::from_url));
                v
            }
            _ => Vec::new(),
        };
        // Opt-in widenings (device-local hosts and presets): only under an
        // open envelope, so dearth mode and a lockdown always win over them.
        // A runtime-specific preset (claude-connectors) widens only that
        // runtime's agent children.
        let agent_kind = match i.purpose {
            Purpose::Agent(k) => Some(k),
            _ => None,
        };
        let mut widen: Vec<HostPort> = host_paths.extra_egress.clone();
        let mut presets: Vec<EgressPreset> = host_paths
            .egress_presets
            .iter()
            .chain(i.egress_presets)
            .copied()
            .filter(|p| p.only_for().is_none_or(|k| Some(k) == agent_kind))
            .collect();
        presets.sort();
        presets.dedup();
        widen.extend(presets.into_iter().flat_map(EgressPreset::hosts));
        widen.sort();
        widen.dedup();
        let egress_plan = match (i.purpose, egress) {
            (Purpose::McpServer, EgressPolicy::Closed) => EgressPlan::Closed,
            (Purpose::McpServer, _) => EgressPlan::Open,
            (Purpose::Tool | Purpose::Preflight, EgressPolicy::Open) if !widen.is_empty() => EgressPlan::Proxy { allow: widen },
            (Purpose::Tool | Purpose::Preflight, _) => EgressPlan::Closed,
            (Purpose::Agent(_), policy) => {
                let mut allow = model_hosts;
                match policy {
                    EgressPolicy::Open => {
                        allow.extend(i.mcp_hosts.iter().cloned());
                        allow.extend(widen);
                    }
                    EgressPolicy::AllowList { .. } => allow.extend(i.mcp_hosts.iter().cloned()),
                    EgressPolicy::Closed => {}
                }
                allow.sort();
                allow.dedup();
                if allow.is_empty() && gateway.is_none() {
                    EgressPlan::Closed
                } else {
                    EgressPlan::Proxy { allow }
                }
            }
        };

        let provider_key = match i.purpose {
            // A gateway turn never carries a provider key.
            Purpose::Agent(_) if gateway.is_some() => None,
            Purpose::Agent(k) => i.provider_key.filter(|k| !k.is_empty()).and_then(|key| {
                provider_key_var(k, i.model_provider_id).map(|var| (var.to_string(), key.to_string()))
            }),
            _ => None,
        };
        // Through a gateway the caller can't set the model URL or a key: the
        // route (added with the proxy, `plan_env`) is the only model endpoint.
        let extra: Vec<(String, String)> = i
            .extra_env
            .iter()
            .filter(|(k, _)| gateway.is_none() || !crate::model_gateway::CLI_ENV_KEYS.contains(&k.as_str()))
            .cloned()
            .collect();
        let mut env = ligus_core::process_util::child_env(&ligus_core::process_util::ChildEnvSpec {
            tmpdir: Some(i.tmp.to_path_buf()),
            proxy: Vec::new(),
            extra,
            provider_key,
        });
        if gateway.is_some() {
            env.retain(|(k, _)| !crate::model_gateway::CLI_ENV_KEYS.iter().any(|g| k.as_os_str() == *g));
        }
        if let (Purpose::Agent(k), Some(home)) = (i.purpose, i.cli_home) {
            for (key, val) in cli_home::env(k, home) {
                env.retain(|(x, _)| *x != key);
                env.push((key, val));
            }
            env.sort();
        } else if let Some(home) = i.turn_home {
            for (key, val) in cli_home::home_env(home) {
                env.retain(|(x, _)| *x != key);
                env.push((key, val));
            }
            env.sort();
        }
        // A per-turn home would hide the toolchains from their own shims
        // (rustup looks for `$HOME/.rustup`): point their root variables at
        // the real, read-only dirs.
        {
            for (var, dir) in &host_paths.toolchain_env {
                if !env.iter().any(|(k, _)| k == var.as_str()) {
                    env.push((var.into(), dir.as_os_str().to_os_string()));
                }
            }
            env.sort();
        }
        // Claude Code mkdirs its own scratch under `/tmp/claude-<uid>`, which
        // the sandbox doesn't let it write; point it at the turn's scratch dir.
        if let Purpose::Agent(ModelProviderKind::ClaudeCode) = i.purpose {
            env.retain(|(k, _)| k != "CLAUDE_CODE_TMPDIR");
            env.push(("CLAUDE_CODE_TMPDIR".into(), i.tmp.as_os_str().to_os_string()));
            env.sort();
        }
        let mut mcp = match egress {
            EgressPolicy::Closed => Vec::new(),
            _ => i.mcp_ids.to_vec(),
        };
        // The Ligus server is local (a unix socket): present under every
        // egress policy, including `Closed`, and always first.
        let ligus_mcp_socket = match i.purpose {
            Purpose::Agent(_) => i.ligus_mcp_socket.map(Path::to_path_buf),
            _ => None,
        };
        if ligus_mcp_socket.is_some() {
            mcp.retain(|m| m != LIGUS_MCP_ID);
            mcp.insert(0, LIGUS_MCP_ID.to_string());
        }
        // Local servers: the agent child only (its tools and descendants run
        // inside its sandbox), only where the network is restricted, and
        // never under a tightened envelope (a chat in lockdown, a workspace
        // in dearth mode): on macOS a listener can be reached from other
        // machines, a way out the tightening doesn't allow.
        let local_servers = matches!(i.purpose, Purpose::Agent(_))
            && i.grants.local_servers
            && !matches!(egress_plan, EgressPlan::Open)
            && i.envelope.tightened_by.is_empty();
        EnforcementPlan {
            worktree: i.worktree.to_path_buf(),
            worktree_writable,
            read_only,
            deny_read,
            allow_read,
            home: Some(i.home.to_path_buf()).filter(|h| h.is_absolute() && h.parent().is_some()),
            home_read,
            write_extra,
            tmp: i.tmp.to_path_buf(),
            egress: egress_plan,
            env,
            args: i.envelope_args.to_vec(),
            mcp,
            ligus_mcp_socket,
            gateway,
            local_servers,
        }
    }
}

// ---------------------------------------------------------------------------
// Executors
// ---------------------------------------------------------------------------

/// Confines a command to a plan. Implementations return the command to run
/// (possibly a wrapper such as `sandbox-exec … -- program`), with the plan's
/// environment and cwd set; the caller adds stdio and spawns it.
///
/// Deviation from the spec's `spawn(Command, &plan) -> Child`: callers keep
/// control of stdio and of sync vs async spawning (pre-flight is
/// synchronous), which a pre-built `Command` can't hand over.
pub trait TurnExecutor: Send + Sync {
    fn kind(&self) -> ExecutorKind;
    /// `proxy` is the running egress proxy (port, token, unix socket) when
    /// the plan's egress is `Proxy`.
    fn confine(&self, program: &OsStr, args: &[OsString], cwd: &Path, plan: &EnforcementPlan, proxy: Option<&EgressProxy>) -> io::Result<std::process::Command>;

    /// What this host can still confine in a turn its person runs without
    /// the sandbox: by default nothing ([`OffGuard::Unguarded`]).
    fn off_guard(&self) -> OffGuard {
        OffGuard::Unguarded
    }

    /// The command for a turn its person runs without the sandbox: by
    /// default no OS confinement at all (the plan's env allow-list, cwd and
    /// own session only). An executor whose [`Self::off_guard`] is
    /// [`OffGuard::DataDirGuard`] keeps `guard` out of reach.
    fn confine_unsandboxed(
        &self,
        program: &OsStr,
        args: &[OsString],
        cwd: &Path,
        plan: &EnforcementPlan,
        _guard: &UnsandboxedGuard,
        proxy: Option<&EgressProxy>,
    ) -> io::Result<std::process::Command> {
        open_command(program, args, cwd, plan, proxy)
    }
}

/// A child with no OS confinement: the plan's environment (no proxy
/// variables: there is no proxy to go through, only a gateway route when
/// the turn's model goes through one), its cwd, and a session of its own.
pub fn open_command(program: &OsStr, args: &[OsString], cwd: &Path, plan: &EnforcementPlan, proxy: Option<&EgressProxy>) -> io::Result<std::process::Command> {
    let mut c = ligus_core::process_util::command(program);
    c.args(args).current_dir(cwd).env_clear().envs(unsandboxed_env(plan, proxy));
    new_session(&mut c);
    Ok(c)
}

/// An unsandboxed child's environment: the plan's (the same allow-list as a
/// sandboxed turn's), plus only the model gateway's route variables when the
/// turn's model goes through one. No `HTTPS_PROXY`: it would be advisory.
pub fn unsandboxed_env(plan: &EnforcementPlan, proxy: Option<&EgressProxy>) -> Vec<(OsString, OsString)> {
    let mut env = plan.env.clone();
    if let (Some(p), Some(g)) = (proxy, &plan.gateway) {
        for (k, v) in crate::model_gateway::cli_env(g.kind, g.api, &p.gateway_url(&g.name)) {
            env.retain(|(x, _)| x != k.as_str());
            env.push((k.into(), v.into()));
        }
    }
    env
}

/// No OS confinement: env allow-list and cwd checks only. Nothing a model
/// drives is spawned under it ([`prepare_with`] refuses every purpose); the
/// host can still serve tool-less HTTP model chat ([`turn_allowed_on`]).
pub struct Unconfined;

impl TurnExecutor for Unconfined {
    fn kind(&self) -> ExecutorKind {
        ExecutorKind::Unconfined
    }
    fn confine(&self, program: &OsStr, args: &[OsString], cwd: &Path, plan: &EnforcementPlan, proxy: Option<&EgressProxy>) -> io::Result<std::process::Command> {
        let mut c = ligus_core::process_util::command(program);
        c.args(args).current_dir(cwd).env_clear().envs(plan_env(plan, proxy));
        new_session(&mut c);
        Ok(c)
    }
}

/// Start the child in a session of its own (`setsid`), so it has no
/// controlling terminal: otherwise it could open `/dev/tty` and inject
/// keystrokes (`TIOCSTI`) into the user's shell, which would run them
/// outside any sandbox. bubblewrap does the same with `--new-session`.
pub fn new_session(c: &mut std::process::Command) {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // SAFETY: `setsid` is async-signal-safe and touches no Rust state.
        unsafe {
            c.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
    }
    #[cfg(not(unix))]
    let _ = c;
}

/// The plan's env plus the proxy variables.
pub fn plan_env(plan: &EnforcementPlan, proxy: Option<&EgressProxy>) -> Vec<(OsString, OsString)> {
    let mut env = plan.env.clone();
    if let Some(p) = proxy {
        for (k, v) in crate::egress::proxy_env(&p.url()) {
            env.retain(|(x, _)| x != k.as_str());
            env.push((k.into(), v.into()));
        }
        if let Some(g) = &plan.gateway {
            for (k, v) in crate::model_gateway::cli_env(g.kind, g.api, &p.gateway_url(&g.name)) {
                env.retain(|(x, _)| x != k.as_str());
                env.push((k.into(), v.into()));
            }
        }
    }
    env
}

/// The executor for this host, probed once. `LIGUS_SANDBOX=off` forces
/// [`Unconfined`] (write tiers are then refused); on Linux,
/// `LIGUS_SANDBOX=landlock` skips bubblewrap and `LIGUS_SANDBOX=bwrap`
/// refuses the Landlock fallback.
pub fn default_executor() -> Arc<dyn TurnExecutor> {
    static E: OnceLock<Arc<dyn TurnExecutor>> = OnceLock::new();
    E.get_or_init(|| {
        let (e, status) = select_executor();
        status.log();
        let _ = STATUS.set(status);
        e
    })
    .clone()
}

fn select_executor() -> (Arc<dyn TurnExecutor>, SandboxStatus) {
    if ligus_core::names::var("LIGUS_SANDBOX").is_ok_and(|v| v.trim().eq_ignore_ascii_case("off")) {
        return (Arc::new(Unconfined), SandboxStatus::unconfined("LIGUS_SANDBOX=off".into(), Vec::new()));
    }
    #[cfg(target_os = "macos")]
    if seatbelt::available() {
        let s = SandboxStatus { kind: ExecutorKind::Seatbelt, summary: "Seatbelt (sandbox-exec)".into(), notes: Vec::new(), apparmor_fix: None };
        return (Arc::new(seatbelt::Seatbelt), s);
    }
    #[cfg(target_os = "linux")]
    let chosen = linux::select_executor();
    #[cfg(not(target_os = "linux"))]
    let chosen: (Arc<dyn TurnExecutor>, SandboxStatus) =
        (Arc::new(Unconfined), SandboxStatus::unconfined("this platform has no agent sandbox Ligus can use".into(), Vec::new()));
    chosen
}

/// Whether the host has no OS sandbox: every CLI agent turn, command,
/// pre-flight test and stdio MCP server is then refused (any tier), and only
/// tool-less HTTP model chat runs. The UI shows a persistent banner while
/// this is true.
pub fn refuses_writes() -> bool {
    default_executor().kind() == ExecutorKind::Unconfined
}

/// This platform's name, as the no-sandbox refusal says it.
pub fn no_sandbox_platform() -> &'static str {
    if cfg!(target_os = "macos") { "macOS" } else if cfg!(target_os = "linux") { "Linux" } else if cfg!(windows) { "Windows" } else { "this platform" }
}

/// How to get an agent sandbox on this platform (or why there is none).
fn sandbox_remedy() -> &'static str {
    if cfg!(target_os = "macos") {
        "Ligus uses macOS's built-in sandbox-exec (Seatbelt): unset LIGUS_SANDBOX=off if it is set, and check that /usr/bin/sandbox-exec runs"
    } else if cfg!(target_os = "linux") {
        "install bubblewrap (bwrap) with unprivileged user namespaces enabled, or run Linux 6.7+ so Ligus can fall back to Landlock, \
         and unset LIGUS_SANDBOX=off if it is set"
    } else if cfg!(windows) {
        "Windows has no agent sandbox Ligus can use, so agent turns that run local programs are not supported on Windows; \
         run CLI agents on a macOS or Linux host (a `ligus worker` or `ligus serve` box) instead"
    } else {
        "this platform has no agent sandbox Ligus can use; run CLI agents on a macOS or Linux host instead"
    }
}

/// The refusal for `what` (a CLI agent turn, a command, ...) on a host with
/// no OS sandbox: names the platform and how to get one.
pub fn no_sandbox_refusal(what: &str) -> String {
    format!(
        "Ligus won't run {what} on this {} host: it has no agent sandbox, and without one the agent could read \
         everything your user account can, Ligus's own data and keys included. To fix it: {}. `ligus doctor` says what's \
         missing. Chat with an HTTP model (no local tools) still works here.",
        no_sandbox_platform(),
        sandbox_remedy()
    )
}

/// Whether a turn may run under executor `kind`: a CLI agent (it brings its
/// own file and shell tools) and an HTTP model offered local tools
/// (built-in file tools, `run_command`, a stdio MCP server) need an OS
/// sandbox; a tool-less HTTP model turn spawns nothing and always may.
pub fn turn_allowed_on(kind: ExecutorKind, provider: ModelProviderKind, local_tools: bool) -> Result<(), String> {
    if kind != ExecutorKind::Unconfined {
        return Ok(());
    }
    if provider.is_cli_agent() {
        return Err(no_sandbox_refusal(&format!("a {provider:?} agent turn")));
    }
    if local_tools {
        return Err(no_sandbox_refusal("an agent turn with local file or shell tools"));
    }
    Ok(())
}

/// [`turn_allowed_on`] for this host, for a turn without Ligus's local
/// tools (a CLI agent brings its own): the hosts' pre-check, so a refused
/// turn says why before anything starts.
pub fn turn_allowed(provider: ModelProviderKind) -> Result<(), String> {
    turn_allowed_on(turn_executor().kind(), provider, false)
}

/// [`turn_allowed`] for a turn the host decided runs without the sandbox
/// (`unsandboxed`): its person chose that on this device, so the
/// no-sandbox refusal doesn't apply to it.
pub fn turn_allowed_for(provider: ModelProviderKind, unsandboxed: Option<OffGuard>) -> Result<(), String> {
    if unsandboxed.is_some() {
        return Ok(());
    }
    turn_allowed(provider)
}

/// The guard an unsandboxed turn keeps on this host
/// ([`TurnExecutor::off_guard`] of [`turn_executor`]).
pub fn off_guard() -> OffGuard {
    turn_executor().off_guard()
}

/// Whether HTTP models may be offered local tools (Ligus's built-in file
/// tools, `run_command`, stdio MCP servers) under executor `kind`.
pub fn local_tools_allowed_on(kind: ExecutorKind) -> bool {
    kind != ExecutorKind::Unconfined
}

/// [`local_tools_allowed_on`] for this host.
pub fn local_tools_allowed() -> bool {
    local_tools_allowed_on(turn_executor().kind())
}

/// Whether CLI agents run inside Ligus's own OS sandbox. A CLI that would
/// nest its own Seatbelt/bwrap sandbox (Codex) is told to use Ligus's
/// instead, because nesting fails.
pub fn os_confined() -> bool {
    !refuses_writes()
}

// ---------------------------------------------------------------------------
// Turn scope and spawning
// ---------------------------------------------------------------------------

/// The per-turn policy a host sets around a turn's dispatch.
#[derive(Debug, Clone)]
pub struct TurnPolicy {
    pub host: HostKind,
    pub envelope: SandboxEnvelope,
    pub gate: GatePlan,
    /// Whether the turn's directory is an isolated worktree.
    pub worktree_is_isolated: bool,
    /// The MCP servers this chat may reach, by id and endpoint.
    pub mcp_ids: Vec<String>,
    pub mcp_hosts: Vec<HostPort>,
    /// The turn's Ligus MCP socket (D.3.2), allowed through the sandbox.
    pub ligus_mcp_socket: Option<PathBuf>,
    /// Egress presets this chat opted into (its own setting, else the
    /// workspace's). Applied only under an open envelope.
    pub egress_presets: Vec<EgressPreset>,
    /// Endpoints the turn's egress proxies refused (host and port only),
    /// collected for the host to record as a content-free decision.
    pub denials: Arc<std::sync::Mutex<Vec<HostPort>>>,
    /// The workspace opted its CLI agents into the user's own CLI setup
    /// (Claude Code: user settings, hooks, plugins and skills). Off by
    /// default; ignored while egress isn't open. See
    /// `provider::claude_code::confine`.
    pub cli_user_config: bool,
    /// The signed path grants for the turn's agent (the workspace's and the
    /// agent's own, `WorkspaceSandboxSet`).
    pub grants: ligus_core::sandbox::PathGrants,
    /// Whether the turn may use a shell (`run_command`, a CLI's Bash or
    /// shell tool, an ACP `execute` request): only when the person who
    /// started it is the workspace Owner (the device owner in the local
    /// workspace), or an Owner granted it to the agent. See
    /// [`crate::author_gate::shell_allowed`].
    pub shell_allowed: bool,
    /// This device's person turned the sandbox off for this turn
    /// ([`crate::sandbox_off`]): the host decided it applies (their own
    /// agent, only them behind the turn, the workspace allows it, no lockdown
    /// or Guarded mode) and which guard this host keeps. `None` (the default,
    /// and always outside a turn): sandboxed. Applies to the agent's own
    /// process and Ligus's command tool; never to stdio MCP servers or a
    /// proposal's pre-flight test.
    pub unsandboxed: Option<OffGuard>,
}

impl TurnPolicy {
    /// A turn's policy. The shell starts off (fail closed): the host turns it
    /// on with [`crate::author_gate::shell_allowed`].
    pub fn new(host: HostKind, envelope: SandboxEnvelope, gate: GatePlan) -> Self {
        Self { envelope, gate, shell_allowed: false, ..Self::baseline(host) }
    }

    /// An agent CLI started outside any turn (the chat summarizer and
    /// compaction, a chat title, a runtime's Test): its prompt carries other
    /// members' words, and it only has to answer in text. Read-only, no
    /// shell, and no egress but its model, whatever tier its runtime args
    /// name.
    pub fn outside_turn(host: HostKind) -> Self {
        let mut envelope = SandboxEnvelope::workspace_default();
        envelope.egress = ligus_core::sandbox::EgressPolicy::Closed;
        Self { envelope, gate: GatePlan::ReadOnly, ..Self::baseline(host) }
    }

    /// Endpoints refused so far in this turn.
    pub fn egress_denials(&self) -> Vec<HostPort> {
        self.denials.lock().map(|d| d.clone()).unwrap_or_default()
    }

    /// The policy when a spawn site has none in scope: the workspace's
    /// default envelope, full gate, no MCP.
    pub fn baseline(host: HostKind) -> Self {
        Self {
            host,
            envelope: SandboxEnvelope::workspace_default(),
            gate: GatePlan::Full,
            worktree_is_isolated: false,
            mcp_ids: Vec::new(),
            mcp_hosts: Vec::new(),
            ligus_mcp_socket: None,
            egress_presets: Vec::new(),
            denials: Default::default(),
            cli_user_config: false,
            grants: Default::default(),
            // No turn in scope, no shell: an agent CLI spawned outside a turn
            // (the chat summarizer, a title, a runtime ping) reads prompts
            // other members wrote. A command or pre-flight test doesn't read
            // this; the host sets it per turn, and the person's own approved
            // command sets it itself.
            shell_allowed: false,
            unsandboxed: None,
        }
    }
}

/// The runtime a turn's CLI child belongs to: its Ligus-configured key and
/// model endpoint (set by `dispatch` around a turn).
#[derive(Debug, Clone, Default)]
pub struct RuntimeScope {
    pub provider_key: Option<String>,
    pub model_provider_id: Option<String>,
    pub model_base_url: Option<String>,
    /// The model gateway the turn uses (already checked against this host's
    /// list by dispatch; re-resolved here).
    pub gateway: Option<crate::model_gateway::GatewaySelection>,
}

tokio::task_local! {
    static TURN: Arc<TurnPolicy>;
    static RUNTIME: Arc<RuntimeScope>;
    static EXECUTOR: Arc<dyn TurnExecutor>;
}

/// Run `fut` with `executor` confining every child spawned in it (the turn
/// engine's input; [`default_executor`] outside such a scope).
pub async fn with_executor<F: std::future::Future>(executor: Arc<dyn TurnExecutor>, fut: F) -> F::Output {
    EXECUTOR.scope(executor, fut).await
}

/// Run `f` (synchronous) with `executor` as the turn's executor.
pub fn with_executor_sync<R>(executor: Arc<dyn TurnExecutor>, f: impl FnOnce() -> R) -> R {
    EXECUTOR.sync_scope(executor, f)
}

/// The executor children spawned here run under: the scoped one
/// ([`with_executor`]), else this host's [`default_executor`].
pub fn turn_executor() -> Arc<dyn TurnExecutor> {
    EXECUTOR.try_with(Arc::clone).unwrap_or_else(|_| default_executor())
}

/// Run `fut` with `rt` as the runtime scope for CLI children spawned in it.
pub async fn with_runtime<F: std::future::Future>(rt: RuntimeScope, fut: F) -> F::Output {
    RUNTIME.scope(Arc::new(rt), fut).await
}

/// Run `f` (synchronous) with `rt` as the runtime scope.
pub fn with_runtime_sync<R>(rt: RuntimeScope, f: impl FnOnce() -> R) -> R {
    RUNTIME.sync_scope(Arc::new(rt), f)
}

fn current_runtime() -> Option<Arc<RuntimeScope>> {
    RUNTIME.try_with(Arc::clone).ok()
}

/// Run `fut` with `policy` as the turn scope for every spawn inside it.
pub async fn with_turn<F: std::future::Future>(policy: TurnPolicy, fut: F) -> F::Output {
    TURN.scope(Arc::new(policy), fut).await
}

/// Run `f` (synchronous) with `policy` as the turn scope.
pub fn with_turn_sync<R>(policy: TurnPolicy, f: impl FnOnce() -> R) -> R {
    TURN.sync_scope(Arc::new(policy), f)
}

/// The current turn scope, if any.
pub fn current_turn() -> Option<Arc<TurnPolicy>> {
    TURN.try_with(Arc::clone).ok()
}

/// Whether the turn in scope may use a shell; none in scope, none (fail
/// closed: an agent spawned outside a turn has no Owner behind it).
pub fn turn_shell_allowed() -> bool {
    agent_policy().shell_allowed
}

/// The policy an agent CLI runs under: the turn's, or with no turn in scope
/// [`TurnPolicy::outside_turn`].
pub fn agent_policy() -> Arc<TurnPolicy> {
    current_turn().unwrap_or_else(|| Arc::new(TurnPolicy::outside_turn(HostKind::Desktop)))
}

/// What a spawn site asks for.
#[derive(Debug, Clone)]
pub struct SpawnSpec<'a> {
    pub purpose: Purpose,
    pub program: &'a OsStr,
    pub args: Vec<OsString>,
    /// The child's cwd. `None` = the turn's fresh scratch dir.
    pub cwd: Option<&'a Path>,
    pub extra_env: &'a [(String, String)],
    pub provider_key: Option<&'a str>,
    pub model_provider_id: Option<&'a str>,
    pub model_base_url: Option<&'a str>,
    /// Whether the child may write, when its args don't say (an ACP agent,
    /// whose tier is Ligus's permission setting rather than CLI flags).
    /// `None` = derived from the args.
    pub writes: Option<bool>,
}

impl<'a> SpawnSpec<'a> {
    pub fn new(purpose: Purpose, program: &'a (impl AsRef<OsStr> + ?Sized), args: impl IntoIterator<Item = impl Into<OsString>>) -> Self {
        Self {
            purpose,
            program: program.as_ref(),
            args: args.into_iter().map(Into::into).collect(),
            cwd: None,
            extra_env: &[],
            provider_key: None,
            model_provider_id: None,
            model_base_url: None,
            writes: None,
        }
    }
    pub fn cwd(mut self, cwd: Option<&'a Path>) -> Self {
        self.cwd = cwd;
        self
    }
    pub fn env(mut self, extra: &'a [(String, String)]) -> Self {
        self.extra_env = extra;
        self
    }
}

/// Keeps a confined child's turn resources alive: the egress proxy, the
/// scratch dir, the generated profile. Hold it until the child exits.
pub struct TurnGuard {
    /// A CLI agent's per-turn home: (kind, real home, turn home).
    cli_home: Option<(ModelProviderKind, PathBuf, PathBuf)>,
    proxy: Option<EgressProxy>,
    denials: Option<Arc<std::sync::Mutex<Vec<HostPort>>>>,
    tmp: Option<TurnTmp>,
    kind: ExecutorKind,
    plan: EnforcementPlan,
    unsandboxed: Option<OffGuard>,
}

impl TurnGuard {
    pub fn kind(&self) -> ExecutorKind {
        self.kind
    }
    /// Set when the child runs without the sandbox, and what guard it kept.
    pub fn unsandboxed(&self) -> Option<OffGuard> {
        self.unsandboxed
    }
    pub fn plan(&self) -> &EnforcementPlan {
        &self.plan
    }
    /// Endpoints the proxy refused so far (host and port; no content).
    pub fn egress_denials(&self) -> Vec<HostPort> {
        self.proxy.as_ref().map(EgressProxy::denials).unwrap_or_default()
    }
}

impl Drop for TurnGuard {
    fn drop(&mut self) {
        if let (Some(p), Some(d)) = (self.proxy.take(), &self.denials) {
            if let Ok(mut d) = d.lock() {
                for hp in p.denials() {
                    if !d.contains(&hp) {
                        d.push(hp);
                    }
                }
            }
        }
        #[cfg(target_os = "linux")]
        if self.kind == ExecutorKind::Bwrap && self.plan.worktree_writable && self.unsandboxed.is_none() {
            linux::remove_placeholders(&self.plan);
        }
        if let Some((k, real, home)) = self.cli_home.take() {
            cli_home::copy_back(k, &real, &home);
        }
        // Dropping the scratch dir removes it (after the copy-back above).
        drop(self.tmp.take());
    }
}

/// A confined command ready for stdio and spawning, plus its guard.
pub struct Prepared {
    pub command: std::process::Command,
    pub guard: TurnGuard,
}

/// Why a spawn was refused before it started.
fn refuse(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, msg.into())
}

/// Canonical form of `p` (the longest existing ancestor canonicalized, the
/// rest appended), so `/tmp` and `/private/tmp` compare equal.
pub fn canonical(p: &Path) -> PathBuf {
    if let Ok(c) = std::fs::canonicalize(p) {
        return c;
    }
    let mut tail = Vec::new();
    let mut cur = p.to_path_buf();
    while let Some(parent) = cur.parent().map(Path::to_path_buf) {
        if let Some(name) = cur.file_name() {
            tail.push(name.to_os_string());
        }
        if let Ok(c) = std::fs::canonicalize(&parent) {
            let mut out = c;
            for t in tail.iter().rev() {
                out.push(t);
            }
            return out;
        }
        cur = parent;
    }
    p.to_path_buf()
}

/// Refuse a cwd that is the data dir (or inside it, unless explicitly
/// readable), `$HOME` itself, or `/`.
pub fn check_cwd(cwd: &Path, host: &HostPaths) -> io::Result<()> {
    let c = canonical(cwd);
    if c.parent().is_none() {
        return Err(refuse(format!("refusing to run an agent process with cwd {}", c.display())));
    }
    for h in home_dir().into_iter().chain(passwd_home()) {
        refuse_home_or_above(&c, &h)?;
    }
    for d in &host.data_dirs {
        let d = canonical(d);
        if c.starts_with(&d) && !host.allow_read.iter().any(|a| c.starts_with(canonical(a))) {
            return Err(refuse(format!("refusing to run an agent process inside Ligus's data dir ({})", d.display())));
        }
    }
    Ok(())
}

/// Refuse a cwd that is `home` or a directory above it (`/Users`): the
/// worktree is readable as a whole, so a cwd above the home would bring the
/// whole home back past its default deny.
fn refuse_home_or_above(cwd: &Path, home: &Path) -> io::Result<()> {
    let h = canonical(home);
    if cwd == h {
        return Err(refuse("refusing to run an agent process in your home directory; bind a repository or folder"));
    }
    if h.starts_with(cwd) {
        return Err(refuse(format!("refusing to run an agent process in {}, which holds your home directory; bind a repository or folder", cwd.display())));
    }
    Ok(())
}

/// Prefix of a turn's scratch dir under the system temp dir.
pub const TURN_DIR_PREFIX: &str = "ligus-turn-";
/// The file in a turn dir naming the process that made it (its pid).
const TURN_DIR_OWNER: &str = ".ligus-owner";

/// Turn dirs this process is using right now (never swept).
fn live_turn_dirs() -> &'static std::sync::Mutex<std::collections::HashSet<PathBuf>> {
    static L: OnceLock<std::sync::Mutex<std::collections::HashSet<PathBuf>>> = OnceLock::new();
    L.get_or_init(Default::default)
}

/// A turn's scratch dir. Dropping it (the turn ended, failed to start, or
/// its future was cancelled) removes the dir; [`sweep_stale_turn_dirs`]
/// catches what a killed process leaves behind.
#[derive(Debug)]
pub struct TurnTmp {
    path: PathBuf,
}

impl TurnTmp {
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TurnTmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
        if let Ok(mut l) = live_turn_dirs().lock() {
            l.remove(&self.path);
        }
    }
}

fn make_turn_tmp() -> io::Result<TurnTmp> {
    make_turn_tmp_in(&turn_root()?)
}

/// Prefix of the dir that holds this user's turn dirs, under the system
/// temp dir.
pub const TURN_ROOT_PREFIX: &str = "ligus-turns-";

/// The dir every turn's scratch dir is made in (`$TMPDIR/ligus-turns-<uid>`,
/// 0700): one dir the executors deny as a whole, the turn's own scratch dir
/// excepted, so a turn never reads another's (a concurrent turn's home holds
/// its CLI's sign-in). Refused when it isn't a real dir this user owns
/// (someone else made it first in a shared `/tmp`).
pub fn turn_root() -> io::Result<PathBuf> {
    // SAFETY: `getuid` has no preconditions and can't fail.
    #[cfg(unix)]
    let uid = unsafe { libc::getuid() };
    #[cfg(not(unix))]
    let uid = 0u32;
    let root = canonical(&std::env::temp_dir()).join(format!("{TURN_ROOT_PREFIX}{uid}"));
    #[cfg(unix)]
    let b = {
        use std::os::unix::fs::DirBuilderExt;
        let mut b = std::fs::DirBuilder::new();
        b.mode(0o700);
        b
    };
    #[cfg(not(unix))]
    let b = std::fs::DirBuilder::new();
    match b.create(&root) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    let meta = std::fs::symlink_metadata(&root)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if !meta.is_dir() || meta.uid() != uid || meta.mode() & 0o077 != 0 {
            return Err(refuse(format!("{} isn't a private dir of this user: refusing to make turn dirs in it", root.display())));
        }
    }
    #[cfg(not(unix))]
    if !meta.is_dir() {
        return Err(refuse(format!("{} isn't a dir", root.display())));
    }
    Ok(root)
}

/// The dir holding the turn dirs, when `tmp` is a turn dir in one: what the
/// executors deny besides `tmp` itself.
pub fn sibling_turns_root(tmp: &Path) -> Option<PathBuf> {
    let parent = canonical(tmp).parent()?.to_path_buf();
    parent.file_name().is_some_and(|n| n.to_string_lossy().starts_with(TURN_ROOT_PREFIX)).then_some(parent)
}

fn make_turn_tmp_in(parent: &Path) -> io::Result<TurnTmp> {
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).map_err(|e| io::Error::other(e.to_string()))?;
    let id: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
    let dir = canonical(parent).join(format!("{TURN_DIR_PREFIX}{id}"));
    let mut b = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(&dir)?;
    if let Ok(mut l) = live_turn_dirs().lock() {
        l.insert(dir.clone());
    }
    let tmp = TurnTmp { path: dir };
    std::fs::write(tmp.path.join(TURN_DIR_OWNER), std::process::id().to_string())?;
    Ok(tmp)
}

/// Whether process `pid` is running (unknown counts as running).
fn pid_alive(pid: u32) -> bool {
    #[cfg(unix)]
    {
        let Ok(p) = libc::pid_t::try_from(pid) else { return false };
        if p <= 0 {
            return false;
        }
        // SAFETY: signal 0 only checks that the process exists.
        let r = unsafe { libc::kill(p, 0) };
        r == 0 || io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ACCESS_DENIED, STILL_ACTIVE};
        use windows_sys::Win32::System::Threading::{GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
        if pid == 0 {
            return false;
        }
        // SAFETY: OpenProcess/GetExitCodeProcess only query; the handle is
        // closed before returning.
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                // Another user's (or a protected) process exists but can't be
                // opened; any other failure means there is no such process.
                return GetLastError() == ERROR_ACCESS_DENIED;
            }
            let mut code = 0u32;
            let queried = GetExitCodeProcess(h, &mut code) != 0;
            CloseHandle(h);
            !queried || code == STILL_ACTIVE as u32
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = pid;
        true
    }
}

/// Remove `ligus-turn-*` dirs under the system temp dir that no live
/// process owns and that are older than `older_than` (the longest a turn
/// may run). A turn killed with its host (or a host killed mid-turn) would
/// otherwise leave its scratch dir, with any CLI config copied into its
/// per-turn home, behind. Returns how many were removed.
pub fn sweep_stale_turn_dirs(older_than: std::time::Duration) -> usize {
    // The turn root, and the temp dir itself (turn dirs made before it).
    let mut n = sweep_stale_turn_dirs_in(&std::env::temp_dir(), older_than);
    if let Ok(root) = turn_root() {
        n += sweep_stale_turn_dirs_in(&root, older_than);
    }
    n
}

/// [`sweep_stale_turn_dirs`] under `parent` (tests).
pub fn sweep_stale_turn_dirs_in(parent: &Path, older_than: std::time::Duration) -> usize {
    let Ok(rd) = std::fs::read_dir(parent) else { return 0 };
    let parent = canonical(parent);
    let live = live_turn_dirs().lock().map(|l| l.clone()).unwrap_or_default();
    let me = std::process::id();
    let mut removed = 0;
    for entry in rd.flatten() {
        let name = entry.file_name();
        if !name.to_string_lossy().starts_with(TURN_DIR_PREFIX) {
            continue;
        }
        // Never follow a link someone planted under the temp dir.
        let Ok(meta) = std::fs::symlink_metadata(entry.path()) else { continue };
        if !meta.is_dir() {
            continue;
        }
        let dir = parent.join(&name);
        if live.contains(&dir) {
            continue;
        }
        let owner_file = dir.join(TURN_DIR_OWNER);
        let owner: Option<u32> = std::fs::read_to_string(&owner_file).ok().and_then(|s| s.trim().parse().ok());
        // Another running process's turn: not ours to judge. Our own pid
        // but not live here: a leaked dir of this process.
        if owner.is_some_and(|pid| pid != me && pid_alive(pid)) {
            continue;
        }
        let made = std::fs::symlink_metadata(&owner_file).or(Ok::<_, io::Error>(meta)).and_then(|m| m.modified());
        let age = made.ok().and_then(|t| t.elapsed().ok()).unwrap_or_default();
        if age < older_than {
            continue;
        }
        if std::fs::remove_dir_all(&dir).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// Sweep stale turn dirs now and every ten minutes on a background thread
/// (once per process). `max_turn` is the host's longest turn; a dir is swept
/// only once it is older than that plus a margin.
pub fn start_turn_dir_sweeper(max_turn: std::time::Duration) {
    static STARTED: OnceLock<()> = OnceLock::new();
    if STARTED.set(()).is_err() {
        return;
    }
    let older_than = max_turn + std::time::Duration::from_secs(600);
    let _ = std::thread::Builder::new().name("ligus-turn-sweep".into()).spawn(move || loop {
        let n = sweep_stale_turn_dirs(older_than);
        if n > 0 {
            tracing::info!(target: "sandbox", "removed {n} stale turn scratch dir(s)");
        }
        std::thread::sleep(std::time::Duration::from_secs(600));
    });
}

/// Confine one child for the current turn: plan it, start its proxy, make
/// its scratch dir, and wrap the command for this host's executor.
pub fn prepare(spec: SpawnSpec<'_>) -> io::Result<Prepared> {
    prepare_with(&*turn_executor(), spec)
}

/// [`prepare`] with an explicit executor (tests).
pub fn prepare_with(executor: &dyn TurnExecutor, spec: SpawnSpec<'_>) -> io::Result<Prepared> {
    let home = home_dir().unwrap_or_else(|| PathBuf::from("/nonexistent"));
    prepare_in(executor, spec, &home, host_paths())
}

/// [`prepare_with`] for a given home dir and host paths: tests run against a
/// decoy home, never the user's own files.
#[doc(hidden)]
pub fn prepare_in(executor: &dyn TurnExecutor, spec: SpawnSpec<'_>, home: &Path, host: HostPaths) -> io::Result<Prepared> {
    // No turn in scope: an agent CLI runs read-only with only its model
    // (`TurnPolicy::outside_turn`); a command or pre-flight test, which a
    // person started, runs under the baseline.
    // A pre-flight test runs a proposal's code (an agent's or a teammate's)
    // and belongs to its chat's envelope: without one in scope it gets no
    // network at all, never the open baseline.
    let policy = match spec.purpose {
        Purpose::Agent(_) => agent_policy(),
        Purpose::Preflight => current_turn().unwrap_or_else(|| {
            let mut p = TurnPolicy::baseline(HostKind::Desktop);
            p.envelope.egress = ligus_core::sandbox::EgressPolicy::Closed;
            Arc::new(p)
        }),
        _ => current_turn().unwrap_or_else(|| Arc::new(TurnPolicy::baseline(HostKind::Desktop))),
    };
    // This device's person turned the sandbox off for this turn (the host
    // decided, `sandbox_off`): the agent's own process and Ligus's command
    // tool run without it. A stdio MCP server and a pre-flight test stay
    // sandboxed, and the guard is this executor's: a policy that names
    // another (a decision made for another tier) is refused rather than run
    // under a label that would be wrong.
    let unsandboxed = match spec.purpose {
        Purpose::Agent(_) | Purpose::Tool => policy.unsandboxed,
        Purpose::McpServer | Purpose::Preflight => None,
    };
    if let Some(want) = unsandboxed {
        if executor.off_guard() != want {
            return Err(refuse(format!(
                "this turn was cleared to run without the sandbox with {want:?}, but this host's executor keeps {:?}: not run",
                executor.off_guard()
            )));
        }
    }
    // No OS sandbox: nothing a model drives is spawned here, at any tier. A
    // read-only CLI turn's read tools would reach everything the user can
    // read (ligus.db has no at-rest encryption, keys and tokens too), and a
    // command, pre-flight test or MCP server is a model's (or an
    // agent-written) program. Only the env allow-list stood in the way.
    // (The one exception is a turn this device's person runs without the
    // sandbox, on purpose, above.)
    if executor.kind() == ExecutorKind::Unconfined && unsandboxed.is_none() {
        let what = match spec.purpose {
            Purpose::Agent(k) => format!("a {k:?} agent turn"),
            Purpose::Tool => "a command (run_command or an approved proposal's command)".into(),
            Purpose::Preflight => "a proposal's pre-flight test".into(),
            Purpose::McpServer => "a stdio MCP server".into(),
        };
        return Err(refuse(no_sandbox_refusal(&what)));
    }
    let rt = current_runtime().unwrap_or_default();
    let agent = matches!(spec.purpose, Purpose::Agent(_));
    let provider_key = spec.provider_key.or(rt.provider_key.as_deref().filter(|_| agent));
    let model_provider_id = spec.model_provider_id.or(rt.model_provider_id.as_deref().filter(|_| agent));
    let model_base_url = spec.model_base_url.or(rt.model_base_url.as_deref().filter(|_| agent));
    // A CLI agent's model route: a gateway this host lists, or (on a
    // gateway-exclusive host) nothing at all.
    let gateway: Option<crate::model_gateway::ResolvedGateway> = match spec.purpose {
        Purpose::Agent(k) => crate::model_gateway::host().route(k, "", rt.gateway.as_ref()).map_err(refuse)?,
        _ => None,
    };
    let home = home.to_path_buf();
    // Removed on every early return below, and with the guard when the
    // turn ends or its future is dropped.
    let turn_tmp = make_turn_tmp()?;
    let tmp = turn_tmp.path().to_path_buf();
    let cwd = match spec.cwd {
        Some(c) if !c.as_os_str().is_empty() => {
            check_cwd(c, &host)?;
            refuse_home_or_above(&canonical(c), &home)?;
            canonical(c)
        }
        _ => tmp.clone(),
    };
    // C-9: a CLI agent runs with a throwaway home (its real config read-only).
    let user_config = policy.cli_user_config && policy.envelope.egress.is_open();
    let cli_home_dir = match spec.purpose {
        Purpose::Agent(k) if k.is_cli_agent() && cli_home::enabled() => {
            let h = tmp.join("home");
            cli_home::populate_with(k, &home, &h, user_config)?;
            Some((k, h))
        }
        _ => None,
    };
    // Phase C: every other child gets a throwaway home too, so the caches
    // and config it writes (`~/.npm`, `~/.cache/pip`, `~/.cargo/registry`)
    // are the turn's and the real home stays denied.
    let turn_home = match (&cli_home_dir, spec.purpose) {
        (None, Purpose::Agent(k)) if k.is_cli_agent() => None,
        (None, _) => {
            let h = tmp.join("home");
            cli_home::populate_plain(&home, &h)?;
            Some(h)
        }
        _ => None,
    };
    // The program's own install dir, when it lives under the home (a binary
    // the user configured by path, or a PATH launcher that links into one).
    let extra_home_read: Vec<PathBuf> = program_install_dir(spec.program, &home).into_iter().collect();
    let envelope_args: Vec<String> = Vec::new();
    let arg_strings: Vec<String> = spec.args.iter().map(|a| a.to_string_lossy().into_owned()).collect();
    let write_capable = match spec.purpose {
        Purpose::Agent(_) if spec.writes.is_some() => spec.writes.unwrap_or(false),
        Purpose::Agent(k) => crate::author_gate::turn_writes(k, &arg_strings),
        Purpose::Tool | Purpose::Preflight => true,
        Purpose::McpServer => false,
    };
    let inputs = PlanInputs {
        host: policy.host,
        envelope: &policy.envelope,
        purpose: spec.purpose,
        gate: &policy.gate,
        worktree: &cwd,
        // No cwd given: the turn runs in its own scratch dir.
        worktree_is_isolated: policy.worktree_is_isolated || spec.cwd.is_none(),
        write_capable,
        tmp: &tmp,
        home: &home,
        host_paths: &host,
        mcp_hosts: &policy.mcp_hosts,
        mcp_ids: &policy.mcp_ids,
        model_base_url,
        extra_env: spec.extra_env,
        provider_key,
        model_provider_id,
        envelope_args: &envelope_args,
        ligus_mcp_socket: policy.ligus_mcp_socket.as_deref(),
        egress_presets: &policy.egress_presets,
        cli_home: cli_home_dir.as_ref().map(|(_, h)| h.as_path()),
        gateway: gateway.as_ref().map(|g| (g.gateway.name(), g.gateway.api())),
        turn_home: turn_home.as_deref(),
        grants: &policy.grants,
        extra_home_read: &extra_home_read,
        user_config,
    };
    let plan = EnvelopeEnforcer::plan(&inputs);
    protected_links_refusal(&plan).map_err(refuse)?;
    let kind = executor.kind();
    // An unsandboxed child doesn't go through the proxy (it could ignore
    // `HTTPS_PROXY` anyway): the proxy runs only to carry a model gateway's
    // route, the one way such a turn reaches its model.
    let proxy = match &plan.egress {
        EgressPlan::Proxy { allow } if unsandboxed.is_none() || plan.gateway.is_some() => {
            let sock = (kind == ExecutorKind::Bwrap && unsandboxed.is_none()).then(|| tmp.join(".ligus-egress.sock"));
            Some(EgressProxy::start_with(allow.clone(), sock.as_deref(), gateway.into_iter().collect())?)
        }
        _ => None,
    };
    let command = match unsandboxed {
        Some(_) => executor.confine_unsandboxed(spec.program, &spec.args, &cwd, &plan, &unsandboxed_guard(&plan, &host), proxy.as_ref())?,
        None => executor.confine(spec.program, &spec.args, &cwd, &plan, proxy.as_ref())?,
    };
    let cli_home = cli_home_dir.map(|(k, h)| (k, home.clone(), h));
    Ok(Prepared { command, guard: TurnGuard { cli_home, proxy, denials: Some(policy.denials.clone()), tmp: Some(turn_tmp), kind, plan, unsandboxed } })
}

/// Whether `p` still resolves to itself (the plan holds resolved paths;
/// the Linux executors skip one swapped for a symlink since).
pub fn unmoved(p: &Path) -> bool {
    canonical(p) == p
}

/// A writable worktree whose protected path (`.git`, a protected dir,
/// `ligus.config.toml`, `.envrc`) is a symbolic link can't be confined: the
/// executors keep the path read-only by binding or naming what it resolves
/// to, so a link out of the worktree (committed to the repo, or in a
/// checkout an agent wrote before) would bring its target into the turn
/// (bubblewrap bound `~/.ssh` back that way), and the link itself could be
/// replaced. Such a turn is refused, saying which path to fix.
pub fn protected_links_refusal(plan: &EnforcementPlan) -> Result<(), String> {
    if !plan.worktree_writable {
        return Ok(());
    }
    let links: Vec<String> = plan
        .read_only
        .iter()
        .filter(|p| std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink()))
        .map(|p| p.display().to_string())
        .collect();
    if links.is_empty() {
        return Ok(());
    }
    Err(format!(
        "refusing a turn that may write this checkout: its protected path {} is a symbolic link, which the sandbox can't keep \
         read-only (it would follow the link). Replace the link with the file or directory itself.",
        links.join(", ")
    ))
}

/// Where `program` is installed, when that is under `home`: the directory
/// of the file it resolves to (through `PATH` and symlinks), or the prefix
/// above it when that directory is a `bin` (a venv, an npm package). Never
/// the home itself, and never a dir directly in it: `~/.cargo/bin` stays
/// `~/.cargo/bin` (`~/.cargo` holds `credentials.toml`), `~/.local/bin`
/// stays `~/.local/bin`.
pub fn program_install_dir(program: &OsStr, home: &Path) -> Option<PathBuf> {
    let p = Path::new(program);
    let found = if p.components().count() > 1 {
        Some(p.to_path_buf())
    } else {
        std::env::var_os("PATH").and_then(|pv| std::env::split_paths(&pv).map(|d| d.join(p)).find(|c| c.is_file()))
    }?;
    let real = std::fs::canonicalize(&found).ok()?;
    let home = canonical(home);
    let dir = real.parent()?;
    let tool_home = |p: &Path| p.parent() == Some(home.as_path());
    let root = match dir.parent() {
        Some(up) if dir.file_name().is_some_and(|n| n == "bin") && !tool_home(up) => up,
        _ => dir,
    };
    (root.starts_with(&home) && root != home && !tool_home(root)).then(|| root.to_path_buf())
}

/// A tokio command for `spec`, confined; the caller sets stdio. Hold the
/// guard until the child exits. `kill_on_drop` is on.
pub fn tokio_command(spec: SpawnSpec<'_>) -> io::Result<(tokio::process::Command, TurnGuard)> {
    let Prepared { command, guard } = prepare(spec)?;
    let mut cmd = tokio::process::Command::from(command);
    cmd.kill_on_drop(true);
    Ok((cmd, guard))
}

// ---------------------------------------------------------------------------
// Diagnostics
// ---------------------------------------------------------------------------

static STATUS: OnceLock<SandboxStatus> = OnceLock::new();

/// Which sandbox tier this host uses, and why: for `ligus doctor`, the logs
/// and the Settings banner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxStatus {
    pub kind: ExecutorKind,
    /// One line: the tier and why it was chosen.
    pub summary: String,
    /// What this tier doesn't enforce here (residuals, kernel features
    /// missing), and what would restore a stronger tier.
    pub notes: Vec<String>,
    /// On Linux, when AppArmor's user-namespace restriction keeps bubblewrap
    /// out: the AppArmor profile that restores the bubblewrap tier.
    pub apparmor_fix: Option<apparmor::AppArmorFix>,
}

impl SandboxStatus {
    pub fn unconfined(why: String, notes: Vec<String>) -> Self {
        SandboxStatus { kind: ExecutorKind::Unconfined, summary: format!("no agent sandbox: {why}; CLI agent turns, commands, MCP servers and pre-flight tests are refused (any tier); tool-less HTTP model chat still runs"), notes, apparmor_fix: None }
    }

    /// The tier's short name: `seatbelt`, `bwrap`, `landlock` or `unconfined`.
    pub fn tier(&self) -> &'static str {
        match self.kind {
            ExecutorKind::Seatbelt => "seatbelt",
            ExecutorKind::Bwrap => "bwrap",
            ExecutorKind::Landlock => "landlock",
            ExecutorKind::Unconfined => "unconfined",
        }
    }

    fn log(&self) {
        match self.kind {
            ExecutorKind::Unconfined | ExecutorKind::Landlock => {
                tracing::warn!(target: "sandbox", tier = self.tier(), "agent sandbox: {}", self.summary);
                for n in &self.notes {
                    tracing::warn!(target: "sandbox", tier = self.tier(), "agent sandbox: {n}");
                }
            }
            _ => tracing::info!(target: "sandbox", tier = self.tier(), "agent sandbox: {}", self.summary),
        }
    }
}

/// This host's sandbox tier (probing it on first use).
pub fn sandbox_status() -> SandboxStatus {
    let _ = default_executor();
    STATUS.get().cloned().unwrap_or_else(|| SandboxStatus::unconfined("not probed".into(), Vec::new()))
}

/// One line of a turn's effective filesystem policy (`ligus doctor
/// --sandbox`, Settings, Sandbox).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyEntry {
    pub path: String,
    /// `denied`, `read` or `read-write`.
    pub access: &'static str,
    pub why: String,
}

/// What an agent turn of `runtime` may reach on this host, and why.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EffectivePolicy {
    pub runtime: String,
    pub tier: String,
    pub home: Option<String>,
    pub entries: Vec<PolicyEntry>,
    /// The shell rule for this agent's turns.
    pub shell: String,
    /// Whether this agent's turns may run local servers here, and what that
    /// means on this tier ([`local_servers_rule`]).
    pub local_servers: String,
}

/// What local servers mean for an agent on a sandbox tier: `granted` is its
/// signed `localServers` grant (applied on this device).
pub fn local_servers_rule(kind: ExecutorKind, granted: bool) -> String {
    match (kind, granted) {
        (ExecutorKind::Bwrap, _) => {
            "allowed on the loopback of the turn's own network namespace (it can't reach this machine's other servers), with or without the grant".into()
        }
        (ExecutorKind::Seatbelt, _) => {
            "not available on macOS yet: the Mac's sandbox can't keep a listener loopback-only, so agents here run without local servers (grant or not)".into()
        }
        (ExecutorKind::Landlock, true) => {
            "granted, but this tier has no network namespace to contain it, so it stays off (bubblewrap with user namespaces gives the agent its own loopback)".into()
        }
        (ExecutorKind::Unconfined, _) => "no agent sandbox: CLI agent turns are refused".into(),
        (_, false) => "off: no listening sockets and no connections to this machine's other servers (the Owner can turn it on for one agent)".into(),
    }
}

/// The effective policy for an agent turn of `kind` (a CLI or an HTTP model
/// with Ligus's tools, `None` = a command/pre-flight), with this agent's
/// signed `grants` and shell grant, on this host. Built from the same plan
/// the executors enforce.
pub fn effective_policy(kind: Option<ModelProviderKind>, grants: &ligus_core::sandbox::PathGrants, shell_granted: bool) -> EffectivePolicy {
    let home = home_dir().unwrap_or_else(|| PathBuf::from("/nonexistent"));
    let host = host_paths();
    effective_policy_in(kind, grants, shell_granted, &home, &host, std::env::var_os("PATH").as_deref(), &|k| std::env::var_os(k))
}

/// [`effective_policy`] for a given home and host (tests).
pub fn effective_policy_in(
    kind: Option<ModelProviderKind>,
    grants: &ligus_core::sandbox::PathGrants,
    shell_granted: bool,
    home: &Path,
    host: &HostPaths,
    path_var: Option<&OsStr>,
    env: &dyn Fn(&str) -> Option<OsString>,
) -> EffectivePolicy {
    let purpose = match kind {
        Some(k) if k.is_cli_agent() => Purpose::Agent(k),
        _ => Purpose::Tool,
    };
    let wt = PathBuf::from("<the turn's worktree>");
    let tmp = PathBuf::from("<the turn's scratch dir>");
    // A CLI that will be signed in by a file in its turn home loses the
    // login keychain (`EnvelopeEnforcer::plan`): a scratch stand-in holding
    // just that file's name shows it so. No keychain item is read.
    let stand_in = match purpose {
        Purpose::Agent(k) if cli_home::expects_file_sign_in(k, home) => cli_home::sign_in_file(k).and_then(|f| {
            let d = make_turn_tmp().ok()?;
            let p = d.path().join(f);
            std::fs::create_dir_all(p.parent()?).ok()?;
            std::fs::write(&p, b"").ok()?;
            Some(d)
        }),
        _ => None,
    };
    let cli_home = matches!(purpose, Purpose::Agent(_)).then(|| stand_in.as_ref().map(|d| d.path().to_path_buf()).unwrap_or_else(|| tmp.join("home")));
    let plan = EnvelopeEnforcer::plan(&PlanInputs {
        host: HostKind::Desktop,
        envelope: &SandboxEnvelope::workspace_default(),
        purpose,
        gate: &GatePlan::Full,
        worktree: &wt,
        worktree_is_isolated: true,
        write_capable: true,
        tmp: &tmp,
        home,
        host_paths: host,
        mcp_hosts: &[],
        mcp_ids: &[],
        model_base_url: None,
        extra_env: &[],
        provider_key: None,
        model_provider_id: None,
        envelope_args: &[],
        ligus_mcp_socket: None,
        egress_presets: &[],
        cli_home: cli_home.as_deref(),
        gateway: None,
        turn_home: if cli_home.is_none() { Some(&tmp) } else { None },
        grants,
        extra_home_read: &[],
        user_config: false,
    });
    let runtime_reasons = runtime_home_read(purpose, home, false);
    let toolchain = toolchain_allow(home, path_var, env, &|p| p.exists());
    let granted = |l: &[String], p: &Path| l.iter().filter_map(|g| expand_grant(g, home)).any(|x| x == p);
    let why_read = |p: &Path| -> String {
        if let Some((_, w)) = runtime_reasons.iter().find(|(x, _)| x == p) {
            return format!("runtime: {w}");
        }
        if let Some((_, w)) = toolchain.read.iter().find(|(x, _)| x == p) {
            return format!("toolchain: {w}");
        }
        if host.home_read_allow.iter().any(|x| x == p) {
            return "this device's LIGUS_SANDBOX_READ_ALLOW".into();
        }
        if granted(&grants.read_only, p) {
            return "signed grant (read-only)".into();
        }
        "toolchain".into()
    };
    let mut entries = Vec::new();
    entries.push(PolicyEntry { path: "<the turn's worktree>".into(), access: "read-write", why: "the turn's own checkout (.git and the protected config read-only)".into() });
    entries.push(PolicyEntry { path: "<the turn's scratch dir and home>".into(), access: "read-write", why: "TMPDIR and HOME for this turn; removed when it ends".into() });
    for w in plan.write_extra.iter().filter(|w| **w != tmp) {
        let why = if granted(&grants.read_write, w) { "signed grant (read-write)" } else { "this device's LIGUS_SANDBOX_WRITE_ALLOW, or the runtime's own state (LIGUS_CLI_HOME=shared)" };
        entries.push(PolicyEntry { path: w.display().to_string(), access: "read-write", why: why.into() });
    }
    for r in &plan.home_read {
        entries.push(PolicyEntry { path: r.display().to_string(), access: "read", why: why_read(r) });
    }
    if let Some(h) = &plan.home {
        entries.push(PolicyEntry { path: h.display().to_string(), access: "denied", why: "your home dir: everything not listed above".into() });
    }
    for d in &plan.deny_read {
        let why = if host.data_dirs.contains(d) {
            "Ligus's data (keys, settings, the event log)"
        } else if d.ends_with("Library/Keychains") && kind.is_some_and(|k| runtime_home_read(Purpose::Agent(k), home, false).iter().any(|(p, _)| p == d)) {
            "the login keychain: this CLI is signed in by a file in its turn home, so its turns run without it"
        } else if host.secret_files.contains(d) {
            "a Ligus secret file"
        } else {
            "credentials (never opened by a signed grant)"
        };
        entries.push(PolicyEntry { path: d.display().to_string(), access: "denied", why: why.into() });
    }
    let shell = if shell_granted {
        "on: an Owner granted this agent the shell, for every member's turns".to_string()
    } else if kind.is_some_and(|k| matches!(k, ModelProviderKind::Codex | ModelProviderKind::Aider | ModelProviderKind::Hermes)) {
        "the workspace Owner's turns only (the device owner's in the local workspace); this runtime can't run without one, so other members' turns are refused".to_string()
    } else {
        "the workspace Owner's turns only (the device owner's in the local workspace); other members' turns run without it".to_string()
    };
    let status = sandbox_status();
    let local_servers = local_servers_rule(status.kind, plan.local_servers);
    EffectivePolicy {
        runtime: kind.map(|k| format!("{k:?}")).unwrap_or_else(|| "commands and pre-flight tests".into()),
        tier: status.tier().into(),
        home: plan.home.as_ref().map(|h| h.display().to_string()),
        entries,
        shell,
        local_servers,
    }
}

/// For tests that need a real sandbox: `true` (skip) when this host has
/// none, after printing a `SKIPPED` line that the test harness doesn't
/// capture. With `LIGUS_REQUIRE_SANDBOX=1` (CI on a sandbox-capable runner)
/// a missing sandbox fails the test instead.
#[doc(hidden)]
pub fn skip_without_sandbox(test: &str) -> bool {
    if !refuses_writes() {
        return false;
    }
    let why = sandbox_status().summary;
    if std::env::var("LIGUS_REQUIRE_SANDBOX").is_ok_and(|v| v.trim() == "1") {
        panic!("{test}: LIGUS_REQUIRE_SANDBOX=1 but this host has no agent sandbox ({why})");
    }
    use std::io::Write;
    let _ = writeln!(std::io::stderr().lock(), "SKIPPED {test}: {why}");
    true
}

#[cfg(test)]
pub(crate) mod tests;
#[cfg(test)]
mod home_tests;
#[cfg(test)]
mod review2_tests;
#[cfg(all(test, unix))]
mod local_servers_tests;
