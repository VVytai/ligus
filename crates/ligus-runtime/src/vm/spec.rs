//! What the Mac host hands `ligus-vmm` for one turn, and what `ligus-vmm`
//! hands the guest over vsock. Shared word for word with `ligus-vmm` (it
//! includes this file), so the two can't drift. Only `serde` and `std`.
//!
//! The guest's half ([`GuestTurn`]) is everything the guest needs to run the
//! existing Linux sandbox (bubblewrap + the helper's Landlock and seccomp)
//! around the agent: the paths are the Mac's own, mounted at the same
//! absolute paths in the guest.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Bumped on any change to these types or to the frame protocol. The guest
/// refuses a spec of another protocol.
pub const PROTOCOL: u32 = 1;

/// vsock ports. The guest connects to the host (CID 2) on each; the host
/// listens on exactly these and nothing else, and decides on its own what
/// each one reaches (nothing the guest sends names a host path).
pub const PORT_CONTROL: u32 = 7000;
/// Each connection is relayed to the turn's egress proxy (its unix socket).
pub const PORT_EGRESS: u32 = 7001;
/// Each connection is relayed to the turn's Ligus MCP socket.
pub const PORT_MCP: u32 = 7002;

/// The virtiofs tag of the read-only share that holds the guest's `ligus`
/// (Linux) binary, mounted at [`GUEST_RUNTIME_DIR`].
pub const RUNTIME_TAG: &str = "ligus-runtime";
pub const GUEST_RUNTIME_DIR: &str = "/opt/ligus";
/// The read-only share of the harnesses' Linux builds, at [`GUEST_TOOLS_DIR`].
pub const TOOLS_TAG: &str = "ligus-tools";
pub const GUEST_TOOLS_DIR: &str = "/opt/ligus-tools";
/// Where the guest listens for the turn's own connections to the egress
/// proxy and the Ligus MCP server (relayed over vsock to the host).
pub const GUEST_EGRESS_SOCK: &str = "/run/ligus/egress.sock";
pub const GUEST_MCP_SOCK: &str = "/run/ligus/mcp.sock";
/// The egress proxy token's variable (as the Linux sandbox helper reads it).
pub const PROXY_TOKEN_ENV: &str = "LIGUS_SANDBOX_PROXY_TOKEN";
/// The hidden argument that makes the guest's `ligus` binary the VM's init.
pub const GUEST_INIT_ARG: &str = "__ligus-vm-guest";
/// The uid and gid the agent appears as inside its sandbox. Outside it (in
/// the guest) the agent is uid 0 without capabilities, because the Mac's
/// file server shows every shared file as owned by uid 0; files it writes
/// land on the Mac owned by the user running `ligus-vmm`.
pub const SANDBOX_UID: u32 = 1000;

/// One `ligus-vmm run` (written by the host executor; read once and deleted).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Launch {
    pub protocol: u32,
    pub kernel: PathBuf,
    pub initrd: PathBuf,
    /// The read-only root file system (erofs).
    pub rootfs: PathBuf,
    /// Holds the guest's `ligus` (shared read-only as [`RUNTIME_TAG`]).
    pub runtime_dir: PathBuf,
    /// Holds the harnesses' Linux builds (shared read-only as [`TOOLS_TAG`]).
    pub tools_dir: Option<PathBuf>,
    pub cpus: u32,
    pub memory_mib: u64,
    pub shares: Vec<Share>,
    /// The host's egress proxy socket ([`PORT_EGRESS`] relays to it).
    pub egress_socket: Option<PathBuf>,
    /// The host's Ligus MCP socket ([`PORT_MCP`] relays to it).
    pub mcp_socket: Option<PathBuf>,
    /// The guest console is written here (diagnostics); else discarded.
    pub console_log: Option<PathBuf>,
    /// How long the guest may take to connect its control channel.
    pub boot_timeout_ms: u64,
    /// Lock files capping how many turn VMs run at once on this Mac: a VM
    /// waits for one of `max_concurrent` slots in this dir before booting.
    #[serde(default)]
    pub slots_dir: Option<PathBuf>,
    #[serde(default)]
    pub max_concurrent: u32,
    pub guest: GuestTurn,
}

/// A host directory shared into the guest at `guest` (the same path, for
/// every share the plan makes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Share {
    pub tag: String,
    pub host: PathBuf,
    pub guest: PathBuf,
    pub read_only: bool,
}

/// The guest's half: sent over the control channel, never written to disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct GuestTurn {
    pub protocol: u32,
    /// The guest-side program (a path in [`GUEST_TOOLS_DIR`] or the root).
    pub program: String,
    pub args: Vec<String>,
    pub cwd: PathBuf,
    /// The child's whole environment (the host's plan env with the proxy
    /// variables, `PATH` set for the guest).
    pub env: Vec<(String, String)>,
    /// Mounts: tag → guest path, in mount order (shallow first).
    pub mounts: Vec<Mount>,
    pub plan: GuestPlan,
    /// The port the helper presents the proxy on inside the turn's network
    /// namespace (`127.0.0.1:<port>`), when egress goes through the proxy.
    pub proxy_port: Option<u16>,
    /// Filled in by `ligus-vmm` from its environment; never in the file.
    #[serde(default)]
    pub proxy_token: String,
    /// The host's clock (ms since the epoch), set by `ligus-vmm` at boot.
    #[serde(default)]
    pub epoch_ms: u64,
    /// What the program's stdin is, mirroring `ligus-vmm`'s own: "pipe"
    /// (the default), "null" (`/dev/null`, as a turn's CLI gets) or "tty" (a
    /// terminal: the guest gives the program a pseudo-terminal, for an
    /// interactive sign-in). Set by `ligus-vmm`, never by the spec file.
    #[serde(default)]
    pub stdin: String,
    /// The terminal's (rows, columns) for "tty".
    #[serde(default)]
    pub tty_size: Option<(u16, u16)>,
    /// Run the program without the bubblewrap layer. Never set for a turn:
    /// only `ligus-vmm`'s own self-test (`ligus sandbox vm doctor`) uses it.
    #[serde(default)]
    pub bare: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mount {
    pub tag: String,
    pub guest: PathBuf,
    pub read_only: bool,
}

/// The parts of the host's `EnforcementPlan` the Linux sandbox reads
/// (`linux::bwrap_args` and `linux::helper_args`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct GuestPlan {
    pub worktree: PathBuf,
    pub worktree_writable: bool,
    pub read_only: Vec<PathBuf>,
    pub deny_read: Vec<PathBuf>,
    pub allow_read: Vec<PathBuf>,
    pub home: Option<PathBuf>,
    pub home_read: Vec<PathBuf>,
    pub write_extra: Vec<PathBuf>,
    pub tmp: PathBuf,
    /// "proxy", "closed" or "open".
    pub egress: String,
    /// Loopback ports the proxy allow-list names (a local model server).
    pub loop_ports: Vec<u16>,
    /// The turn has a Ligus MCP socket (reached at [`GUEST_MCP_SOCK`]).
    pub mcp: bool,
    pub local_servers: bool,
}
