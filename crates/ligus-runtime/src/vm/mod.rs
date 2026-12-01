//! The Linux sandbox on a Mac: agent turns in a per-turn Linux microVM on
//! Apple's Virtualization.framework, through the signed `ligus-vmm` helper.
//!
//! Why: agy runs a language server on `127.0.0.1:0`, and Seatbelt can't keep
//! a listener loopback-only, so the Mac sandbox holds local servers and agy
//! can't run there. In the VM the turn runs under the existing Linux sandbox
//! (bubblewrap, Landlock, seccomp) inside a VM that has **no network
//! device**: listeners live on the loopback of the turn's own network
//! namespace, egress goes to the Mac's per-turn proxy over vsock, and files
//! are virtiofs shares of exactly the plan's paths (read-only ones enforced
//! by the Mac's file server, so not even guest root can write them).
//!
//! Device-local: whether it's on, and which agents run there, is this Mac's
//! setting (`<data dir>/vm/settings.json`), like a code-dir binding. agy runs
//! there whenever it's on (and is refused with a "turn it on" message when
//! it isn't); other harnesses opt in per agent.
//!
//! Layout under `<data dir>/vm/`:
//! - `settings.json` — on/off, per-agent "run in", CPU and memory;
//! - `image/` — the verified guest image (kernel, initramfs, root, the guest
//!   `ligus`), see [`image`];
//! - `tools/` — the harnesses' Linux builds (`tools/bin/<cli>`), see [`tools`];
//! - `state/<harness>/` — a harness's sign-in for VM turns only, see [`state`];
//! - `status.json` — the last boot time and failure (for `doctor`);
//! - `slots/` — lock files capping concurrent VMs.

pub mod doctor;
pub mod frame;
pub mod image;
pub mod integrity;
pub mod mapping;
pub mod signin;
pub mod spec;
pub mod state;
pub mod tools;

#[cfg(target_os = "linux")]
pub mod guest;
#[cfg(target_os = "macos")]
pub mod host;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{OnceLock, RwLock};

use ligus_core::ModelProviderKind;
use serde::{Deserialize, Serialize};

/// The default memory cap per turn VM (agy's language server is the big
/// user); returned to macOS when the VM exits.
pub const DEFAULT_MEMORY_MIB: u64 = 2048;
pub const DEFAULT_CPUS: u32 = 2;
/// At most this many turn VMs run at once on this Mac (more wait).
pub const DEFAULT_MAX_CONCURRENT: u32 = 2;
/// The minimum macOS major version for the tier.
pub const MIN_MACOS: u32 = 13;

fn data_slot() -> &'static RwLock<Option<PathBuf>> {
    static D: OnceLock<RwLock<Option<PathBuf>>> = OnceLock::new();
    D.get_or_init(|| RwLock::new(None))
}

/// Where this host keeps its VM files (called by `executor::configure_host`).
pub fn set_data_dir(data_dir: &Path) {
    *data_slot().write().unwrap_or_else(|e| e.into_inner()) = Some(data_dir.join("vm"));
}

/// `<data dir>/vm`, once the host has configured its data dir.
pub fn dir() -> Option<PathBuf> {
    data_slot().read().unwrap_or_else(|e| e.into_inner()).clone()
}

/// Where an agent runs on this Mac.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum RunIn {
    /// The Mac sandbox (Seatbelt). The default for every harness but agy.
    #[default]
    Mac,
    /// The Linux sandbox; the Mac sandbox when it can't start (with a note).
    Linux,
    /// The Linux sandbox or nothing: refused when it can't start.
    LinuxOnly,
}

impl RunIn {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim() {
            "mac" => Some(Self::Mac),
            "linux" => Some(Self::Linux),
            "linux-only" => Some(Self::LinuxOnly),
            _ => None,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Mac => "mac",
            Self::Linux => "linux",
            Self::LinuxOnly => "linux-only",
        }
    }
}

/// `<data dir>/vm/settings.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct VmSettings {
    #[serde(default)]
    pub enabled: bool,
    /// Agent id → where it runs (absent = the harness default).
    #[serde(default)]
    pub agents: BTreeMap<String, RunIn>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpus: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_mib: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_concurrent: Option<u32>,
}

impl VmSettings {
    pub fn cpus(&self) -> u32 {
        self.cpus.unwrap_or(DEFAULT_CPUS).clamp(1, 8)
    }
    pub fn memory_mib(&self) -> u64 {
        self.memory_mib.unwrap_or(DEFAULT_MEMORY_MIB).clamp(512, 16 * 1024)
    }
    pub fn max_concurrent(&self) -> u32 {
        self.max_concurrent.unwrap_or(DEFAULT_MAX_CONCURRENT).clamp(1, 16)
    }
    /// Where `agent` (of harness `kind`) runs, before readiness.
    pub fn run_in(&self, kind: ModelProviderKind, agent: Option<&str>) -> RunIn {
        if kind == ModelProviderKind::Antigravity {
            return RunIn::LinuxOnly;
        }
        agent.and_then(|a| self.agents.get(a).copied()).unwrap_or_default()
    }
}

pub fn load_settings_in(vm_dir: &Path) -> VmSettings {
    std::fs::read(vm_dir.join("settings.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

pub fn save_settings_in(vm_dir: &Path, s: &VmSettings) -> std::io::Result<()> {
    std::fs::create_dir_all(vm_dir)?;
    let bytes = serde_json::to_vec_pretty(s).map_err(std::io::Error::other)?;
    crate::private_file::write_private_atomic(&vm_dir.join("settings.json"), &bytes)
}

pub fn load_settings() -> VmSettings {
    dir().map(|d| load_settings_in(&d)).unwrap_or_default()
}

/// Whether this machine can run the tier at all: macOS 13+ on Apple
/// silicon. `Err` says why not, in one line.
pub fn platform_supported() -> Result<(), String> {
    if !cfg!(target_os = "macos") {
        return Err("the Linux sandbox VM is for Macs (Linux hosts already run agents under bubblewrap)".into());
    }
    if !cfg!(target_arch = "aarch64") {
        return Err("the Linux sandbox needs a Mac with Apple silicon (Intel Macs keep the Mac sandbox)".into());
    }
    match macos_major() {
        Some(v) if v >= MIN_MACOS => Ok(()),
        Some(v) => Err(format!("the Linux sandbox needs macOS {MIN_MACOS} or later (this Mac runs macOS {v})")),
        None => Ok(()),
    }
}

#[cfg(target_os = "macos")]
fn macos_major() -> Option<u32> {
    let mut buf = [0u8; 64];
    let mut len = buf.len();
    let name = c"kern.osproductversion";
    let r = unsafe { libc::sysctlbyname(name.as_ptr(), buf.as_mut_ptr().cast(), &mut len, std::ptr::null_mut(), 0) };
    if r != 0 {
        return None;
    }
    let s = std::str::from_utf8(&buf[..len.saturating_sub(1)]).ok()?;
    s.split('.').next()?.trim().parse().ok()
}

#[cfg(not(target_os = "macos"))]
fn macos_major() -> Option<u32> {
    None
}

/// The tier's state on this Mac.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Readiness {
    /// On, installed and verified: turns can run.
    Ready,
    /// Off in Settings (or never turned on).
    Off,
    /// This Mac can't run it.
    Unsupported(String),
    /// On, but something is missing or broken (one line, with the fix).
    Broken(String),
}

/// The `ligus-vmm` helper: `LIGUS_VMM`, else the one next to this executable
/// (or one level up, as in `Ligus.app/Contents/MacOS`), else the one the
/// verified image carries.
pub fn vmm_path() -> Option<PathBuf> {
    if let Some(p) = ligus_core::names::var("LIGUS_VMM").ok().map(|s| PathBuf::from(s.trim())).filter(|p| p.is_file()) {
        return Some(p);
    }
    let me = std::env::current_exe().ok()?;
    let found = [me.parent(), me.parent().and_then(Path::parent)].into_iter().flatten().map(|d| d.join("ligus-vmm")).find(|p| p.is_file());
    // A test harness: the binary cargo built for the run, a few levels up.
    let found = found.or_else(|| crate::executor::cli_home::in_test_binary().then(|| me.ancestors().skip(1).take(5).map(|d| d.join("ligus-vmm")).find(|p| p.is_file())).flatten());
    // Else the verified image's own (a CLI from install.sh or Homebrew).
    found.or_else(|| dir().and_then(|d| image::installed_in(&d.join("image")).ok()).map(|i| i.vmm()).filter(|p| p.is_file()))
}

pub fn readiness() -> Readiness {
    let Some(d) = dir() else { return Readiness::Off };
    readiness_in(&d, &load_settings_in(&d))
}

pub fn readiness_in(vm_dir: &Path, s: &VmSettings) -> Readiness {
    if let Err(e) = platform_supported() {
        return Readiness::Unsupported(e);
    }
    if !s.enabled {
        return Readiness::Off;
    }
    if let Err(e) = image::installed_in(&vm_dir.join("image")) {
        return Readiness::Broken(format!("{e} (run `ligus sandbox vm update`)"));
    }
    match vmm_path() {
        Some(_) => Readiness::Ready,
        None => Readiness::Broken("the ligus-vmm helper is missing (run `ligus sandbox vm update`)".into()),
    }
}

/// The last boot and failure, for `doctor` and the Settings row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct VmStatus {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_boot_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_failure: Option<String>,
}

pub fn load_status_in(vm_dir: &Path) -> VmStatus {
    std::fs::read(vm_dir.join("status.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

pub fn save_status_in(vm_dir: &Path, s: &VmStatus) {
    if let Ok(b) = serde_json::to_vec_pretty(s) {
        let _ = std::fs::create_dir_all(vm_dir);
        let _ = crate::private_file::write_private_atomic(&vm_dir.join("status.json"), &b);
    }
}

/// The one-line refusal for agy on a Mac without a working Linux sandbox.
pub fn agy_refusal(r: &Readiness) -> String {
    match r {
        Readiness::Off => "agy needs the Linux sandbox on this Mac: turn it on in Settings → Sandbox (or run `ligus sandbox vm enable`).".into(),
        Readiness::Unsupported(why) => format!("agy can't run on this Mac: {why}. Run agy agents on a Linux host instead."),
        Readiness::Broken(why) => format!("agy needs the Linux sandbox on this Mac; it couldn't start: {why}"),
        Readiness::Ready => String::new(),
    }
}

/// The executor choice for one turn on this host.
pub enum Choice {
    /// The host's default executor (Seatbelt on a Mac).
    Default,
    /// The Linux sandbox VM.
    LinuxVm,
    /// The default executor, because the Linux sandbox couldn't start (one
    /// quiet line for the turn's status).
    Fallback(String),
    /// Refused (one line saying why and how to fix it).
    Refuse(String),
}

/// Where a turn of harness `kind` for `agent` runs on this host. Pure given
/// the platform, settings and readiness ([`choose_with`]).
pub fn choose(kind: ModelProviderKind, agent: Option<&str>) -> Choice {
    if !cfg!(target_os = "macos") {
        return Choice::Default;
    }
    let Some(d) = dir() else {
        return if kind == ModelProviderKind::Antigravity { Choice::Refuse(agy_refusal(&Readiness::Off)) } else { Choice::Default };
    };
    let s = load_settings_in(&d);
    choose_with(kind, agent, &s, &readiness_in(&d, &s))
}

pub fn choose_with(kind: ModelProviderKind, agent: Option<&str>, s: &VmSettings, r: &Readiness) -> Choice {
    if !kind.is_cli_agent() {
        return Choice::Default;
    }
    match (s.run_in(kind, agent), r) {
        (RunIn::Mac, _) => Choice::Default,
        (_, Readiness::Ready) => Choice::LinuxVm,
        (RunIn::LinuxOnly, r) if kind == ModelProviderKind::Antigravity => Choice::Refuse(agy_refusal(r)),
        (RunIn::LinuxOnly, Readiness::Off) => Choice::Refuse("this agent is set to run only in the Linux sandbox, which is off on this Mac (Settings → Sandbox, or `ligus sandbox vm enable`).".into()),
        (RunIn::LinuxOnly, Readiness::Unsupported(why) | Readiness::Broken(why)) => Choice::Refuse(format!("this agent runs only in the Linux sandbox, which couldn't start: {why}")),
        (RunIn::Linux, Readiness::Off) => Choice::Fallback("ran in the Mac sandbox: the Linux sandbox is off".into()),
        (RunIn::Linux, Readiness::Unsupported(why) | Readiness::Broken(why)) => Choice::Fallback(format!("ran in the Mac sandbox: the Linux sandbox didn't start ({why})")),
    }
}

/// The executor for a turn of `kind` for `agent` on this host, or why the
/// turn is refused. The second value is the fallback note, if any.
pub fn executor_for(kind: ModelProviderKind, agent: Option<&str>) -> Result<(std::sync::Arc<dyn crate::executor::TurnExecutor>, Option<String>), String> {
    match choose(kind, agent) {
        Choice::Default => Ok((crate::executor::default_executor(), None)),
        Choice::Fallback(note) => {
            tracing::info!(target: "sandbox", "{note}");
            Ok((crate::executor::default_executor(), Some(note)))
        }
        Choice::Refuse(why) => Err(why),
        Choice::LinuxVm => linux_vm_executor(kind).map(|e| (e, None)),
    }
}

#[cfg(target_os = "macos")]
fn linux_vm_executor(kind: ModelProviderKind) -> Result<std::sync::Arc<dyn crate::executor::TurnExecutor>, String> {
    host::LinuxVm::new(kind).map(|e| std::sync::Arc::new(e) as std::sync::Arc<dyn crate::executor::TurnExecutor>)
}

#[cfg(not(target_os = "macos"))]
fn linux_vm_executor(_kind: ModelProviderKind) -> Result<std::sync::Arc<dyn crate::executor::TurnExecutor>, String> {
    Err("the Linux sandbox VM runs only on a Mac".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ModelProviderKind as K;

    fn on() -> VmSettings {
        VmSettings { enabled: true, ..Default::default() }
    }

    #[test]
    fn agy_always_needs_the_vm_and_never_falls_back() {
        assert!(matches!(choose_with(K::Antigravity, None, &on(), &Readiness::Ready), Choice::LinuxVm));
        for r in [Readiness::Off, Readiness::Broken("x".into()), Readiness::Unsupported("y".into())] {
            match choose_with(K::Antigravity, Some("a1"), &on(), &r) {
                Choice::Refuse(m) => assert!(m.contains("agy"), "{m}"),
                _ => panic!("agy must never run outside the Linux sandbox on a Mac ({r:?})"),
            }
        }
        // An agent setting can't move agy back to the Mac sandbox.
        let mut s = on();
        s.agents.insert("a1".into(), RunIn::Mac);
        assert!(matches!(choose_with(K::Antigravity, Some("a1"), &s, &Readiness::Off), Choice::Refuse(_)));
    }

    #[test]
    fn other_harnesses_opt_in_and_fall_back_quietly() {
        assert!(matches!(choose_with(K::ClaudeCode, Some("a1"), &on(), &Readiness::Ready), Choice::Default), "off by default");
        let mut s = on();
        s.agents.insert("a1".into(), RunIn::Linux);
        s.agents.insert("a2".into(), RunIn::LinuxOnly);
        assert!(matches!(choose_with(K::ClaudeCode, Some("a1"), &s, &Readiness::Ready), Choice::LinuxVm));
        assert!(matches!(choose_with(K::ClaudeCode, Some("a1"), &s, &Readiness::Broken("boot".into())), Choice::Fallback(n) if n.contains("Mac sandbox")));
        assert!(matches!(choose_with(K::Codex, Some("a2"), &s, &Readiness::Broken("boot".into())), Choice::Refuse(_)));
        assert!(matches!(choose_with(K::Codex, Some("a2"), &s, &Readiness::Ready), Choice::LinuxVm));
        // HTTP models spawn no CLI: never the VM.
        assert!(matches!(choose_with(K::Anthropic, Some("a1"), &s, &Readiness::Ready), Choice::Default));
    }

    #[test]
    fn settings_round_trip_and_clamp() {
        let d = std::env::temp_dir().join(format!("ligus-vm-settings-{}", std::process::id()));
        let mut s = on();
        s.agents.insert("x".into(), RunIn::LinuxOnly);
        s.memory_mib = Some(1);
        save_settings_in(&d, &s).unwrap();
        let back = load_settings_in(&d);
        assert_eq!(back, s);
        assert_eq!(back.memory_mib(), 512);
        assert_eq!(serde_json::to_value(&back).unwrap()["agents"]["x"], "linux-only");
        let _ = std::fs::remove_dir_all(&d);
    }
}
