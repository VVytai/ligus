//! Settings → Sandbox → "Run agents in a Linux sandbox on this Mac": the
//! desktop's side of `ligus_runtime::vm` (the same files and checks as
//! `ligus sandbox vm`). Device-local: nothing here is signed or synced.
//!
//! - `linux_sandbox_status`: on or off, ready or why not, the last boot time,
//!   agy's Linux build and VM sign-in, and each agent's "run in".
//! - `linux_sandbox_enable`: download and verify the image, install agy's
//!   Linux build, turn it on and run the self-test, with progress events
//!   (`linux-sandbox://progress`).
//! - `linux_sandbox_disable`, `linux_sandbox_set_run_in`,
//!   `linux_sandbox_set_resources`.
//! - The agy sign-in sheet: `linux_sandbox_signin_start` runs agy in the VM
//!   behind a pseudo-terminal and streams it (`linux-sandbox://signin`);
//!   `linux_sandbox_signin_input` types the code the person pastes;
//!   `linux_sandbox_signin_cancel` stops it.

use std::collections::BTreeMap;

use ligus_runtime::vm::{self, Readiness, RunIn};
use serde::Serialize;
use tauri::{AppHandle, Emitter};
#[cfg(target_os = "macos")]
use tauri::Manager;

use crate::AppState;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct LinuxSandboxDto {
    /// This Mac can run it (macOS 13+, Apple silicon). False elsewhere: the
    /// Settings row is hidden.
    pub supported: bool,
    pub unsupported_reason: Option<String>,
    pub enabled: bool,
    pub ready: bool,
    /// `ready`, `off` or `broken`.
    pub state: String,
    /// Why it's broken, with the fix, when it is.
    pub problem: Option<String>,
    pub last_boot_ms: Option<u64>,
    pub agy_installed: bool,
    pub agy_signed_in: bool,
    pub cpus: u32,
    pub memory_mib: u64,
    /// Agent id → `linux` or `linux-only` (absent: the Mac sandbox).
    pub run_in: BTreeMap<String, String>,
    /// About how much `enable` downloads (MB), for the sheet.
    pub download_mb: u32,
}

pub(crate) fn status_dto() -> LinuxSandboxDto {
    let supported = vm::platform_supported();
    let d = vm::dir();
    let s = d.as_deref().map(vm::load_settings_in).unwrap_or_default();
    let r = d.as_deref().map(|d| vm::readiness_in(d, &s)).unwrap_or(Readiness::Off);
    let st = d.as_deref().map(vm::load_status_in).unwrap_or_default();
    let (state, problem) = match &r {
        Readiness::Ready => ("ready", None),
        Readiness::Off | Readiness::Unsupported(_) => ("off", None),
        Readiness::Broken(why) => ("broken", Some(why.clone())),
    };
    LinuxSandboxDto {
        supported: supported.is_ok(),
        unsupported_reason: supported.err(),
        enabled: s.enabled,
        ready: r == Readiness::Ready,
        state: state.into(),
        problem: problem.or_else(|| st.last_failure.clone().filter(|_| s.enabled)),
        last_boot_ms: st.last_boot_ms,
        agy_installed: d.as_deref().is_some_and(|d| vm::tools::installed_in(d, "agy").is_some()),
        agy_signed_in: vm::signin::agy_signed_in(),
        cpus: s.cpus(),
        memory_mib: s.memory_mib(),
        run_in: s.agents.iter().map(|(k, v)| (k.clone(), v.as_str().to_string())).collect(),
        download_mb: 240,
    }
}

#[tauri::command]
pub(crate) async fn linux_sandbox_status(ligus_app: AppHandle) -> Result<LinuxSandboxDto, String> {
    crate::off_main(ligus_app, |_| Ok(status_dto())).await
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct Progress {
    /// `image`, `agy`, `verify`, `boot`.
    stage: &'static str,
    done: u64,
    total: u64,
}

fn emit_progress(app: &AppHandle, stage: &'static str, done: u64, total: u64) {
    let _ = app.emit("linux-sandbox://progress", Progress { stage, done, total });
}

/// Turn it on: the image (downloaded and verified unless this version's is
/// already installed), agy's Linux build, then the self-test.
#[tauri::command]
pub(crate) async fn linux_sandbox_enable(ligus_app: AppHandle) -> Result<LinuxSandboxDto, String> {
    vm::platform_supported()?;
    let d = vm::dir().ok_or("no data dir")?;
    let image_dir = d.join("image");
    let current = vm::image::installed_in(&image_dir).is_ok_and(|i| i.manifest.ligus_version == env!("CARGO_PKG_VERSION"));
    if !current {
        let app = ligus_app.clone();
        let p = move |done: u64, total: u64| emit_progress(&app, "image", done, total);
        vm::image::download(&vm::image::default_base_url(), &image_dir, &p).await?;
    }
    if vm::tools::installed_in(&d, "agy").is_none() {
        let app = ligus_app.clone();
        let p = move |done: u64, total: u64| emit_progress(&app, "agy", done, total);
        vm::tools::install_agy(&d, &p).await?;
    }
    let mut s = vm::load_settings_in(&d);
    s.enabled = true;
    vm::save_settings_in(&d, &s).map_err(|e| e.to_string())?;
    emit_progress(&ligus_app, "boot", 0, 1);
    let vmm = vm::vmm_path().ok_or("the ligus-vmm helper isn't installed next to Ligus (reinstall Ligus)")?;
    let dd = d.clone();
    let test = tokio::task::spawn_blocking(move || vm::doctor::run(&dd, &vmm)).await.map_err(|e| e.to_string())?;
    match test {
        Ok(t) => t.sandboxed?,
        Err(e) => return Err(e),
    }
    emit_progress(&ligus_app, "boot", 1, 1);
    Ok(status_dto())
}

#[tauri::command]
pub(crate) fn linux_sandbox_disable(purge: Option<bool>) -> Result<LinuxSandboxDto, String> {
    let d = vm::dir().ok_or("no data dir")?;
    let mut s = vm::load_settings_in(&d);
    s.enabled = false;
    vm::save_settings_in(&d, &s).map_err(|e| e.to_string())?;
    if purge.unwrap_or(false) {
        for sub in ["image", "tools", "state", "logs"] {
            let _ = std::fs::remove_dir_all(d.join(sub));
        }
        let _ = std::fs::remove_file(d.join("status.json"));
    }
    Ok(status_dto())
}

/// Where one agent runs on this Mac: `mac`, `linux` or `linux-only`.
#[tauri::command]
pub(crate) fn linux_sandbox_set_run_in(agent_id: String, run_in: String) -> Result<LinuxSandboxDto, String> {
    let r = RunIn::parse(&run_in).ok_or("run in: mac, linux or linux-only")?;
    let id = uuid::Uuid::parse_str(agent_id.trim()).map_err(|e| e.to_string())?.to_string();
    let d = vm::dir().ok_or("no data dir")?;
    let mut s = vm::load_settings_in(&d);
    if r == RunIn::Mac {
        s.agents.remove(&id);
    } else {
        s.agents.insert(id, r);
    }
    vm::save_settings_in(&d, &s).map_err(|e| e.to_string())?;
    Ok(status_dto())
}

#[tauri::command]
pub(crate) fn linux_sandbox_set_resources(cpus: Option<u32>, memory_mib: Option<u64>) -> Result<LinuxSandboxDto, String> {
    let d = vm::dir().ok_or("no data dir")?;
    let mut s = vm::load_settings_in(&d);
    if let Some(c) = cpus {
        s.cpus = Some(c);
    }
    if let Some(m) = memory_mib {
        s.memory_mib = Some(m);
    }
    vm::save_settings_in(&d, &s).map_err(|e| e.to_string())?;
    Ok(status_dto())
}

/// The running sign-in, if any.
#[derive(Default)]
pub(crate) struct SigninSlot(pub std::sync::Mutex<Option<SigninRun>>);

#[cfg(target_os = "macos")]
pub(crate) type SigninRun = vm::signin::SigninHandle;
#[cfg(not(target_os = "macos"))]
pub(crate) type SigninRun = ();

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct SigninEvent {
    /// `output` or `done`.
    kind: &'static str,
    text: String,
    ok: bool,
}

#[tauri::command]
pub(crate) fn linux_sandbox_signin_start(ligus_app: AppHandle) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        let slot = ligus_app.state::<SigninSlot>();
        if let Some(old) = slot.0.lock().unwrap().take() {
            old.cancel();
        }
        let (a1, a2) = (ligus_app.clone(), ligus_app.clone());
        let h = vm::signin::start_agy_pty(
            move |text| {
                let _ = a1.emit("linux-sandbox://signin", SigninEvent { kind: "output", text, ok: false });
            },
            move |ok, text| {
                let _ = a2.emit("linux-sandbox://signin", SigninEvent { kind: "done", text, ok });
                a2.state::<SigninSlot>().0.lock().unwrap().take();
            },
        )?;
        *slot.0.lock().unwrap() = Some(h);
        Ok(())
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = ligus_app;
        Err("the Linux sandbox sign-in runs on a Mac".into())
    }
}

/// Type the code the person pasted (a newline is added).
#[tauri::command]
pub(crate) fn linux_sandbox_signin_input(ligus_app: AppHandle, text: String) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        let slot = ligus_app.state::<SigninSlot>();
        let g = slot.0.lock().unwrap();
        let h = g.as_ref().ok_or("the sign-in isn't running")?;
        h.send(&format!("{}\r", text.trim()))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (ligus_app, text);
        Err("the Linux sandbox sign-in runs on a Mac".into())
    }
}

#[tauri::command]
pub(crate) fn linux_sandbox_signin_cancel(ligus_app: AppHandle) {
    #[cfg(target_os = "macos")]
    if let Some(h) = ligus_app.state::<SigninSlot>().0.lock().unwrap().take() {
        h.cancel();
    }
    #[cfg(not(target_os = "macos"))]
    let _ = ligus_app;
}

/// The checklist's line when agy is placed on this Mac and can't run yet:
/// `(detail, action label)`, or nothing.
pub(crate) fn checklist_need(state: &AppState) -> Option<(String, String)> {
    vm::platform_supported().ok()?;
    let ws = state.active_workspace_id();
    let here = {
        let svc = state.service.lock().unwrap();
        let me = svc.author().id.clone();
        let device = svc.device_id().to_string();
        let config = svc.load_in(ws, ligus_core::workspace_config_session_id(ws)).ok().flatten()?;
        config.workspace_agents.iter().any(|a| {
            let on_this_mac = a.host_id == device || (a.host_id.is_empty() && a.owner_actor_id == me);
            on_this_mac && state.resolve_runtime(&a.runtime_id).provider == ligus_core::ModelProviderKind::Antigravity
        })
    };
    if !here {
        return None;
    }
    let st = status_dto();
    if !st.ready {
        return Some(("agy needs the Linux sandbox on this Mac".into(), if st.state == "broken" { "Fix".into() } else { "Turn on".into() }));
    }
    (!st.agy_signed_in).then(|| ("agy isn't signed in inside the Linux sandbox yet".into(), "Sign in".into()))
}
