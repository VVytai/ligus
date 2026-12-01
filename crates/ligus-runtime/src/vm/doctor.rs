//! The Linux sandbox's self-test (`ligus sandbox vm doctor`, the Settings
//! sheet's test boot): boots the VM twice with a scratch folder.
//!
//! 1. Bare: the guest runs a shell directly; proves the VM, the image and
//!    the control channel, and measures the boot time.
//! 2. Sandboxed: the guest runs a command under bubblewrap and the helper
//!    (Landlock, seccomp) exactly as a turn would, writes into the shared
//!    folder and opens a loopback listener in the turn's own network
//!    namespace (what agy's language server does).
//!
//! The result is kept in `status.json` (boot time or the failure).

use std::path::Path;
use std::time::Instant;

use super::spec::{self, GuestPlan, GuestTurn, Launch, Mount, Share};

/// What the self-test found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelfTest {
    /// Start of `ligus-vmm` → the guest starting the program.
    pub boot_ms: Option<u64>,
    /// The whole bare run (boot, run, power off).
    pub total_ms: u64,
    pub kernel: String,
    pub sandboxed: Result<(), String>,
}

fn run_vmm(vmm: &Path, launch: &Launch, scratch: &Path) -> Result<(String, String, i32, u64), String> {
    let file = scratch.join("launch.json");
    std::fs::write(&file, serde_json::to_vec(launch).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    let t = Instant::now();
    let out = std::process::Command::new(vmm)
        .arg("run")
        .arg("--launch")
        .arg(&file)
        .env("LIGUS_VMM_TIMING", "1")
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| format!("couldn't start {}: {e}", vmm.display()))?;
    let ms = t.elapsed().as_millis() as u64;
    Ok((String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned(), out.status.code().unwrap_or(-1), ms))
}

fn launch_for(image: &super::image::Installed, scratch: &Path, guest: GuestTurn) -> Launch {
    Launch {
        protocol: spec::PROTOCOL,
        kernel: image.kernel(),
        initrd: image.initrd(),
        rootfs: image.rootfs(),
        runtime_dir: image.runtime_dir(),
        tools_dir: None,
        cpus: 1,
        memory_mib: 512,
        shares: vec![Share { tag: "s0".into(), host: scratch.to_path_buf(), guest: scratch.to_path_buf(), read_only: false }],
        egress_socket: None,
        mcp_socket: None,
        console_log: Some(scratch.join("console.log")),
        boot_timeout_ms: 15_000,
        slots_dir: None,
        max_concurrent: 0,
        guest,
    }
}

/// Run the self-test with the installed image and `vmm`.
pub fn run(vm_dir: &Path, vmm: &Path) -> Result<SelfTest, String> {
    let image = super::image::installed_in(&vm_dir.join("image"))?;
    let scratch = crate::executor::canonical(&std::env::temp_dir()).join(format!("ligus-vm-selftest-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&scratch);
    std::fs::create_dir_all(scratch.join("work")).map_err(|e| e.to_string())?;
    std::fs::create_dir_all(scratch.join("tmp")).map_err(|e| e.to_string())?;
    let result = (|| {
        let mount = vec![Mount { tag: "s0".into(), guest: scratch.clone(), read_only: false }];
        let bare = GuestTurn {
            protocol: spec::PROTOCOL,
            program: "/bin/sh".into(),
            args: vec!["-c".into(), "echo ligus-vm-ok; uname -r".into()],
            cwd: scratch.clone(),
            env: vec![("PATH".into(), super::mapping::GUEST_PATH.into())],
            mounts: mount.clone(),
            plan: GuestPlan { egress: "closed".into(), ..Default::default() },
            bare: true,
            ..Default::default()
        };
        let (out, err, code, total_ms) = run_vmm(vmm, &launch_for(&image, &scratch, bare), &scratch)?;
        if code != 0 || !out.contains("ligus-vm-ok") {
            let console = std::fs::read_to_string(scratch.join("console.log")).unwrap_or_default();
            let tail: Vec<&str> = console.lines().rev().take(8).collect::<Vec<_>>().into_iter().rev().collect();
            return Err(format!("the VM didn't run (exit {code}): {}{}", err.trim(), if tail.is_empty() { String::new() } else { format!("; console: {}", tail.join(" | ")) }));
        }
        let kernel = out.lines().nth(1).unwrap_or("").trim().to_string();
        let boot_ms = err.lines().find_map(|l| l.strip_prefix("ligus-vmm: ready after ")?.strip_suffix(" ms")?.parse().ok());
        let work = scratch.join("work");
        let probe = format!(
            "touch {w}/written && python3 -c 'import socket; s=socket.socket(); s.bind((\"127.0.0.1\", 0)); s.listen(); print(\"listen-ok\")' && echo sandbox-ok",
            w = work.display()
        );
        let sandboxed = GuestTurn {
            protocol: spec::PROTOCOL,
            program: "/bin/sh".into(),
            args: vec!["-c".into(), probe],
            cwd: work.clone(),
            env: vec![("PATH".into(), super::mapping::GUEST_PATH.into()), ("HOME".into(), scratch.join("tmp").display().to_string())],
            mounts: mount,
            plan: GuestPlan {
                worktree: work.clone(),
                worktree_writable: true,
                tmp: scratch.join("tmp"),
                write_extra: vec![scratch.join("tmp")],
                egress: "closed".into(),
                local_servers: true,
                ..Default::default()
            },
            ..Default::default()
        };
        let (out, err, code, _) = run_vmm(vmm, &launch_for(&image, &scratch, sandboxed), &scratch)?;
        let ok = code == 0 && out.contains("listen-ok") && out.contains("sandbox-ok") && work.join("written").is_file();
        let sandboxed = if ok { Ok(()) } else { Err(format!("the sandboxed test failed (exit {code}): {} {}", out.trim(), err.trim())) };
        Ok(SelfTest { boot_ms, total_ms, kernel, sandboxed })
    })();
    let _ = std::fs::remove_dir_all(&scratch);
    let mut st = super::load_status_in(vm_dir);
    match &result {
        Ok(t) if t.sandboxed.is_ok() => {
            st.last_boot_ms = t.boot_ms.or(Some(t.total_ms));
            st.last_failure = None;
        }
        Ok(t) => st.last_failure = t.sandboxed.clone().err(),
        Err(e) => st.last_failure = Some(e.clone()),
    }
    super::save_status_in(vm_dir, &st);
    result
}
