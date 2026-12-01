//! The `LinuxVm` turn executor (macOS): runs the agent's CLI in a per-turn
//! Linux microVM through `ligus-vmm`.
//!
//! `confine` turns the plan into a launch spec (shares, the guest's command,
//! env and plan) and returns `ligus-vmm run --launch <file>` as the turn's
//! command, in a session of its own: the turn engine's stop and timeout
//! kill it, and the VM goes with it. Everything else a turn spawns (a
//! stdio MCP server, `run_command`, a pre-flight test) keeps the Mac
//! sandbox, which `confine` hands it to.

use std::ffi::{OsStr, OsString};
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use ligus_core::ModelProviderKind;

use super::image::{self, Installed};
use super::mapping::{self, RealFs};
use super::spec::{self, GuestTurn, Launch};
use super::tools;
use crate::egress::EgressProxy;
use crate::executor::{plan_env, seatbelt, EnforcementPlan, ExecutorKind, Purpose, TurnExecutor};

/// How long the guest may take to connect its control channel.
pub const BOOT_TIMEOUT_MS: u64 = 15_000;

pub struct LinuxVm {
    kind: ModelProviderKind,
    vm_dir: PathBuf,
    vmm: PathBuf,
    image: Installed,
    settings: super::VmSettings,
}

impl LinuxVm {
    /// The executor for VM turns of `kind`, when the tier is ready.
    pub fn new(kind: ModelProviderKind) -> Result<Self, String> {
        let vm_dir = super::dir().ok_or("Ligus has no data dir for the Linux sandbox yet")?;
        let settings = super::load_settings_in(&vm_dir);
        match super::readiness_in(&vm_dir, &settings) {
            super::Readiness::Ready => {}
            r => return Err(super::agy_refusal(&r).replace("agy needs", "this agent needs")),
        }
        let vmm = super::vmm_path().ok_or("the ligus-vmm helper isn't installed next to Ligus")?;
        let image = image::installed_in(&vm_dir.join("image"))?;
        Ok(Self { kind, vm_dir, vmm, image, settings })
    }

    /// For tests and `ligus sandbox vm doctor`: an executor over explicit parts.
    pub fn with_parts(kind: ModelProviderKind, vm_dir: PathBuf, vmm: PathBuf, image: Installed, settings: super::VmSettings) -> Self {
        Self { kind, vm_dir, vmm, image, settings }
    }

    pub fn harness(&self) -> ModelProviderKind {
        self.kind
    }

    pub fn vm_dir(&self) -> &Path {
        &self.vm_dir
    }

    /// The launch spec for one program run (pure but for the share mapping's
    /// file-system reads).
    pub fn launch(&self, guest_program: String, args: &[OsString], cwd: &Path, plan: &EnforcementPlan, proxy: Option<&EgressProxy>) -> Result<Launch, String> {
        let shares = mapping::shares_for(&RealFs, plan)?;
        if !shares.iter().any(|s| cwd.starts_with(&s.guest)) {
            return Err(format!("the turn's folder {} isn't shared into the Linux sandbox", cwd.display()));
        }
        let toolchain_vars: Vec<String> = crate::executor::host_paths().toolchain_env.into_iter().map(|(k, _)| k).collect();
        let env = mapping::guest_env(&plan_env(plan, proxy), &toolchain_vars, plan.ligus_mcp_socket.is_some());
        let tools_dir = tools::dir_in(&self.vm_dir);
        let log_dir = self.vm_dir.join("logs");
        let _ = std::fs::create_dir_all(&log_dir);
        prune_logs(&log_dir, 8);
        let guest = GuestTurn {
            protocol: spec::PROTOCOL,
            program: guest_program,
            args: args.iter().map(|a| a.to_string_lossy().into_owned()).collect(),
            cwd: cwd.to_path_buf(),
            env,
            mounts: {
                // The harnesses' Linux builds, read-only, first.
                let mut m = vec![spec::Mount { tag: spec::TOOLS_TAG.into(), guest: spec::GUEST_TOOLS_DIR.into(), read_only: true }];
                m.extend(mapping::mounts(&shares));
                m
            },
            plan: mapping::guest_plan(plan),
            proxy_port: proxy.map(EgressProxy::port),
            proxy_token: String::new(),
            epoch_ms: 0,
            stdin: String::new(),
            tty_size: None,
            bare: false,
        };
        Ok(Launch {
            protocol: spec::PROTOCOL,
            kernel: self.image.kernel(),
            initrd: self.image.initrd(),
            rootfs: self.image.rootfs(),
            runtime_dir: self.image.runtime_dir(),
            tools_dir: tools_dir.is_dir().then_some(tools_dir),
            cpus: self.settings.cpus(),
            memory_mib: self.settings.memory_mib(),
            shares,
            egress_socket: proxy.and_then(|p| p.unix_socket().map(Path::to_path_buf)),
            mcp_socket: plan.ligus_mcp_socket.clone(),
            console_log: Some(log_dir.join(format!("console-{}.log", {
                let mut r = [0u8; 6];
                let _ = getrandom::fill(&mut r);
                image::to_hex(&r)
            }))),
            boot_timeout_ms: BOOT_TIMEOUT_MS,
            slots_dir: Some(self.vm_dir.join("slots")),
            max_concurrent: self.settings.max_concurrent(),
            guest,
        })
    }

    /// `ligus-vmm run --launch <file>` for `launch` (the file is written
    /// 0600 in `<data dir>/vm/run`, which no sandboxed process can reach, and
    /// deleted by `ligus-vmm` once read).
    pub fn vmm_command(&self, launch: &Launch, proxy: Option<&EgressProxy>) -> io::Result<Command> {
        let mut rnd = [0u8; 8];
        getrandom::fill(&mut rnd).map_err(|e| io::Error::other(e.to_string()))?;
        let dir = self.vm_dir.join("run");
        std::fs::create_dir_all(&dir)?;
        let file = dir.join(format!("launch-{}.json", image::to_hex(&rnd)));
        let bytes = serde_json::to_vec(launch).map_err(io::Error::other)?;
        crate::private_file::write_private_atomic(&file, &bytes)?;
        let mut c = ligus_core::process_util::command(&self.vmm);
        c.arg("run").arg("--launch").arg(&file).env_clear();
        for k in ["HOME", "TMPDIR", "USER", "LOGNAME"] {
            if let Some(v) = std::env::var_os(k) {
                c.env(k, v);
            }
        }
        if let Some(p) = proxy {
            c.env(spec::PROXY_TOKEN_ENV, p.token());
        }
        crate::executor::new_session(&mut c);
        Ok(c)
    }
}

/// Keep the newest `keep` console logs.
fn prune_logs(dir: &Path, keep: usize) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    let mut logs: Vec<(std::time::SystemTime, PathBuf)> = rd
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("console-"))
        .filter_map(|e| Some((e.metadata().ok()?.modified().ok()?, e.path())))
        .collect();
    logs.sort();
    let n = logs.len().saturating_sub(keep);
    for (_, p) in logs.into_iter().take(n) {
        let _ = std::fs::remove_file(p);
    }
}

impl TurnExecutor for LinuxVm {
    fn kind(&self) -> ExecutorKind {
        ExecutorKind::LinuxVm
    }

    fn confine(&self, program: &OsStr, args: &[OsString], cwd: &Path, plan: &EnforcementPlan, proxy: Option<&EgressProxy>) -> io::Result<Command> {
        // Only this agent's own CLI runs in the VM; the rest of the turn's
        // children keep the Mac sandbox (with the same plan).
        if plan.purpose != Purpose::Agent(self.kind) {
            return seatbelt::Seatbelt.confine(program, args, cwd, plan, proxy);
        }
        let refuse = |m: String| io::Error::new(io::ErrorKind::PermissionDenied, m);
        // A main checkout's `.git` is a directory the VM's worktree share
        // can't leave out, and nothing on the Mac could put back all of it:
        // a turn that edits files runs in a chat worktree (Ligus cuts one for
        // every writing CLI turn in a repository).
        if plan.worktree_writable && std::fs::symlink_metadata(plan.worktree.join(".git")).is_ok_and(|m| m.is_dir()) {
            return Err(refuse(format!(
                "the Linux sandbox runs agents that edit files in a chat worktree, and this turn would edit the main checkout {} (a chat worktree couldn't be made; check the repository, then retry)",
                plan.worktree.display()
            )));
        }
        let name = tools::cli_name(self.kind).ok_or_else(|| refuse(format!("{:?} can't run in the Linux sandbox", self.kind)))?;
        if tools::installed_in(&self.vm_dir, name).is_none() {
            let fix = if self.kind == ModelProviderKind::Antigravity { "run `ligus sandbox vm tools agy`".to_string() } else { format!("add one with `ligus sandbox vm tools add {name} --from <file>`") };
            return Err(refuse(format!("{name} has no Linux build in the Linux sandbox yet: {fix}")));
        }
        let launch = self.launch(tools::guest_program(name), args, cwd, plan, proxy).map_err(refuse)?;
        self.vmm_command(&launch, proxy)
    }
}
