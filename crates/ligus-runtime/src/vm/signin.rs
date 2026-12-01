//! The one-time "Sign in to agy in the Linux sandbox" step.
//!
//! Runs agy in the VM, under the same sandbox as a turn, with egress only to
//! agy's model and Google sign-in hosts. agy prints a sign-in URL and waits
//! for the code: the person opens the URL in their own browser and pastes
//! the code back (the CLI's terminal, or the desktop's sign-in sheet).
//! Ligus never sees the code or the token beyond relaying the terminal: the
//! resulting sign-in files land in the turn home and are kept in agy's
//! VM-only state dir (`vm::state`) when the process exits.

use ligus_core::ModelProviderKind;

use crate::executor::{self, HostKind, Prepared, Purpose, SpawnSpec, TurnPolicy};

/// The prompt agy answers once it's signed in (proves the sign-in works).
pub const CHECK_PROMPT: &str = "Reply with the single word OK.";

/// The confined `agy` command for the sign-in (stdio still unset; hold the
/// guard until it exits, so the sign-in is kept).
pub fn agy_command() -> Result<Prepared, String> {
    let kind = ModelProviderKind::Antigravity;
    let (exec, _) = super::executor_for(kind, None)?;
    if exec.kind() != executor::ExecutorKind::LinuxVm {
        return Err("the Linux sandbox isn't ready on this Mac".into());
    }
    let args: Vec<String> = vec!["--print".into(), CHECK_PROMPT.into()];
    let policy = TurnPolicy::outside_turn(HostKind::Desktop);
    executor::with_turn_sync(policy, || executor::prepare_with(&*exec, SpawnSpec::new(Purpose::Agent(kind), "agy", args)))
        .map_err(|e| e.to_string())
}

/// Forget the VM sign-in.
pub fn forget_agy() -> Result<(), String> {
    let d = super::dir().ok_or("no data dir")?;
    super::state::forget(&super::state::home_in(&d, ModelProviderKind::Antigravity));
    Ok(())
}

const MARK: &str = ".ligus-signed-in";

/// Record that the sign-in finished (agy exited 0 after answering).
pub fn mark_agy_signed_in() {
    if let Some(d) = super::dir() {
        let h = super::state::home_in(&d, ModelProviderKind::Antigravity);
        let _ = std::fs::create_dir_all(&h);
        let _ = std::fs::write(h.join(MARK), b"");
    }
}

/// Whether agy has a VM sign-in kept.
pub fn agy_signed_in() -> bool {
    super::dir().is_some_and(|d| super::state::home_in(&d, ModelProviderKind::Antigravity).join(MARK).is_file())
}

/// The sign-in run behind a pseudo-terminal on the Mac (the desktop's
/// sign-in sheet): agy sees a terminal in the VM, its output comes back
/// through `on_output`, and [`SigninHandle::send`] types into it.
#[cfg(target_os = "macos")]
pub struct SigninHandle {
    input: std::sync::Mutex<std::fs::File>,
    pid: u32,
}

#[cfg(target_os = "macos")]
impl SigninHandle {
    /// Type `text` into agy's terminal.
    pub fn send(&self, text: &str) -> Result<(), String> {
        use std::io::Write;
        self.input.lock().unwrap().write_all(text.as_bytes()).map_err(|e| e.to_string())
    }
    /// Stop the sign-in (the VM goes with it).
    pub fn cancel(&self) {
        unsafe { libc::kill(-(self.pid as i32), libc::SIGTERM) };
    }
}

/// Start the sign-in behind a pseudo-terminal. `on_done(ok, message)` runs
/// once when agy exits (after its sign-in is kept).
#[cfg(target_os = "macos")]
pub fn start_agy_pty(on_output: impl Fn(String) + Send + 'static, on_done: impl FnOnce(bool, String) + Send + 'static) -> Result<SigninHandle, String> {
    use std::fs::File;
    use std::io::Read;
    use std::os::fd::FromRawFd;
    let prepared = agy_command()?;
    let (mut m, mut s) = (0, 0);
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    ws.ws_row = 30;
    ws.ws_col = 100;
    if unsafe { libc::openpty(&mut m, &mut s, std::ptr::null_mut(), std::ptr::null_mut(), &mut ws) } != 0 {
        return Err(format!("openpty: {}", std::io::Error::last_os_error()));
    }
    // SAFETY: openpty returned two new descriptors we now own.
    let (master, slave) = unsafe { (File::from_raw_fd(m), File::from_raw_fd(s)) };
    let mut cmd = prepared.command;
    let dup = |f: &File| f.try_clone().map_err(|e| e.to_string());
    cmd.stdin(dup(&slave)?).stdout(dup(&slave)?).stderr(slave);
    let mut child = cmd.spawn().map_err(|e| format!("couldn't start the Linux sandbox: {e}"))?;
    drop(cmd);
    let pid = child.id();
    let input = master.try_clone().map_err(|e| e.to_string())?;
    let mut reader = master;
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok(n) = reader.read(&mut buf) {
            if n == 0 {
                break;
            }
            on_output(String::from_utf8_lossy(&buf[..n]).into_owned());
        }
    });
    let guard = prepared.guard;
    std::thread::spawn(move || {
        let status = child.wait();
        // Keeps agy's sign-in (the turn home's state, copied back).
        drop(guard);
        match status {
            Ok(s) if s.success() => {
                mark_agy_signed_in();
                on_done(true, "agy is signed in inside the Linux sandbox".into());
            }
            Ok(s) => on_done(false, format!("agy's sign-in didn't finish (exit {})", s.code().unwrap_or(-1))),
            Err(e) => on_done(false, e.to_string()),
        }
    });
    Ok(SigninHandle { input: std::sync::Mutex::new(input), pid })
}
