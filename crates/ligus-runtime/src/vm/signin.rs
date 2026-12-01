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
