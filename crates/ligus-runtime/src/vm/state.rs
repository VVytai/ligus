//! A harness's sign-in for Linux sandbox turns only (agy's Google sign-in).
//!
//! agy on a Mac keeps its sign-in in the macOS keychain, which a VM turn
//! never reaches. In the VM, agy (with no D-Bus session bus) keeps it in
//! files under its home. Those files live in `<data dir>/vm/state/<harness>/`
//! on the Mac: copied into each VM turn's home before the turn and back
//! after it, as `cli_home` does for the Mac sandbox. Only VM turns of that
//! harness get them; the Mac sandbox and other harnesses never see the dir.
//!
//! Bounded: no symlinks, at most [`MAX_FILES`] files of at most
//! [`MAX_FILE_BYTES`] each, and the harness's big caches and logs are skipped.

use std::path::{Path, PathBuf};

use ligus_core::ModelProviderKind;

pub const MAX_FILES: usize = 2000;
pub const MAX_FILE_BYTES: u64 = 8 * 1024 * 1024;

/// The dirs (relative to the home) a harness keeps its VM state in.
pub fn dirs(kind: ModelProviderKind) -> &'static [&'static str] {
    match kind {
        ModelProviderKind::Antigravity => &[".gemini", ".config/antigravity"],
        _ => &[],
    }
}

/// Whether a VM turn of `kind` uses a VM-only state dir (rather than the
/// Mac's own sign-in through `cli_home`).
pub fn uses_vm_state(kind: ModelProviderKind) -> bool {
    !dirs(kind).is_empty()
}

/// Names (any depth) never copied: caches, logs, transcripts.
const SKIP: &[&str] = &["log", "logs", "cache", "crashes", "conversations", "brain", "builtin", "implicit", "annotations", "updater", "tmp", "staging"];

/// `<vm dir>/state/<harness>`: stands in for the home.
pub fn home_in(vm_dir: &Path, kind: ModelProviderKind) -> PathBuf {
    vm_dir.join("state").join(format!("{kind:?}").to_ascii_lowercase())
}

fn copy_tree(from: &Path, to: &Path, count: &mut usize) {
    let Ok(rd) = std::fs::read_dir(from) else { return };
    for e in rd.flatten() {
        let name = e.file_name();
        if SKIP.iter().any(|s| name == *s) {
            continue;
        }
        let Ok(m) = std::fs::symlink_metadata(e.path()) else { continue };
        let dst = to.join(&name);
        if m.is_dir() {
            copy_tree(&e.path(), &dst, count);
        } else if m.is_file() && m.len() <= MAX_FILE_BYTES {
            if *count >= MAX_FILES {
                return;
            }
            *count += 1;
            if let Ok(bytes) = std::fs::read(e.path()) {
                let _ = std::fs::create_dir_all(to);
                let _ = crate::private_file::write_private_atomic(&dst, &bytes);
            }
        }
    }
}

/// Before a VM turn: the state into the turn home.
pub fn populate(kind: ModelProviderKind, state_home: &Path, turn_home: &Path) {
    let mut n = 0;
    for d in dirs(kind) {
        copy_tree(&state_home.join(d), &turn_home.join(d), &mut n);
    }
}

/// After a VM turn (and after the sign-in sheet): the turn home's state
/// back into the state dir, replacing it.
pub fn copy_back(kind: ModelProviderKind, state_home: &Path, turn_home: &Path) {
    let mut n = 0;
    for d in dirs(kind) {
        let src = turn_home.join(d);
        if !src.is_dir() {
            continue;
        }
        let dst = state_home.join(d);
        let staging = state_home.join(format!(".{}.new", d.replace('/', "_")));
        let _ = std::fs::remove_dir_all(&staging);
        copy_tree(&src, &staging, &mut n);
        let _ = std::fs::remove_dir_all(&dst);
        if let Some(p) = dst.parent() {
            let _ = std::fs::create_dir_all(p);
        }
        let _ = std::fs::rename(&staging, &dst);
    }
}

/// Forget the VM sign-in (`ligus sandbox vm signin --forget`).
pub fn forget(state_home: &Path) {
    let _ = std::fs::remove_dir_all(state_home);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_skips_caches_and_symlinks() {
        let root = std::env::temp_dir().join(format!("ligus-vm-state-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (state, turn) = (root.join("state"), root.join("turn"));
        let k = ModelProviderKind::Antigravity;
        std::fs::create_dir_all(turn.join(".gemini/antigravity-cli/log")).unwrap();
        std::fs::create_dir_all(turn.join(".config/antigravity")).unwrap();
        std::fs::write(turn.join(".gemini/antigravity-cli/tokens.json"), "{\"t\":1}").unwrap();
        std::fs::write(turn.join(".gemini/antigravity-cli/log/big.log"), "x").unwrap();
        std::fs::write(turn.join(".config/antigravity/plugin-secrets.json"), "{}").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("/etc/passwd", turn.join(".gemini/link")).unwrap();
        copy_back(k, &state, &turn);
        assert!(state.join(".gemini/antigravity-cli/tokens.json").is_file());
        assert!(state.join(".config/antigravity/plugin-secrets.json").is_file());
        assert!(!state.join(".gemini/antigravity-cli/log").exists(), "logs aren't kept");
        assert!(!state.join(".gemini/link").exists(), "symlinks aren't followed or kept");
        let turn2 = root.join("turn2");
        populate(k, &state, &turn2);
        assert_eq!(std::fs::read_to_string(turn2.join(".gemini/antigravity-cli/tokens.json")).unwrap(), "{\"t\":1}");
        // Other harnesses keep using the Mac's own sign-in.
        assert!(!uses_vm_state(ModelProviderKind::ClaudeCode));
        let _ = std::fs::remove_dir_all(&root);
    }
}
