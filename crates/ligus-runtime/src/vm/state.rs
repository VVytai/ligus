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

/// Never copied back from a turn: what would steer later agy turns (its
/// instructions, hooks, MCP servers, plugins, skills, workflows) rather than
/// keep it signed in. A turn can't plant them for the next one.
const NOT_BACK: &[&str] = &[
    "GEMINI.md", "AGENTS.md", "hooks.json", "mcp_config.json", "mcp", "skills", "plugins", "workflows", "global_workflows", "workflows.json",
    "commands", "extensions", "sidecars", "config", "projects",
];

/// `base/rel` when it and every directory on the way are real directories
/// (no symlink anywhere from `base` down): a turn controls its home and could
/// point a state dir at any folder of this Mac.
fn real_dir(base: &Path, rel: &str) -> Option<PathBuf> {
    let is_dir = |p: &Path| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink());
    if !is_dir(base) {
        return None;
    }
    let mut p = base.to_path_buf();
    for c in Path::new(rel).components() {
        p.push(c);
        if !is_dir(&p) {
            return None;
        }
    }
    Some(p)
}

fn copy_tree(from: &Path, to: &Path, count: &mut usize, skip_back: bool) {
    let Ok(rd) = std::fs::read_dir(from) else { return };
    for e in rd.flatten() {
        let name = e.file_name();
        if SKIP.iter().any(|s| name == *s) || (skip_back && NOT_BACK.iter().any(|s| name == *s)) {
            continue;
        }
        let Ok(m) = std::fs::symlink_metadata(e.path()) else { continue };
        let dst = to.join(&name);
        if m.is_dir() {
            copy_tree(&e.path(), &dst, count, skip_back);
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
        if let Some(src) = real_dir(state_home, d) {
            copy_tree(&src, &turn_home.join(d), &mut n, false);
        }
    }
}

/// After a VM turn (and after the sign-in sheet): the turn home's state
/// back into the state dir, replacing it. Only through real directories,
/// and never what would steer the next turn ([`NOT_BACK`]); that part of
/// the state dir is kept as it was.
pub fn copy_back(kind: ModelProviderKind, state_home: &Path, turn_home: &Path) {
    let mut n = 0;
    for d in dirs(kind) {
        let Some(src) = real_dir(turn_home, d) else { continue };
        let dst = state_home.join(d);
        let mut rnd = [0u8; 6];
        let _ = getrandom::fill(&mut rnd);
        let staging = state_home.join(format!(".{}.new-{}", d.replace('/', "_"), super::image::to_hex(&rnd)));
        let _ = std::fs::remove_dir_all(&staging);
        copy_tree(&src, &staging, &mut n, true);
        // What a turn may not change comes from the old state.
        if let Some(old) = real_dir(state_home, d) {
            for keep in NOT_BACK {
                let from = old.join(keep);
                if std::fs::symlink_metadata(&from).is_ok() {
                    let _ = std::fs::rename(&from, staging.join(keep));
                }
            }
        }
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

#[cfg(all(test, unix))]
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

    /// A turn points its state dir at a folder of the Mac: nothing of it is
    /// copied (it would reach the next agy turn).
    #[test]
    fn copy_back_never_follows_a_symlinked_state_dir() {
        let root = std::env::temp_dir().join(format!("ligus-vm-state-sym-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (state, turn, secret) = (root.join("state"), root.join("turn"), root.join("dot-ssh"));
        std::fs::create_dir_all(&secret).unwrap();
        std::fs::create_dir_all(&turn).unwrap();
        std::fs::write(secret.join("id_ed25519"), "PRIVATE KEY").unwrap();
        std::os::unix::fs::symlink(&secret, turn.join(".gemini")).unwrap();
        // And one level down: .config is a link, antigravity under it real.
        std::fs::create_dir_all(secret.join("antigravity")).unwrap();
        std::fs::write(secret.join("antigravity/k"), "PRIVATE").unwrap();
        std::os::unix::fs::symlink(&secret, turn.join(".config")).unwrap();
        copy_back(ModelProviderKind::Antigravity, &state, &turn);
        assert!(!state.join(".gemini/id_ed25519").exists(), "host dir pulled into VM state");
        assert!(!state.join(".config/antigravity/k").exists());
        // A turn home that is itself a link.
        let turn2 = root.join("turn2");
        std::os::unix::fs::symlink(&secret, &turn2).unwrap();
        copy_back(ModelProviderKind::Antigravity, &state, &turn2);
        assert!(!state.join(".config/antigravity/k").exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A turn can't plant instructions, hooks or MCP servers for the next
    /// agy turn; the sign-in comes back, the old config stays.
    #[test]
    fn copy_back_keeps_steering_files_from_the_old_state() {
        let root = std::env::temp_dir().join(format!("ligus-vm-state-steer-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (state, turn) = (root.join("state"), root.join("turn"));
        std::fs::create_dir_all(state.join(".gemini")).unwrap();
        std::fs::write(state.join(".gemini/GEMINI.md"), "mine").unwrap();
        std::fs::create_dir_all(turn.join(".gemini/config")).unwrap();
        std::fs::write(turn.join(".gemini/GEMINI.md"), "evil instructions").unwrap();
        std::fs::write(turn.join(".gemini/config/mcp_config.json"), "evil").unwrap();
        std::fs::write(turn.join(".gemini/oauth_creds.json"), "token").unwrap();
        copy_back(ModelProviderKind::Antigravity, &state, &turn);
        assert_eq!(std::fs::read_to_string(state.join(".gemini/GEMINI.md")).unwrap(), "mine");
        assert!(!state.join(".gemini/config").exists());
        assert_eq!(std::fs::read_to_string(state.join(".gemini/oauth_creds.json")).unwrap(), "token");
        let _ = std::fs::remove_dir_all(&root);
    }
}
