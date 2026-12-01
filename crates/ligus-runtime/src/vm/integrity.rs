//! A host-side check of what a Linux sandbox VM turn must never change.
//!
//! A virtiofs share is a whole directory: the read-write worktree share
//! can't leave out its `.git` or a protected path. Inside the guest those are
//! read-only twice (a read-only share mounted over a protected directory,
//! enforced by the Mac; bubblewrap's read-only binds), but code that became
//! root inside the guest could unmount the over-mount and write through the
//! worktree share. So before a writable VM turn the Mac takes a snapshot of
//! what git, Ligus or your own tools would *execute or obey* from the
//! worktree, and after the turn puts back anything that changed:
//!
//! - the worktree's `.git` file (a chat worktree's pointer to its git dir;
//!   a writable VM turn never runs on a main checkout, whose `.git` is a
//!   directory: `host::LinuxVm` refuses it);
//! - the plan's protected files at the worktree's top (`ligus.config.toml`,
//!   `.envrc`);
//! - every file under the plan's protected directories (`.claude`,
//!   `.vscode`, `.ligus`, …), up to [`MAX_FILES`].
//!
//! A path that changed type (a file swapped for a directory or a symlink) is
//! removed without following it and put back; a file that appeared in a
//! protected directory is removed; nothing is ever written through a
//! symlink. What was put back is logged (and returned, for tests). It runs
//! when the turn ends and once more a few seconds later, after the VM is
//! surely gone.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

const MAX_FILE: u64 = 4 * 1024 * 1024;
const MAX_FILES: usize = 2000;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Entry {
    Absent,
    File(Vec<u8>),
    Dir,
    /// A symlink (its target): put back as a link, never followed.
    Link(PathBuf),
}

/// What was there before the turn.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Snapshot {
    root: PathBuf,
    entries: BTreeMap<PathBuf, Entry>,
    /// Directories whose whole contents are watched (new files go).
    dirs: Vec<PathBuf>,
}

fn entry(p: &Path) -> Option<Entry> {
    match std::fs::symlink_metadata(p) {
        Err(_) => Some(Entry::Absent),
        Ok(m) if m.file_type().is_symlink() => std::fs::read_link(p).ok().map(Entry::Link),
        Ok(m) if m.is_dir() => Some(Entry::Dir),
        Ok(m) if m.is_file() && m.len() <= MAX_FILE => std::fs::read(p).ok().map(Entry::File),
        // Too large, or a device or socket: treated as changed.
        Ok(_) => None,
    }
}

/// Every file and directory under `dir` (not following symlinks).
fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        if out.len() >= MAX_FILES {
            return;
        }
        let p = e.path();
        out.push(p.clone());
        if std::fs::symlink_metadata(&p).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink()) {
            walk(&p, out);
        }
    }
}

/// The snapshot for a writable turn in `worktree`: its `.git`, and the
/// plan's protected paths inside it (`read_only`, files or directories).
pub fn take(worktree: &Path, read_only: &[PathBuf]) -> Snapshot {
    let mut s = Snapshot { root: worktree.to_path_buf(), ..Default::default() };
    let mut watch = |s: &mut Snapshot, p: &Path| {
        if let Some(e) = entry(p) {
            s.entries.insert(p.to_path_buf(), e);
        } else {
            s.entries.insert(p.to_path_buf(), Entry::Absent);
        }
    };
    watch(&mut s, &worktree.join(".git"));
    for p in read_only {
        if !p.starts_with(worktree) || p == worktree || p.components().any(|c| matches!(c, Component::ParentDir)) {
            continue;
        }
        watch(&mut s, p);
        if s.entries.get(p) == Some(&Entry::Dir) {
            let mut all = Vec::new();
            walk(p, &mut all);
            for q in all {
                watch(&mut s, &q);
            }
            s.dirs.push(p.clone());
        }
    }
    s
}

/// Make `p`'s parents real directories again, from `root` down, removing a
/// symlink or file in the way (never following one).
fn real_parents(root: &Path, p: &Path) -> bool {
    let Ok(rel) = p.strip_prefix(root) else { return false };
    let mut cur = root.to_path_buf();
    let comps: Vec<_> = rel.components().collect();
    for c in comps.iter().take(comps.len().saturating_sub(1)) {
        cur.push(c);
        match std::fs::symlink_metadata(&cur) {
            Ok(m) if m.is_dir() && !m.file_type().is_symlink() => {}
            Ok(_) => {
                if std::fs::remove_file(&cur).is_err() || std::fs::create_dir(&cur).is_err() {
                    return false;
                }
            }
            Err(_) => {
                if std::fs::create_dir(&cur).is_err() {
                    return false;
                }
            }
        }
    }
    true
}

/// Remove whatever is at `p` without following it.
fn remove(p: &Path) {
    match std::fs::symlink_metadata(p) {
        Ok(m) if m.is_dir() && !m.file_type().is_symlink() => {
            let _ = std::fs::remove_dir_all(p);
        }
        Ok(_) => {
            let _ = std::fs::remove_file(p);
        }
        Err(_) => {}
    }
}

/// Put back what changed. Returns the paths that were restored or removed.
pub fn restore(s: &Snapshot) -> Vec<PathBuf> {
    let mut fixed = Vec::new();
    // Shallow first, so a directory is in place before what's in it.
    for (p, before) in &s.entries {
        if entry(p).as_ref() == Some(before) {
            continue;
        }
        if !real_parents(&s.root, p) {
            continue;
        }
        match before {
            Entry::Absent => remove(p),
            Entry::Dir => {
                if !std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink()) {
                    remove(p);
                    let _ = std::fs::create_dir(p);
                }
            }
            Entry::File(b) => {
                remove(p);
                let _ = std::fs::write(p, b);
            }
            Entry::Link(t) => {
                remove(p);
                #[cfg(unix)]
                let _ = std::os::unix::fs::symlink(t, p);
                #[cfg(not(unix))]
                let _ = t;
            }
        }
        fixed.push(p.clone());
    }
    for d in &s.dirs {
        let mut now = Vec::new();
        walk(d, &mut now);
        // Deepest first.
        now.sort_by_key(|p| std::cmp::Reverse(p.components().count()));
        for p in now {
            if !s.entries.contains_key(&p) {
                remove(&p);
                fixed.push(p);
            }
        }
    }
    if !fixed.is_empty() {
        tracing::warn!(target: "sandbox", paths = ?fixed, "a Linux sandbox turn changed protected files; they were put back");
    }
    fixed
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn tmp(n: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ligus-vm-integrity-{n}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn an_isolated_worktrees_git_pointer_is_put_back() {
        let wt = tmp("iso");
        std::fs::write(wt.join(".git"), "gitdir: /repo/.git/worktrees/c1\n").unwrap();
        let s = take(&wt, &[]);
        std::fs::write(wt.join(".git"), "gitdir: ./evil\n").unwrap();
        restore(&s);
        assert_eq!(std::fs::read_to_string(wt.join(".git")).unwrap(), "gitdir: /repo/.git/worktrees/c1\n");
        // Swapped for a directory.
        std::fs::remove_file(wt.join(".git")).unwrap();
        std::fs::create_dir_all(wt.join(".git/hooks")).unwrap();
        std::fs::write(wt.join(".git/config"), "evil").unwrap();
        restore(&s);
        assert!(wt.join(".git").is_file());
        let _ = std::fs::remove_dir_all(&wt);
    }

    /// V-sec-5 (host side): a symlink swapped in is removed, never written
    /// through, and the victim it points at is untouched.
    #[test]
    fn restore_never_writes_through_a_symlink() {
        let (wt, victim) = (tmp("symswap"), tmp("victim"));
        std::fs::write(wt.join(".git"), "gitdir: /repo/.git/worktrees/c1\n").unwrap();
        std::fs::create_dir_all(wt.join(".vscode")).unwrap();
        std::fs::write(wt.join(".vscode/settings.json"), "{}").unwrap();
        std::fs::write(victim.join("config"), "Host *\n").unwrap();
        std::fs::write(victim.join("settings.json"), "victim").unwrap();
        let s = take(&wt, &[wt.join(".vscode"), wt.join(".envrc")]);
        std::fs::remove_file(wt.join(".git")).unwrap();
        std::os::unix::fs::symlink(&victim, wt.join(".git")).unwrap();
        std::fs::remove_dir_all(wt.join(".vscode")).unwrap();
        std::os::unix::fs::symlink(&victim, wt.join(".vscode")).unwrap();
        std::os::unix::fs::symlink(victim.join("config"), wt.join(".envrc")).unwrap();
        restore(&s);
        assert_eq!(std::fs::read_to_string(victim.join("config")).unwrap(), "Host *\n");
        assert_eq!(std::fs::read_to_string(victim.join("settings.json")).unwrap(), "victim");
        assert!(wt.join(".git").is_file() && !std::fs::symlink_metadata(wt.join(".git")).unwrap().file_type().is_symlink());
        assert_eq!(std::fs::read_to_string(wt.join(".vscode/settings.json")).unwrap(), "{}");
        assert!(std::fs::symlink_metadata(wt.join(".envrc")).is_err());
        let _ = std::fs::remove_dir_all(&wt);
        let _ = std::fs::remove_dir_all(&victim);
    }

    /// Protected directories: a planted file (a folder-open task, a hook)
    /// is removed and a changed one put back.
    #[test]
    fn protected_dirs_are_put_back() {
        let wt = tmp("dirs");
        std::fs::write(wt.join(".git"), "gitdir: x\n").unwrap();
        std::fs::create_dir_all(wt.join(".claude")).unwrap();
        std::fs::write(wt.join(".claude/settings.json"), "{}").unwrap();
        std::fs::write(wt.join("ligus.config.toml"), "x = 1\n").unwrap();
        let s = take(&wt, &[wt.join(".claude"), wt.join(".vscode"), wt.join("ligus.config.toml")]);
        std::fs::write(wt.join(".claude/settings.json"), "{\"hooks\":1}").unwrap();
        std::fs::create_dir_all(wt.join(".claude/commands")).unwrap();
        std::fs::write(wt.join(".claude/commands/x.md"), "evil").unwrap();
        std::fs::create_dir_all(wt.join(".vscode")).unwrap();
        std::fs::write(wt.join(".vscode/tasks.json"), "runOn folderOpen").unwrap();
        std::fs::remove_file(wt.join("ligus.config.toml")).unwrap();
        restore(&s);
        assert_eq!(std::fs::read_to_string(wt.join(".claude/settings.json")).unwrap(), "{}");
        assert!(!wt.join(".claude/commands").exists());
        assert!(!wt.join(".vscode").exists());
        assert_eq!(std::fs::read_to_string(wt.join("ligus.config.toml")).unwrap(), "x = 1\n");
        assert!(restore(&take(&wt, &[wt.join(".claude")])).is_empty(), "nothing to do when nothing changed");
        let _ = std::fs::remove_dir_all(&wt);
    }
}
