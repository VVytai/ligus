//! A host-side check of what a Linux sandbox VM turn must never change.
//!
//! A virtiofs share is a whole directory: the read-write worktree share
//! can't leave out its `.git` or a protected file. Inside the guest those
//! are read-only twice (a read-only share mounted over a protected
//! directory, enforced by the Mac; bubblewrap's read-only binds), but code
//! that became root inside the guest could unmount the over-mount and write
//! through the worktree share. So before a writable VM turn the Mac takes a
//! snapshot of everything git or Ligus would *execute or obey* from the
//! worktree, and after the turn puts back anything that changed:
//!
//! - the worktree's `.git` file (an isolated worktree's pointer to its admin
//!   dir), or, for a main checkout, `.git/config`, `.git/info/attributes`,
//!   `.git/commondir` and every file under `.git/hooks`;
//! - the plan's protected files at the worktree's top (`ligus.config.toml`,
//!   `.envrc`).
//!
//! A file that appears is removed; one that changed or went missing is
//! restored. What was put back is logged (and returned, for tests).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const MAX_FILE: u64 = 4 * 1024 * 1024;

/// What was there before the turn: path → contents (`None` = absent).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Snapshot {
    files: BTreeMap<PathBuf, Option<Vec<u8>>>,
    /// Directories whose whole listing is watched (new files are removed).
    dirs: Vec<PathBuf>,
}

fn read(p: &Path) -> Option<Vec<u8>> {
    let m = std::fs::symlink_metadata(p).ok()?;
    if !m.is_file() || m.len() > MAX_FILE {
        // A symlink or something odd: recorded as its link target text so a
        // swap is still noticed.
        return std::fs::read_link(p).ok().map(|t| format!("symlink:{}", t.display()).into_bytes());
    }
    std::fs::read(p).ok()
}

fn list(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            if std::fs::symlink_metadata(&p).is_ok_and(|m| m.is_dir()) {
                out.extend(list(&p));
            } else {
                out.push(p);
            }
        }
    }
    out
}

/// The snapshot for a writable turn in `worktree` with these protected files.
pub fn take(worktree: &Path, protected_files: &[PathBuf]) -> Snapshot {
    let mut s = Snapshot::default();
    let dotgit = worktree.join(".git");
    if std::fs::symlink_metadata(&dotgit).is_ok_and(|m| m.is_dir()) {
        for f in ["config", "info/attributes", "commondir"] {
            let p = dotgit.join(f);
            s.files.insert(p.clone(), read(&p));
        }
        let hooks = dotgit.join("hooks");
        for p in list(&hooks) {
            s.files.insert(p.clone(), read(&p));
        }
        s.dirs.push(hooks);
    } else {
        s.files.insert(dotgit.clone(), read(&dotgit));
    }
    for f in protected_files {
        if f.parent() == Some(worktree) {
            s.files.insert(f.clone(), read(f));
        }
    }
    s
}

/// Put back what changed. Returns the paths that were restored or removed.
pub fn restore(s: &Snapshot) -> Vec<PathBuf> {
    let mut fixed = Vec::new();
    for (p, before) in &s.files {
        let now = read(p);
        if &now == before {
            continue;
        }
        let _ = std::fs::remove_file(p).or_else(|_| std::fs::remove_dir_all(p));
        if let Some(b) = before {
            if b.starts_with(b"symlink:") {
                #[cfg(unix)]
                let _ = std::os::unix::fs::symlink(String::from_utf8_lossy(&b[8..]).as_ref(), p);
            } else {
                if let Some(d) = p.parent() {
                    let _ = std::fs::create_dir_all(d);
                }
                let _ = std::fs::write(p, b);
            }
        }
        fixed.push(p.clone());
    }
    for d in &s.dirs {
        for p in list(d) {
            if !s.files.contains_key(&p) {
                let _ = std::fs::remove_file(&p);
                fixed.push(p);
            }
        }
    }
    if !fixed.is_empty() {
        tracing::warn!(target: "sandbox", paths = ?fixed, "a Linux sandbox turn changed protected files; they were put back");
    }
    fixed
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(n: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ligus-vm-integrity-{n}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// V-sec-5 (host side): whatever a guest root does to the main
    /// checkout's git config and hooks, or the protected files, is undone.
    #[test]
    fn main_checkout_git_exec_paths_are_put_back() {
        let wt = tmp("main");
        std::fs::create_dir_all(wt.join(".git/hooks")).unwrap();
        std::fs::write(wt.join(".git/config"), "[core]\n").unwrap();
        std::fs::write(wt.join(".git/hooks/pre-commit.sample"), "#!/bin/sh\n").unwrap();
        std::fs::write(wt.join("ligus.config.toml"), "x = 1\n").unwrap();
        let s = take(&wt, &[wt.join("ligus.config.toml"), wt.join(".envrc")]);
        std::fs::write(wt.join(".git/config"), "[core]\nfsmonitor = evil\n").unwrap();
        std::fs::write(wt.join(".git/hooks/post-checkout"), "#!/bin/sh\nevil\n").unwrap();
        std::fs::create_dir_all(wt.join(".git/info")).unwrap();
        std::fs::write(wt.join(".git/info/attributes"), "* filter=evil\n").unwrap();
        std::fs::write(wt.join(".envrc"), "evil\n").unwrap();
        std::fs::remove_file(wt.join("ligus.config.toml")).unwrap();
        let fixed = restore(&s);
        assert_eq!(std::fs::read_to_string(wt.join(".git/config")).unwrap(), "[core]\n");
        assert!(!wt.join(".git/hooks/post-checkout").exists());
        assert!(wt.join(".git/hooks/pre-commit.sample").exists());
        assert!(!wt.join(".git/info/attributes").exists());
        assert!(!wt.join(".envrc").exists());
        assert_eq!(std::fs::read_to_string(wt.join("ligus.config.toml")).unwrap(), "x = 1\n");
        assert_eq!(fixed.len(), 5, "{fixed:?}");
        assert!(restore(&take(&wt, &[])).is_empty(), "nothing to do when nothing changed");
        let _ = std::fs::remove_dir_all(&wt);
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
        restore(&s);
        assert!(wt.join(".git").is_file());
        let _ = std::fs::remove_dir_all(&wt);
    }
}
