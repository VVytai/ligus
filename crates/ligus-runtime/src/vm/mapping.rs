//! A turn's `EnforcementPlan` as Linux sandbox VM shares. Pure (it reads
//! the file system only through the [`Fs`] it's given), so it's tested on
//! every platform.
//!
//! The rules:
//! - Each plan path is its own virtiofs share, mounted at the **same
//!   absolute path** in the guest.
//! - The worktree: read-write when the plan lets the turn write it, else
//!   read-only. Its protected directories (`.git`, the envelope's protected
//!   dirs) are separate **read-only shares mounted over it**, enforced by
//!   the Mac's file server; bubblewrap's read-only binds inside the guest
//!   are the second layer (and the only one for protected single files,
//!   which a share can't cover).
//! - An isolated worktree's `.git` is a file naming its admin dir in the
//!   main repository; the main repository's git dir is shared **read-only**
//!   (so `git status` and `git diff` work; nothing in it can be changed:
//!   Ligus applies commits on the Mac).
//! - The turn's scratch dir (its home is inside) and the plan's other
//!   writable dirs: read-write. The signed read-only grants: read-only.
//!   Nothing else of the Mac exists in the guest: not the home, not the
//!   keychain, not Ligus's data dir, not this Mac's toolchains.
//! - A share that would contain a path agents may not read is refused (the
//!   turn fails closed), as is anything above the home.

use std::path::{Component, Path, PathBuf};

use super::spec::{GuestPlan, Mount, Share};
use crate::executor::{EgressPlan, EnforcementPlan};

/// More than this many shares and the turn is refused (each is a device).
pub const MAX_SHARES: usize = 24;

/// What the mapping reads from the file system.
pub trait Fs {
    fn is_dir(&self, p: &Path) -> bool;
    fn exists(&self, p: &Path) -> bool;
    fn read_to_string(&self, p: &Path) -> Option<String>;
    fn canonical(&self, p: &Path) -> PathBuf;
}

/// The real file system.
pub struct RealFs;

impl Fs for RealFs {
    fn is_dir(&self, p: &Path) -> bool {
        std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir())
    }
    fn exists(&self, p: &Path) -> bool {
        std::fs::symlink_metadata(p).is_ok()
    }
    fn read_to_string(&self, p: &Path) -> Option<String> {
        std::fs::read_to_string(p).ok()
    }
    fn canonical(&self, p: &Path) -> PathBuf {
        crate::executor::canonical(p)
    }
}

fn under(p: &Path, base: &Path) -> bool {
    p.starts_with(base)
}

fn clean(p: &Path) -> bool {
    p.is_absolute() && !p.components().any(|c| matches!(c, Component::ParentDir | Component::CurDir))
}

/// The main repository's git dir for an isolated worktree whose `.git` is a
/// file (`gitdir: <repo>/.git/worktrees/<name>`).
///
/// The worktree (and so its `.git` file) is writable by the turn before
/// this one, so the pointer is untrusted: only git's own layout is accepted.
/// The admin dir must be `<common>/worktrees/<name>`, the common dir must be
/// named `.git` and look like a git dir (`HEAD`, `objects`), and `commondir`,
/// when present, must say exactly `../..`. Anything else shares no git dir
/// (git in the turn then sees no repository; nothing else is exposed).
pub fn git_common_dir(fs: &dyn Fs, worktree: &Path) -> Option<PathBuf> {
    let dotgit = worktree.join(".git");
    if fs.is_dir(&dotgit) {
        return None;
    }
    let text = fs.read_to_string(&dotgit)?;
    let admin = text.lines().find_map(|l| l.strip_prefix("gitdir:")).map(|s| s.trim())?;
    let admin = if Path::new(admin).is_absolute() { PathBuf::from(admin) } else { worktree.join(admin) };
    let admin = fs.canonical(&admin);
    let worktrees = admin.parent()?;
    if worktrees.file_name()? != "worktrees" {
        return None;
    }
    let common = worktrees.parent()?.to_path_buf();
    if common.file_name()? != ".git" || !fs.exists(&common.join("HEAD")) || !fs.is_dir(&common.join("objects")) {
        return None;
    }
    if let Some(c) = fs.read_to_string(&admin.join("commondir")) {
        if c.trim().trim_end_matches('/') != "../.." {
            return None;
        }
    }
    fs.is_dir(&common).then_some(common)
}

/// The shares for `plan`, shallow first (so an over-mount comes after the
/// share it covers). `Err` = refuse the turn, with why.
pub fn shares_for(fs: &dyn Fs, plan: &EnforcementPlan) -> Result<Vec<Share>, String> {
    let mut want: Vec<(PathBuf, bool)> = Vec::new(); // (path, read_only)
    let wt = fs.canonical(&plan.worktree);
    if !fs.is_dir(&wt) {
        return Err(format!("the turn's folder {} isn't a directory", wt.display()));
    }
    if let Some(h) = &plan.home {
        let h = fs.canonical(h);
        if under(&h, &wt) {
            return Err(format!("won't share {} into the Linux sandbox: it holds the home folder", wt.display()));
        }
    }
    want.push((wt.clone(), !plan.worktree_writable));
    if plan.worktree_writable {
        for r in &plan.read_only {
            let r = fs.canonical(r);
            if under(&r, &wt) && r != wt && fs.is_dir(&r) {
                want.push((r, true));
            }
        }
    }
    if let Some(common) = git_common_dir(fs, &wt) {
        want.push((common, true));
    }
    let tmp = fs.canonical(&plan.tmp);
    if fs.is_dir(&tmp) {
        want.push((tmp, false));
    }
    for w in &plan.write_extra {
        let w = fs.canonical(w);
        if fs.is_dir(&w) {
            want.push((w, false));
        }
    }
    for g in &plan.read_grants {
        let g = fs.canonical(g);
        if fs.is_dir(&g) {
            want.push((g, true));
        }
    }
    // Drop a share another one of the same kind already covers (a writable
    // dir inside the worktree, a grant inside a writable dir); keep a
    // read-only one inside a writable one (that's an over-mount).
    want.sort_by(|a, b| a.0.components().count().cmp(&b.0.components().count()).then(a.0.cmp(&b.0)));
    let mut kept: Vec<(PathBuf, bool)> = Vec::new();
    for (p, ro) in want {
        if !clean(&p) {
            return Err(format!("won't share {}: not a plain absolute path", p.display()));
        }
        // The innermost share already covering p decides.
        let cover = kept.iter().filter(|(k, _)| under(&p, k)).max_by_key(|(k, _)| k.components().count());
        match cover {
            Some((_, cover_ro)) if *cover_ro == ro || *cover_ro => continue,
            _ => {}
        }
        if let Some(i) = kept.iter().position(|(k, _)| *k == p) {
            // Same path both ways: read-only wins.
            kept[i].1 |= ro;
            continue;
        }
        kept.push((p, ro));
    }
    // Fail closed when a share would expose a path agents may not read, or
    // the home folder (or a folder above it).
    let home = plan.home.as_ref().map(|h| fs.canonical(h));
    for (p, _) in &kept {
        if home.as_ref().is_some_and(|h| under(h, p)) {
            return Err(format!("won't share {} into the Linux sandbox: it holds the home folder", p.display()));
        }
        for d in &plan.deny_read {
            let d = fs.canonical(d);
            // (A share inside a denied dir is fine: that's a worktree under the
            // data dir, which the plan lets the turn read.)
            if under(&d, p) && fs.exists(&d) {
                return Err(format!("won't share {} into the Linux sandbox: it contains {}, which agents may not read", p.display(), d.display()));
            }
        }
    }
    if kept.len() > MAX_SHARES {
        return Err(format!("the turn needs {} shares; the Linux sandbox allows {MAX_SHARES}", kept.len()));
    }
    Ok(kept.into_iter().enumerate().map(|(i, (p, ro))| Share { tag: format!("s{i}"), host: p.clone(), guest: p, read_only: ro }).collect())
}

pub fn mounts(shares: &[Share]) -> Vec<Mount> {
    shares.iter().map(|s| Mount { tag: s.tag.clone(), guest: s.guest.clone(), read_only: s.read_only }).collect()
}

pub fn guest_plan(plan: &EnforcementPlan) -> GuestPlan {
    let (egress, loop_ports) = match &plan.egress {
        EgressPlan::Open => ("open", Vec::new()),
        EgressPlan::Closed => ("closed", Vec::new()),
        EgressPlan::Proxy { allow } => ("proxy", allow.iter().filter(|h| h.is_loopback()).map(|h| h.port).collect()),
    };
    GuestPlan {
        worktree: plan.worktree.clone(),
        worktree_writable: plan.worktree_writable,
        read_only: plan.read_only.clone(),
        deny_read: plan.deny_read.clone(),
        allow_read: plan.allow_read.clone(),
        home: plan.home.clone(),
        home_read: Vec::new(),
        write_extra: plan.write_extra.clone(),
        tmp: plan.tmp.clone(),
        egress: egress.into(),
        loop_ports,
        mcp: plan.ligus_mcp_socket.is_some(),
        local_servers: plan.local_servers,
    }
}

/// The guest's `PATH`: the harnesses' Linux builds first.
pub const GUEST_PATH: &str = "/opt/ligus-tools/bin:/usr/local/bin:/usr/bin:/bin";

/// The child's environment in the guest: the host's (with the proxy
/// variables already in it), `PATH` for the guest, the MCP bridge's
/// loopback forwarder, and none of this Mac's toolchain roots.
pub fn guest_env(host_env: &[(std::ffi::OsString, std::ffi::OsString)], toolchain_vars: &[String], mcp: bool) -> Vec<(String, String)> {
    let mut env: Vec<(String, String)> = host_env
        .iter()
        .filter_map(|(k, v)| Some((k.to_str()?.to_string(), v.to_str()?.to_string())))
        .filter(|(k, _)| k != "PATH" && !toolchain_vars.contains(k) && !k.starts_with("DYLD_") && k != "__CF_USER_TEXT_ENCODING")
        .collect();
    env.push(("PATH".into(), GUEST_PATH.into()));
    if mcp {
        env.retain(|(k, _)| k != crate::ligus_mcp::bridge::TCP_ENV);
        env.push((crate::ligus_mcp::bridge::TCP_ENV.into(), format!("127.0.0.1:{}", crate::ligus_mcp::bridge::SANDBOX_TCP_PORT)));
    }
    env.sort();
    env
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};

    #[derive(Default)]
    struct FakeFs {
        dirs: BTreeSet<PathBuf>,
        files: BTreeMap<PathBuf, String>,
    }

    impl FakeFs {
        fn dir(mut self, p: &str) -> Self {
            let mut q = PathBuf::new();
            for c in Path::new(p).components() {
                q.push(c);
                self.dirs.insert(q.clone());
            }
            self
        }
        fn file(mut self, p: &str, body: &str) -> Self {
            self.files.insert(p.into(), body.into());
            self
        }
    }

    impl Fs for FakeFs {
        fn is_dir(&self, p: &Path) -> bool {
            self.dirs.contains(p)
        }
        fn exists(&self, p: &Path) -> bool {
            self.dirs.contains(p) || self.files.contains_key(p)
        }
        fn read_to_string(&self, p: &Path) -> Option<String> {
            self.files.get(p).cloned()
        }
        fn canonical(&self, p: &Path) -> PathBuf {
            let mut out = PathBuf::new();
            for c in p.components() {
                match c {
                    Component::ParentDir => {
                        out.pop();
                    }
                    Component::CurDir => {}
                    c => out.push(c),
                }
            }
            out
        }
    }

    fn plan(wt: &str, writable: bool) -> EnforcementPlan {
        EnforcementPlan {
            purpose: crate::executor::Purpose::Agent(ligus_core::ModelProviderKind::Antigravity),
            worktree: wt.into(),
            worktree_writable: writable,
            read_only: vec![format!("{wt}/.git").into(), format!("{wt}/.ligus").into(), format!("{wt}/ligus.config.toml").into()],
            deny_read: vec!["/Users/a/.ssh".into(), "/Users/a/Library/Application Support/ai.ligus.desktop".into()],
            allow_read: vec![wt.into()],
            home: Some("/Users/a".into()),
            home_read: vec!["/Users/a/.cargo/bin".into()],
            write_extra: vec!["/private/var/t/turn-1".into()],
            read_grants: vec![],
            tmp: "/private/var/t/turn-1".into(),
            egress: EgressPlan::Closed,
            env: vec![],
            args: vec![],
            mcp: vec![],
            ligus_mcp_socket: None,
            gateway: None,
            local_servers: false,
        }
    }

    fn show(s: &[Share]) -> Vec<(String, bool)> {
        s.iter().map(|s| (s.guest.display().to_string(), s.read_only)).collect()
    }

    #[test]
    fn main_checkout_shares_the_worktree_with_git_overmounted_read_only() {
        let fs = FakeFs::default().dir("/Users/a/repo/.git").dir("/Users/a/repo/src").dir("/private/var/t/turn-1/home").dir("/Users/a/.cargo/bin");
        let s = shares_for(&fs, &plan("/Users/a/repo", true)).unwrap();
        assert_eq!(show(&s), vec![("/Users/a/repo".into(), false), ("/Users/a/repo/.git".into(), true), ("/private/var/t/turn-1".into(), false)]);
        // Same paths in the guest; nothing of the home but the worktree.
        assert!(s.iter().all(|x| x.host == x.guest));
        assert!(!show(&s).iter().any(|(p, _)| p.contains(".cargo")), "this Mac's toolchains stay out");
    }

    /// A planted `.git` pointer (the turn before wrote it) never shares a
    /// folder outside git's own layout, a denied one, or the home.
    #[test]
    fn a_planted_git_file_cannot_share_a_denied_or_unrelated_dir() {
        let base = || FakeFs::default().dir("/Users/a/.ssh/x/y").dir("/Users/a/wt/c1").dir("/private/var/t/turn-1").dir("/Users/a/Documents/w/z");
        for pointer in ["gitdir: /Users/a/.ssh/x/y\n", "gitdir: /Users/a/Documents/w/z\n", "gitdir: /Users/a/.ssh/worktrees/y\n"] {
            let fs = base().file("/Users/a/wt/c1/.git", pointer);
            let s = shares_for(&fs, &plan("/Users/a/wt/c1", true));
            assert!(s.as_ref().map_or(true, |s| !s.iter().any(|x| x.host.starts_with("/Users/a/.ssh") || x.host.starts_with("/Users/a/Documents"))), "{pointer}: {s:?}");
        }
        // A real-looking layout whose commondir points elsewhere.
        let fs = base()
            .dir("/Users/a/repo/.git/worktrees/c1")
            .dir("/Users/a/repo/.git/objects")
            .file("/Users/a/repo/.git/HEAD", "ref: refs/heads/main\n")
            .file("/Users/a/wt/c1/.git", "gitdir: /Users/a/repo/.git/worktrees/c1\n")
            .file("/Users/a/repo/.git/worktrees/c1/commondir", "/Users/a/.ssh\n");
        let s = shares_for(&fs, &plan("/Users/a/wt/c1", true)).unwrap();
        assert!(!s.iter().any(|x| x.host.starts_with("/Users/a/.ssh")), "{s:?}");
        // A share equal to a denied dir, or holding the home, is refused.
        let fs = FakeFs::default().dir("/Users/a/.ssh").dir("/private/var/t/turn-1").dir("/Users/a/wt");
        let mut p = plan("/Users/a/wt", true);
        p.read_grants = vec!["/Users/a/.ssh".into()];
        assert!(shares_for(&fs, &p).is_err());
        let mut p = plan("/Users/a/wt", true);
        p.write_extra = vec!["/Users".into()];
        let fs = fs.dir("/Users");
        assert!(shares_for(&fs, &p).is_err());
    }

    #[test]
    fn isolated_worktree_shares_the_main_git_dir_read_only() {
        let fs = FakeFs::default()
            .dir("/Users/a/repo/.git/objects")
            .file("/Users/a/repo/.git/HEAD", "ref: refs/heads/main\n")
            .dir("/Users/a/repo/.git/worktrees/chat-1")
            .dir("/Users/a/wt/chat-1")
            .dir("/private/var/t/turn-1")
            .file("/Users/a/wt/chat-1/.git", "gitdir: /Users/a/repo/.git/worktrees/chat-1\n")
            .file("/Users/a/repo/.git/worktrees/chat-1/commondir", "../..\n");
        let s = shares_for(&fs, &plan("/Users/a/wt/chat-1", true)).unwrap();
        assert!(show(&s).contains(&("/Users/a/repo/.git".into(), true)), "{s:?}");
        assert!(show(&s).contains(&("/Users/a/wt/chat-1".into(), false)));
        assert!(!show(&s).iter().any(|(p, _)| p == "/Users/a/repo"), "not the main checkout itself");
    }

    #[test]
    fn read_only_worktree_and_grants() {
        let fs = FakeFs::default().dir("/Users/a/repo/.git").dir("/private/var/t/turn-1").dir("/Users/a/docs").dir("/Users/a/repo/vendor");
        let mut p = plan("/Users/a/repo", false);
        p.read_grants = vec!["/Users/a/docs".into(), "/Users/a/repo/vendor".into()];
        let s = shares_for(&fs, &p).unwrap();
        assert_eq!(show(&s), vec![("/Users/a/docs".into(), true), ("/Users/a/repo".into(), true), ("/private/var/t/turn-1".into(), false)], "no .git over-mount needed; a grant inside a read-only share is covered");
    }

    #[test]
    fn a_share_holding_a_denied_path_is_refused() {
        let fs = FakeFs::default().dir("/Users/a/.ssh").dir("/private/var/t/turn-1").dir("/Users/a/stuff/.ssh");
        let mut p = plan("/Users/a/stuff", true);
        p.deny_read.push("/Users/a/stuff/.ssh".into());
        let e = shares_for(&fs, &p).unwrap_err();
        assert!(e.contains("may not read"), "{e}");
        // The home itself (or above) is never shared.
        let fs = FakeFs::default().dir("/Users/a").dir("/private/var/t/turn-1");
        assert!(shares_for(&fs, &plan("/Users", true)).is_err());
    }

    #[test]
    fn a_worktree_inside_the_data_dir_is_fine() {
        let data = "/Users/a/Library/Application Support/ai.ligus.desktop";
        let wt = format!("{data}/scratch/r1");
        let fs = FakeFs::default().dir(&wt).dir("/private/var/t/turn-1");
        let s = shares_for(&fs, &plan(&wt, true)).unwrap();
        assert!(s.iter().any(|x| x.guest == Path::new(&wt) && !x.read_only));
        assert!(!s.iter().any(|x| x.guest == Path::new(data)));
    }

    #[test]
    fn guest_env_drops_mac_only_paths_and_adds_the_bridge_forwarder() {
        let host: Vec<(std::ffi::OsString, std::ffi::OsString)> =
            [("PATH", "/opt/homebrew/bin"), ("HOME", "/private/var/t/turn-1/home"), ("RUSTUP_HOME", "/Users/a/.rustup"), ("DYLD_INSERT_LIBRARIES", "x"), ("HTTPS_PROXY", "http://127.0.0.1:5000")]
                .iter()
                .map(|(k, v)| ((*k).into(), (*v).into()))
                .collect();
        let env = guest_env(&host, &["RUSTUP_HOME".to_string()], true);
        let get = |k: &str| env.iter().find(|(x, _)| x == k).map(|(_, v)| v.as_str());
        assert_eq!(get("PATH"), Some(GUEST_PATH));
        assert_eq!(get("HOME"), Some("/private/var/t/turn-1/home"));
        assert_eq!(get("HTTPS_PROXY"), Some("http://127.0.0.1:5000"));
        assert_eq!(get("RUSTUP_HOME"), None);
        assert_eq!(get("DYLD_INSERT_LIBRARIES"), None);
        assert_eq!(get(crate::ligus_mcp::bridge::TCP_ENV), Some("127.0.0.1:29417"));
    }
}
