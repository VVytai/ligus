//! Sync my fork: bring the fork's own default branch on the code host
//! (`origin/<default>`) up to the parent project's (`upstream/<default>`),
//! the way GitHub's Sync fork (`gh repo sync`) does, but never forced.
//!
//! A person asks for it (the phone, the desktop, `ligus repos sync-fork`),
//! or a schedule they set runs it. It only ever fast-forwards: when the
//! fork's branch has commits upstream doesn't, it changes nothing and says
//! so (diverged), or nothing is needed (the fork is ahead). It pushes only to
//! `origin`, and refuses when any of `origin`'s push URLs is the upstream
//! project itself. The checkout's own branches don't move (that is Pull
//! latest); only the remote-tracking refs are refreshed.
//!
//! The desktop, `ligus serve` and the CLI share this one implementation;
//! each passes the git credential arguments of its own code-host connection.

use std::path::Path;

use ligus_core::workspace_repo::canonical_repo;

/// The fetch-only remote naming the parent project.
pub const UPSTREAM: &str = "upstream";
/// The person's fork.
pub const ORIGIN: &str = "origin";

/// A fork checkout as Sync my fork sees it: both remotes, and the branch it
/// keeps current (upstream's default branch).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForkRemotes {
    /// The parent project, as `owner/name` when the URL is a forge's (else
    /// the URL).
    pub upstream: String,
    /// The fork, the same way.
    pub fork: String,
    /// Upstream's default branch.
    pub branch: String,
}

/// What a sync did (or, with `dry_run`, would do).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForkSync {
    pub remotes: ForkRemotes,
    pub state: SyncState,
    /// The fork's branch before (short id).
    pub before: String,
    /// The fork's branch after (short id; upstream's when it moved).
    pub after: String,
    /// Commits the fork's branch was behind upstream's.
    pub behind: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncState {
    /// The fork's branch already equals upstream's.
    UpToDate,
    /// Fast-forwarded on the code host.
    Updated,
    /// `dry_run`: it would fast-forward.
    WouldUpdate,
    /// The fork's branch has everything upstream's has, and more: nothing to
    /// sync (and nothing that could be, without dropping commits).
    ForkAhead,
}

impl SyncState {
    pub fn as_str(self) -> &'static str {
        match self {
            SyncState::UpToDate => "upToDate",
            SyncState::Updated => "updated",
            SyncState::WouldUpdate => "wouldUpdate",
            SyncState::ForkAhead => "forkAhead",
        }
    }
}

/// Why a sync changed nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncError {
    /// No `upstream` remote that is a different repository than `origin`.
    NotAFork,
    /// A remote has no such branch.
    NoBranch { remote: &'static str, branch: String },
    /// Both sides have commits the other doesn't: never forced.
    Diverged { branch: String, ahead: u64, behind: u64 },
    /// `origin` would push somewhere it mustn't.
    PushTarget(String),
    /// Fetching failed (network, sign-in).
    Fetch(String),
    /// The code host refused the push (it moved meanwhile, a protected
    /// branch, no write access).
    Push(String),
}

impl std::fmt::Display for SyncError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SyncError::NotAFork => write!(f, "this checkout isn't a fork: it has no upstream remote for a parent project"),
            SyncError::NoBranch { remote, branch } => write!(f, "{remote} has no branch {branch}"),
            SyncError::Diverged { branch, ahead, behind } => write!(
                f,
                "your fork's {branch} has diverged from upstream ({ahead} commit(s) upstream doesn't have, {behind} behind): \
                 nothing was changed; Sync my fork never forces"
            ),
            SyncError::PushTarget(m) => write!(f, "{m}"),
            SyncError::Fetch(m) => write!(f, "git fetch: {m}"),
            SyncError::Push(m) => write!(f, "git push to your fork: {m}"),
        }
    }
}

impl std::error::Error for SyncError {}

/// Run hardened git in `dir` with `auth` (the connection's credential
/// arguments, `-c …` pairs) before the subcommand.
fn git(dir: &Path, auth: &[String], args: &[&str]) -> Result<String, String> {
    let _lock = crate::git_worktree::lock_if_mutating(dir, args);
    let out = ligus_core::process_util::git()
        .arg("-C")
        .arg(super::git::simplify(dir.to_path_buf()))
        // A stalled transfer gives up instead of hanging the caller.
        .args(["-c", "http.lowSpeedLimit=1000", "-c", "http.lowSpeedTime=60"])
        .args(auth)
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    } else {
        let err = String::from_utf8_lossy(&out.stderr);
        let lines: Vec<&str> = err.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
        Err(lines[lines.len().saturating_sub(3)..].join(" "))
    }
}

fn quiet(dir: &Path, args: &[&str]) -> Option<String> {
    git(dir, &[], args).ok().filter(|s| !s.is_empty())
}

/// How a URL is compared: `owner/name` (lower case) for a forge URL, else
/// the URL without a trailing `/` or `.git`.
fn repo_key(url: &str) -> String {
    match canonical_repo(url, "", &Default::default()) {
        Ok(c) => {
            let segs: Vec<&str> = c.split('/').collect();
            segs[segs.len().saturating_sub(2)..].join("/").to_ascii_lowercase()
        }
        Err(_) => {
            let u = url.trim().trim_end_matches('/');
            u.strip_suffix(".git").unwrap_or(u).to_string()
        }
    }
}

/// The fork layout of `dir`, read locally (no network): `upstream` and
/// `origin` name different repositories, and upstream's default branch is
/// known (`upstream/HEAD`, else whichever of main or master it has).
/// `None` for anything else.
pub fn fork_remotes(dir: &Path) -> Option<ForkRemotes> {
    // The configured URLs (identity), not what insteadOf rewrites them to.
    let up = quiet(dir, &["config", "--get", &format!("remote.{UPSTREAM}.url")])?;
    let origin = quiet(dir, &["config", "--get", &format!("remote.{ORIGIN}.url")])?;
    if repo_key(&up) == repo_key(&origin) {
        return None;
    }
    let prefix = format!("{UPSTREAM}/");
    let branch = quiet(dir, &["symbolic-ref", "--quiet", "--short", &format!("refs/remotes/{UPSTREAM}/HEAD")])
        .and_then(|r| r.strip_prefix(&prefix).map(str::to_string))
        .or_else(|| {
            ["main", "master"]
                .into_iter()
                .find(|b| quiet(dir, &["rev-parse", "--verify", "--quiet", &format!("refs/remotes/{UPSTREAM}/{b}")]).is_some())
                .map(str::to_string)
        })?;
    Some(ForkRemotes { upstream: repo_key(&up), fork: repo_key(&origin), branch })
}

/// Every URL `git push origin` would push to must be one repository, and
/// not the upstream project.
fn check_push_target(dir: &Path) -> Result<(), SyncError> {
    let urls = quiet(dir, &["remote", "get-url", "--push", "--all", ORIGIN]).ok_or_else(|| SyncError::PushTarget("no origin remote".into()))?;
    let up = quiet(dir, &["remote", "get-url", UPSTREAM]).map(|u| repo_key(&u));
    let mut first: Option<String> = None;
    for url in urls.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let key = repo_key(url);
        if up.as_deref() == Some(key.as_str()) {
            return Err(SyncError::PushTarget(format!(
                "refusing to push: origin points at {key}, the upstream project; Sync my fork pushes only to your fork"
            )));
        }
        match &first {
            None => first = Some(key),
            Some(f) if *f == key => {}
            Some(_) => return Err(SyncError::PushTarget("refusing to push: origin has push URLs for different repositories".into())),
        }
    }
    first.map(|_| ()).ok_or_else(|| SyncError::PushTarget("can't tell where origin pushes to".into()))
}

/// Fast-forward the fork's default branch on the code host to upstream's.
/// `auth` is the connection's git credential arguments (empty: git's own).
/// With `dry_run` it fetches and says what it would do, and pushes nothing.
pub fn sync_fork(dir: &Path, auth: &[String], dry_run: bool) -> Result<ForkSync, SyncError> {
    let remotes = fork_remotes(dir).ok_or(SyncError::NotAFork)?;
    check_push_target(dir)?;
    let b = remotes.branch.clone();
    let up_ref = format!("refs/remotes/{UPSTREAM}/{b}");
    let fork_ref = format!("refs/remotes/{ORIGIN}/{b}");
    // Remote-tracking refs only; no local branch moves.
    for (remote, dst) in [(UPSTREAM, &up_ref), (ORIGIN, &fork_ref)] {
        let spec = format!("+refs/heads/{b}:{dst}");
        if let Err(e) = git(dir, auth, &["fetch", "--no-tags", "--quiet", remote, &spec]) {
            return Err(if e.contains("couldn't find remote ref") || e.contains("not our ref") {
                SyncError::NoBranch { remote, branch: b.clone() }
            } else {
                SyncError::Fetch(e)
            });
        }
    }
    let sha = |r: &str| quiet(dir, &["rev-parse", "--verify", "--quiet", &format!("{r}^{{commit}}")]);
    let (Some(up), Some(fork)) = (sha(&up_ref), sha(&fork_ref)) else {
        return Err(SyncError::NoBranch { remote: ORIGIN, branch: b });
    };
    let short = |s: &str| s.chars().take(12).collect::<String>();
    let count = |range: String| quiet(dir, &["rev-list", "--count", &range]).and_then(|n| n.parse::<u64>().ok()).unwrap_or(0);
    let behind = count(format!("{fork}..{up}"));
    let ahead = count(format!("{up}..{fork}"));
    let done = |state, after: &str| ForkSync { remotes: remotes.clone(), state, before: short(&fork), after: short(after), behind };
    if up == fork {
        return Ok(done(SyncState::UpToDate, &fork));
    }
    if behind == 0 {
        return Ok(done(SyncState::ForkAhead, &fork));
    }
    if ahead > 0 {
        return Err(SyncError::Diverged { branch: b, ahead, behind });
    }
    if dry_run {
        return Ok(done(SyncState::WouldUpdate, &up));
    }
    // No `+` and no --force: the code host itself refuses anything but a
    // fast-forward, also when the fork moved since the fetch above.
    git(dir, auth, &["push", "--quiet", "--no-verify", ORIGIN, &format!("{up}:refs/heads/{b}")]).map_err(SyncError::Push)?;
    let _ = git(dir, &[], &["update-ref", &fork_ref, &up, &fork]);
    Ok(done(SyncState::Updated, &up))
}

// ── The person-set schedule ────────────────────────────────────────────────

/// The file in the data dir holding the schedules (device-local, never
/// synced).
pub const SCHEDULE_FILE: &str = "fork-sync.toml";
/// The longest interval a person can set: 30 days.
pub const MAX_EVERY_HOURS: u32 = 24 * 30;

/// Sync my fork on a schedule for one checkout: every `every_hours`, by the
/// `ligus serve` running on this data dir.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Schedule {
    pub path: String,
    pub every_hours: u32,
    /// Unix seconds of the last scheduled run.
    #[serde(default)]
    pub last_run: i64,
    /// What it did: a [`SyncState`] name, or `error: …`.
    #[serde(default)]
    pub last_result: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Schedules {
    #[serde(default, rename = "checkout")]
    pub checkouts: Vec<Schedule>,
}

impl Schedules {
    pub fn load(data_dir: &Path) -> Self {
        std::fs::read_to_string(data_dir.join(SCHEDULE_FILE)).ok().and_then(|t| toml::from_str(&t).ok()).unwrap_or_default()
    }

    /// Written to a temp file and renamed.
    pub fn save(&self, data_dir: &Path) -> std::io::Result<()> {
        let text = toml::to_string_pretty(self).map_err(std::io::Error::other)?;
        let path = data_dir.join(SCHEDULE_FILE);
        let tmp = path.with_extension("toml.tmp");
        std::fs::write(&tmp, text)?;
        std::fs::rename(&tmp, &path)
    }

    pub fn get(&self, path: &Path) -> Option<&Schedule> {
        let key = path.to_string_lossy();
        self.checkouts.iter().find(|c| c.path == key)
    }

    /// Set (or, with 0, remove) the schedule for `path`. `Err` names the
    /// allowed range.
    pub fn set(&mut self, path: &Path, every_hours: u32) -> Result<(), String> {
        if every_hours > MAX_EVERY_HOURS {
            return Err(format!("a schedule is 1 to {MAX_EVERY_HOURS} hours, or off"));
        }
        let key = path.to_string_lossy().to_string();
        self.checkouts.retain(|c| c.path != key || every_hours > 0);
        if every_hours == 0 {
            return Ok(());
        }
        match self.checkouts.iter_mut().find(|c| c.path == key) {
            Some(c) => c.every_hours = every_hours,
            None => self.checkouts.push(Schedule { path: key, every_hours, last_run: 0, last_result: String::new() }),
        }
        Ok(())
    }

    /// The checkouts whose next run is due at `now` (unix seconds); one
    /// never run is due at once.
    pub fn due(&self, now: i64) -> Vec<String> {
        self.checkouts.iter().filter(|c| c.every_hours > 0 && (c.last_run == 0 || now - c.last_run >= i64::from(c.every_hours) * 3600)).map(|c| c.path.clone()).collect()
    }

    pub fn record(&mut self, path: &str, now: i64, result: &Result<ForkSync, SyncError>) {
        if let Some(c) = self.checkouts.iter_mut().find(|c| c.path == path) {
            c.last_run = now;
            c.last_result = match result {
                Ok(s) => s.state.as_str().to_string(),
                Err(e) => format!("error: {e}"),
            };
        }
    }
}

/// `1d`, `12h`, `7d`, `off` (or a number of hours) as hours; 0 is off.
pub fn parse_every(s: &str) -> Result<u32, String> {
    let t = s.trim().to_ascii_lowercase();
    let bad = || format!("{s:?}: give a schedule as 12h, 1d, 7d (at most 30d) or off");
    let hours = match t.as_str() {
        "off" | "0" | "never" => 0,
        "daily" => 24,
        "weekly" => 24 * 7,
        _ => {
            let (n, unit) = t.split_at(t.find(|c: char| !c.is_ascii_digit()).unwrap_or(t.len()));
            let n: u32 = n.parse().map_err(|_| bad())?;
            match unit {
                "" | "h" => n,
                "d" => n.checked_mul(24).ok_or_else(bad)?,
                _ => return Err(bad()),
            }
        }
    };
    if hours > MAX_EVERY_HOURS {
        return Err(bad());
    }
    Ok(hours)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn sh(dir: &Path, args: &[&str]) -> String {
        let out = std::process::Command::new("git").arg("-C").arg(dir).args(args).output().unwrap();
        assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    fn commit(dir: &Path, file: &str) {
        std::fs::write(dir.join(file), file).unwrap();
        sh(dir, &["add", "."]);
        sh(dir, &["-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", file]);
    }

    /// An upstream project, a fork of it, and a checkout of the fork whose
    /// `upstream` remote is the project (fetch-only push URL, as the box
    /// sets it up). The remotes are forge URLs mapped to local bare repos.
    struct Lab {
        _tmp: tempfile::TempDir,
        upstream: PathBuf,
        fork: PathBuf,
        checkout: PathBuf,
        work: PathBuf,
    }

    fn lab() -> Lab {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        let work = root.join("work");
        std::fs::create_dir(&work).unwrap();
        sh(&work, &["init", "-q", "-b", "main"]);
        commit(&work, "a");
        let upstream = root.join("upstream.git");
        let fork = root.join("fork.git");
        sh(&root, &["clone", "-q", "--bare", work.to_str().unwrap(), upstream.to_str().unwrap()]);
        sh(&root, &["clone", "-q", "--bare", upstream.to_str().unwrap(), fork.to_str().unwrap()]);
        sh(&work, &["remote", "add", "up", upstream.to_str().unwrap()]);
        let checkout = root.join("checkout");
        sh(&root, &["clone", "-q", fork.to_str().unwrap(), checkout.to_str().unwrap()]);
        // Forge URLs, as a real checkout has; git reaches the local repos.
        sh(&checkout, &["config", &format!("url.{}.insteadOf", upstream.display()), "https://github.com/org/project.git"]);
        sh(&checkout, &["config", &format!("url.{}.insteadOf", fork.display()), "https://github.com/me/project.git"]);
        sh(&checkout, &["remote", "set-url", "origin", "https://github.com/me/project.git"]);
        sh(&checkout, &["remote", "add", "upstream", "https://github.com/org/project.git"]);
        sh(&checkout, &["remote", "set-url", "--push", "upstream", "DISABLED-push-to-fork-only"]);
        sh(&checkout, &["fetch", "-q", "upstream"]);
        Lab { _tmp: tmp, upstream, fork, checkout, work }
    }

    fn head(bare: &Path) -> String {
        sh(bare, &["rev-parse", "refs/heads/main"])
    }

    #[test]
    fn reads_the_fork_layout() {
        let l = lab();
        let r = fork_remotes(&l.checkout).unwrap();
        assert_eq!((r.upstream.as_str(), r.fork.as_str(), r.branch.as_str()), ("org/project", "me/project", "main"));
        // No upstream remote: not a fork.
        sh(&l.checkout, &["remote", "remove", "upstream"]);
        assert_eq!(fork_remotes(&l.checkout), None);
        assert_eq!(sync_fork(&l.checkout, &[], false).unwrap_err(), SyncError::NotAFork);
    }

    #[test]
    fn fast_forwards_the_fork_and_nothing_else() {
        let l = lab();
        commit(&l.work, "b");
        commit(&l.work, "c");
        sh(&l.work, &["push", "-q", "up", "main"]);
        let local_main = sh(&l.checkout, &["rev-parse", "refs/heads/main"]);
        // A dry run pushes nothing.
        let d = sync_fork(&l.checkout, &[], true).unwrap();
        assert_eq!((d.state, d.behind), (SyncState::WouldUpdate, 2));
        assert_ne!(head(&l.fork), head(&l.upstream));
        let s = sync_fork(&l.checkout, &[], false).unwrap();
        assert_eq!((s.state, s.behind), (SyncState::Updated, 2));
        assert_eq!(head(&l.fork), head(&l.upstream));
        // The checkout's own branch didn't move; its tracking ref did.
        assert_eq!(sh(&l.checkout, &["rev-parse", "refs/heads/main"]), local_main);
        assert_eq!(sh(&l.checkout, &["rev-parse", "refs/remotes/origin/main"]), head(&l.upstream));
        // Again: nothing to do.
        assert_eq!(sync_fork(&l.checkout, &[], false).unwrap().state, SyncState::UpToDate);
    }

    #[test]
    fn a_diverged_fork_is_never_forced() {
        let l = lab();
        commit(&l.work, "upstream-only");
        sh(&l.work, &["push", "-q", "up", "main"]);
        // A commit on the fork's main that upstream doesn't have.
        commit(&l.checkout, "fork-only");
        sh(&l.checkout, &["push", "-q", "origin", "main"]);
        let before = head(&l.fork);
        let e = sync_fork(&l.checkout, &[], false).unwrap_err();
        assert_eq!(e, SyncError::Diverged { branch: "main".into(), ahead: 1, behind: 1 });
        assert!(e.to_string().contains("never forces"), "{e}");
        assert_eq!(head(&l.fork), before, "the fork is unchanged");
    }

    #[test]
    fn a_fork_ahead_needs_nothing() {
        let l = lab();
        commit(&l.checkout, "fork-only");
        sh(&l.checkout, &["push", "-q", "origin", "main"]);
        let before = head(&l.fork);
        assert_eq!(sync_fork(&l.checkout, &[], false).unwrap().state, SyncState::ForkAhead);
        assert_eq!(head(&l.fork), before);
    }

    #[test]
    fn never_pushes_to_the_upstream_project() {
        let l = lab();
        commit(&l.work, "b");
        sh(&l.work, &["push", "-q", "up", "main"]);
        // origin's push URL rewritten to the parent project.
        sh(&l.checkout, &["remote", "set-url", "--push", "origin", "https://github.com/org/project.git"]);
        let up_before = head(&l.upstream);
        let fork_before = head(&l.fork);
        assert!(matches!(sync_fork(&l.checkout, &[], false), Err(SyncError::PushTarget(_))));
        assert_eq!((head(&l.upstream), head(&l.fork)), (up_before, fork_before));
        // A second push URL for another repository is refused too.
        sh(&l.checkout, &["remote", "set-url", "--push", "origin", "https://github.com/me/project.git"]);
        sh(&l.checkout, &["remote", "set-url", "--add", "--push", "origin", "https://github.com/someone/else.git"]);
        assert!(matches!(sync_fork(&l.checkout, &[], false), Err(SyncError::PushTarget(_))));
    }

    #[test]
    fn a_fork_without_the_branch_is_named() {
        let l = lab();
        sh(&l.fork, &["branch", "-m", "main", "trunk"]);
        assert_eq!(sync_fork(&l.checkout, &[], false).unwrap_err(), SyncError::NoBranch { remote: ORIGIN, branch: "main".into() });
    }

    #[test]
    fn schedules_are_set_due_and_recorded() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Schedules::load(dir.path());
        assert_eq!(s, Schedules::default());
        s.set(Path::new("/r/a"), 24).unwrap();
        s.set(Path::new("/r/b"), 1).unwrap();
        assert!(s.set(Path::new("/r/c"), MAX_EVERY_HOURS + 1).is_err());
        assert_eq!(s.due(10), vec!["/r/a".to_string(), "/r/b".to_string()], "never run: due at once");
        s.record("/r/a", 100, &Err(SyncError::NotAFork));
        s.record("/r/b", 100, &Err(SyncError::NotAFork));
        assert!(s.due(100 + 3599).is_empty());
        assert_eq!(s.due(100 + 3600), vec!["/r/b".to_string()]);
        assert!(s.get(Path::new("/r/a")).unwrap().last_result.starts_with("error: "));
        s.save(dir.path()).unwrap();
        let mut back = Schedules::load(dir.path());
        assert_eq!(back, s);
        back.set(Path::new("/r/a"), 0).unwrap();
        assert!(back.get(Path::new("/r/a")).is_none() && back.get(Path::new("/r/b")).is_some());
        assert_eq!(parse_every("1d"), Ok(24));
        assert_eq!(parse_every("12h"), Ok(12));
        assert_eq!(parse_every("off"), Ok(0));
        assert_eq!(parse_every("weekly"), Ok(168));
        assert!(parse_every("31d").is_err() && parse_every("1w").is_err() && parse_every("").is_err());
    }
}
