//! `ligus sandbox status|off|on|rule`: this box's "Run my agents without the
//! sandbox on this device" switch (`ligus_runtime::sandbox_off`), and the
//! workspace Owner's rule for it.
//!
//! - `off` is the box's person's own choice: it needs a terminal and their
//!   presence (their recovery key, `--recovery-words-file`), never a
//!   workspace role, and `--keep` a second confirmation. It covers only that
//!   person's own agents in turns only they started; teammates' turns stay
//!   sandboxed.
//! - `on` needs nothing: it only tightens.
//! - `rule allowed|forbidden` is the workspace Owner's, with a passkey (the
//!   hand-off to their desktop or phone, or their recovery key).
//!
//! On Windows, `ligus doctor` points at WSL2 with bubblewrap, the supported
//! way to run local agents there ([`wsl_check`]).

use std::path::Path;

use anyhow::Result;
use ligus_runtime::executor::OffGuard;
use ligus_runtime::sandbox_off::{self, Loaded, OffOptions, OffSwitch};

use crate::checks::{Check, Report};
use crate::problem::{Problem, EXIT_HUMAN, EXIT_REFUSED, EXIT_USAGE};
use crate::{uuid_of_room, Config};

fn problem(exit: i32, code: &'static str, message: impl Into<String>, fix: Option<&str>) -> anyhow::Error {
    anyhow::Error::new(Problem { exit, code, message: message.into(), fix: fix.map(str::to_string) })
}

fn now_ms() -> i64 {
    (time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000) as i64
}

/// Set up this host's switch at start (`ligus serve`, `ligus worker`): a
/// setting that doesn't verify, or one set until a restart before this
/// start, is removed, and the log says so.
pub fn configure_switch(data_dir: &Path, device_id: uuid::Uuid, host: &str) {
    let store = ligus_runtime::secret_store::for_data_dir(data_dir);
    match sandbox_off::configure(data_dir, device_id, store) {
        sandbox_off::Startup::On(sw) => {
            eprintln!(
                "{host}: agents of this box's person run without the sandbox in turns only they start ({}; `ligus sandbox on` turns it back on)",
                guard_words(ligus_runtime::executor::off_guard())
            );
            if sw.keep {
                eprintln!("{host}: kept off since {}", when(sw.set_at_ms));
            }
        }
        sandbox_off::Startup::Ended => eprintln!("{host}: the sandbox is back on (it was off until this restart)"),
        sandbox_off::Startup::Reset(why) => eprintln!("{host}: the sandbox is back on: the off-switch's setting didn't verify ({why})"),
        sandbox_off::Startup::Sandboxed => {}
    }
}

fn when(ms: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(ms) * 1_000_000)
        .ok()
        .and_then(|t| t.format(&time::format_description::well_known::Rfc3339).ok())
        .unwrap_or_else(|| ms.to_string())
}

fn guard_words(g: OffGuard) -> &'static str {
    match g {
        OffGuard::DataDirGuard => "Ligus's own data stays guarded",
        OffGuard::Unguarded => "no protection at all on this host: an agent could read every workspace's keys and messages here",
    }
}

/// The switch in this data dir, as a fresh process reads it (a switch set
/// "until restart" by a running host still reads as on: it is that host's).
fn read_switch(cfg: &Config, device_id: uuid::Uuid) -> Loaded {
    let store = ligus_runtime::secret_store::for_data_dir(&cfg.data_dir);
    let key = sandbox_off::mac_key(store.as_ref(), false).ok().flatten();
    sandbox_off::read(&cfg.data_dir, key.as_deref().map(|k| &k[..]), device_id, i64::MIN)
}

/// The status lines and checks (`ligus sandbox status`, `ligus doctor`).
pub fn status_checks(cfg: &Config, svc: Option<&ligus_runtime::ChatService>, r: &mut Report) -> Option<OffSwitch> {
    let guard = ligus_runtime::executor::off_guard();
    let Some(svc) = svc else {
        r.add(Check::ok("sandbox.switch", "off-switch", "sandboxed (no workspace on this data dir)"));
        return None;
    };
    let sw = match read_switch(cfg, svc.device_id()) {
        Loaded::On(sw) => sw,
        Loaded::Tampered(why) => {
            r.add(Check::warn("sandbox.switch", "off-switch", format!("sandboxed: the setting didn't verify ({why}) and is removed at the next start")));
            return None;
        }
        Loaded::Absent | Loaded::Ended => {
            r.add(Check::ok("sandbox.switch", "off-switch", "sandboxed: agents run in the sandbox (the default)"));
            return None;
        }
    };
    let how_long = if sw.keep { "kept off until turned back on" } else { "off until this box's serve or worker restarts" };
    let scope = if sw.shared_workspaces { "solo workspaces and shared ones the Owner allows" } else { "only workspaces where that person is the only member" };
    let whose = match sw.person {
        Some(account) => {
            let ws = (!cfg.room.is_empty()).then(|| uuid_of_room(&cfg.room));
            let name = ws.and_then(|w| svc.member_of_account(w, account)).unwrap_or_else(|| format!("account {}", &account.to_string()[..8]));
            format!("{name}'s")
        }
        None => "this device's person's".to_string(),
    };
    let mut notes = vec![
        format!("set {} ({}), {how_long}", when(sw.set_at_ms), sw.via),
        format!("applies to: {whose} own agents, in turns only they started, in {scope}; never other people's agents or turns"),
        format!("on this host: {}", guard_words(guard)),
        "Guarded mode and a locked-down chat always keep the sandbox on".into(),
    ];
    let shared_here = svc.device_has_shared_workspace();
    if let Some(limit) = sandbox_off::unguarded_limit(guard, shared_here) {
        notes.push(format!("not applied in any workspace now: {limit}"));
    }
    let c = match guard {
        OffGuard::DataDirGuard => Check::warn("sandbox.switch", "off-switch", "UNSANDBOXED: your own agents run without the sandbox here"),
        OffGuard::Unguarded => Check::warn("sandbox.switch", "off-switch", "UNSANDBOXED, no protection at all: your own agents run with no sandbox here"),
    };
    r.add(c.notes(notes).fix("ligus sandbox on"));
    if !cfg.room.is_empty() {
        let ws = uuid_of_room(&cfg.room);
        let allows = ligus_core::sandbox::UnsandboxedTurns::allows(svc.unsandboxed_turns_rule(ws));
        r.add(if allows {
            Check::ok("sandbox.rule", "workspace rule", format!("{}: the Owner allows members to run their own agents without the sandbox", cfg.room))
        } else {
            Check::ok("sandbox.rule", "workspace rule", format!("{}: the Owner forbids it; this box's turns there stay sandboxed", cfg.room))
        });
    }
    Some(sw)
}

/// `ligus sandbox status [--json]`.
pub fn cmd_status(cfg: &Config, json: bool) -> Result<()> {
    let svc = crate::open_service(cfg).ok();
    let mut r = Report::new("sandbox status");
    let s = ligus_runtime::executor::sandbox_status();
    r.add(Check::ok("sandbox.tier", "agent sandbox", format!("{}: {}", s.tier(), s.summary)));
    let sw = status_checks(cfg, svc.as_ref(), &mut r);
    if sw.is_none() {
        r.next("ligus sandbox off   (in your own terminal, with your recovery key)");
    }
    if json {
        let mut v = r.to_json(0);
        if let Some(o) = v.as_object_mut() {
            o.insert(
                "result".into(),
                serde_json::json!({
                    "unsandboxed": sw.is_some(),
                    "keep": sw.as_ref().is_some_and(|s| s.keep),
                    "sharedWorkspaces": sw.as_ref().is_some_and(|s| s.shared_workspaces),
                    "setAt": sw.as_ref().map(|s| when(s.set_at_ms)),
                    "guard": match ligus_runtime::executor::off_guard() { OffGuard::DataDirGuard => "data-dir-guard", OffGuard::Unguarded => "off" },
                }),
            );
        }
        println!("{v}");
    } else {
        for c in &r.checks {
            println!("{}: {}", c.title, c.detail);
            for n in &c.notes {
                println!("  - {n}");
            }
        }
    }
    Ok(())
}

/// `ligus sandbox on [--json]`: the sandbox back on. Nothing to confirm.
pub fn cmd_on(cfg: &Config, json: bool) -> Result<()> {
    sandbox_off::turn_on_in(&cfg.data_dir, now_ms())?;
    let mut r = Report::new("sandbox on");
    r.add(Check::ok("sandbox.switch", "off-switch", "sandboxed: agents run in the sandbox again (from their next turn)"));
    if json {
        println!("{}", r.to_json(0));
    } else {
        println!("The sandbox is on: agents on this box run sandboxed from their next turn.");
    }
    Ok(())
}

/// What `ligus sandbox off` asks for.
pub struct OffArgs {
    pub keep: bool,
    pub shared_workspaces: bool,
    pub words: Option<String>,
    pub json: bool,
}

/// `ligus sandbox off [--keep] [--shared-workspaces] --recovery-words-file PATH`.
pub fn cmd_off(cfg: &Config, a: OffArgs) -> Result<()> {
    // A person, at their own terminal: never a script or an agent running
    // as them without one.
    if !crate::link_io::interactive() {
        return Err(problem(
            EXIT_HUMAN,
            "terminal",
            "turning the sandbox off needs its person at a terminal",
            Some("run `ligus sandbox off` yourself, in your own terminal"),
        ));
    }
    let svc = crate::open_service(cfg)?;
    let device = svc.device_id();
    let guard = ligus_runtime::executor::off_guard();
    if guard == OffGuard::Unguarded && svc.device_has_shared_workspace() {
        return Err(problem(
            EXIT_REFUSED,
            "unguarded",
            format!(
                "this host can't keep Ligus's own data out of an unsandboxed agent's reach ({}), and a workspace on it has other members: \
                 their keys and messages would be readable",
                ligus_runtime::executor::sandbox_status().tier()
            ),
            Some(if cfg!(windows) {
                "run your agents in WSL2 with bubblewrap (ligus doctor prints the steps)"
            } else {
                "use the bubblewrap tier (ligus doctor says what's missing)"
            }),
        ));
    }
    let opts = OffOptions { keep: a.keep, shared_workspaces: a.shared_workspaces };
    eprintln!("{}", sandbox_off::warning(guard, sandbox_off::device_word()));
    let Some(words) = a.words else {
        return Err(problem(
            EXIT_HUMAN,
            "presence_needed",
            "turning the sandbox off needs your presence: your recovery key on this box",
            Some("ligus sandbox off --recovery-words-file PATH (or, on a desktop, Settings > Sandbox in the app)"),
        ));
    };
    if a.keep && !crate::devices_cmd::confirm_on_tty("Keep it off until you turn it back on (Ligus reminds you every 7 days)? [y/N] ")? {
        return Err(problem(EXIT_USAGE, "not_confirmed", "not confirmed: the sandbox stays on", None));
    }
    let mut nonce = [0u8; 16];
    getrandom::fill(&mut nonce).map_err(|e| anyhow::anyhow!(e.to_string()))?;
    let challenge = sandbox_off::presence_challenge(device, opts, &nonce);
    let key = crate::secret_arg::recovery_key_from_file(Path::new(&words))?;
    let assertion = key.assert(&challenge);
    drop(key);
    let who = svc
        .verify_local_presence(&challenge, &assertion)
        .map_err(|e| problem(EXIT_REFUSED, "presence", format!("not your presence on this box: {e}"), None))?;
    // A box has no person of its own: the switch is for the person whose
    // key this was. On a person's own CLI device, for that device's person.
    let person = (svc.author().kind == ligus_core::ActorKind::Service).then_some(who.account);
    let store = ligus_runtime::secret_store::for_data_dir(&cfg.data_dir);
    let sw = sandbox_off::turn_off_in(&cfg.data_dir, store.as_ref(), device, opts, who.via, person, now_ms()).map_err(|e| anyhow::anyhow!(e))?;
    let mut r = Report::new("sandbox off");
    status_checks(cfg, Some(&svc), &mut r);
    r.next("ligus sandbox on");
    if a.json {
        println!("{}", r.to_json(0));
    } else {
        let how_long = if sw.keep { "until you turn it back on (ligus sandbox on)" } else { "until this box's serve or worker restarts" };
        println!("Your own agents now run without the sandbox on this box, in turns only you start, {how_long}.");
        if person.is_some() {
            println!("(This box has no person of its own: it is for your turns, as the person whose key this was.)");
        }
        println!("{}", guard_words(guard));
    }
    Ok(())
}

/// `ligus sandbox rule allowed|forbidden`: the workspace Owner's rule.
pub fn cmd_rule(cfg: &Config, rule: Option<&str>, words: Option<&str>, handoff: Option<std::time::Duration>, json: bool) -> Result<()> {
    let rule = match rule {
        Some("allowed") => ligus_core::sandbox::UnsandboxedTurns::Allowed,
        Some("forbidden") => ligus_core::sandbox::UnsandboxedTurns::Forbidden,
        _ => return Err(problem(EXIT_USAGE, "usage", "usage: ligus sandbox rule allowed|forbidden", None)),
    };
    let ws = uuid_of_room(&cfg.room);
    let rt = crate::rt_current()?;
    let _ = rt.block_on(crate::sync_once(cfg));
    let mut svc = crate::open_service(cfg)?;
    let presence = crate::handoff::install_for_command(cfg, &mut svc, words, handoff)?;
    let res = svc.set_unsandboxed_turns_rule(ws, rule);
    if let Err(e) = res {
        let err = anyhow::anyhow!(e.to_string());
        return Err(match &presence {
            Some(p) => p.explain(err, "ligus sandbox rule", "confirm with your passkey in the desktop app, or pass --recovery-words-file"),
            None => problem(EXIT_REFUSED, "refused", err.to_string(), Some("the workspace Owner sets this, with a passkey")),
        });
    }
    drop(svc);
    let _ = rt.block_on(crate::sync_once(cfg));
    let mut r = Report::new("sandbox rule");
    let text = match rule {
        ligus_core::sandbox::UnsandboxedTurns::Forbidden => "forbidden: every device runs agents sandboxed in this workspace",
        _ => "allowed: members may run their own agents without the sandbox on their own devices",
    };
    r.add(Check::ok("sandbox.rule", "workspace rule", text));
    if json {
        println!("{}", r.to_json(0));
    } else {
        println!("Unsandboxed turns in {}: {text}", cfg.room);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Windows: WSL2 with bubblewrap
// ---------------------------------------------------------------------------

/// What `wsl.exe` says about this PC.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(not(windows), allow(dead_code))]
pub enum Wsl {
    /// No WSL at all.
    Missing,
    /// WSL, but no distribution running as version 2.
    NoV2Distro,
    /// A WSL 2 distribution (its name).
    V2(String),
}

/// Parse `wsl.exe --list --verbose` output (already decoded from UTF-16).
#[cfg_attr(not(windows), allow(dead_code))]
pub fn parse_wsl_list(text: &str) -> Wsl {
    let mut any = false;
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.trim_start_matches('*').split_whitespace().collect();
        if cols.len() < 3 {
            continue;
        }
        any = true;
        if cols[cols.len() - 1] == "2" {
            return Wsl::V2(cols[0].to_string());
        }
    }
    if any {
        Wsl::NoV2Distro
    } else {
        Wsl::Missing
    }
}

/// The exact steps for running local agents in WSL2 on this PC.
pub fn wsl_steps(w: &Wsl) -> Vec<String> {
    let mut v = Vec::new();
    match w {
        Wsl::Missing => v.push("in PowerShell as Administrator: wsl --install -d Ubuntu (then restart and finish the Ubuntu setup)".into()),
        Wsl::NoV2Distro => v.push("in PowerShell: wsl --set-default-version 2, then wsl --install -d Ubuntu (or wsl --set-version <distro> 2)".into()),
        Wsl::V2(d) => v.push(format!("WSL 2 is ready ({d}): open it with `wsl -d {d}`")),
    }
    v.push("in WSL: sudo apt-get install -y bubblewrap".into());
    v.push("in WSL: curl -fsSL https://raw.githubusercontent.com/langstroth-ai/ligus/main/install.sh | sh   (the Linux ligus CLI)".into());
    v.push("in WSL: ligus admit request, have an Admin approve it, then ligus admit redeem <code>".into());
    v.push("in WSL: ligus worker   (keep your repositories in the WSL file system, e.g. ~/src)".into());
    v.push("in WSL: ligus doctor   (agent sandbox: bwrap)".into());
    v
}

/// The WSL2 check for `ligus doctor` on Windows.
pub fn wsl_check() -> Check {
    let w = probe_wsl();
    let steps = wsl_steps(&w);
    let detail = match &w {
        Wsl::V2(d) => format!("WSL 2 ({d}) found: run local agents there with bubblewrap"),
        Wsl::NoV2Distro => "WSL found, but no distribution runs as WSL 2".into(),
        Wsl::Missing => "WSL is not installed".into(),
    };
    Check::warn("sandbox.wsl", "WSL2", detail).notes(steps).fix("run CLI agents in WSL2 with bubblewrap (the steps above); native Windows has no agent sandbox")
}

#[cfg(windows)]
fn probe_wsl() -> Wsl {
    let out = std::process::Command::new("wsl.exe").args(["--list", "--verbose"]).output();
    match out {
        Ok(o) if o.status.success() => {
            let u16s: Vec<u16> = o.stdout.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
            let text = String::from_utf16_lossy(&u16s).replace('\0', "");
            parse_wsl_list(&text)
        }
        _ => Wsl::Missing,
    }
}

#[cfg(not(windows))]
fn probe_wsl() -> Wsl {
    Wsl::Missing
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wsl_list_is_read() {
        let v2 = "  NAME      STATE           VERSION\n* Ubuntu    Running         2\n  Legacy    Stopped         1\n";
        assert_eq!(parse_wsl_list(v2), Wsl::V2("Ubuntu".into()));
        let v1 = "  NAME      STATE           VERSION\n* Debian    Stopped         1\n";
        assert_eq!(parse_wsl_list(v1), Wsl::NoV2Distro);
        assert_eq!(parse_wsl_list(""), Wsl::Missing);
    }

    #[test]
    fn doctor_prints_the_wsl2_steps() {
        for w in [Wsl::Missing, Wsl::NoV2Distro, Wsl::V2("Ubuntu".into())] {
            let s = wsl_steps(&w).join("\n");
            assert!(s.contains("bubblewrap") && s.contains("ligus worker") && s.contains("ligus admit request"), "{s}");
        }
        assert!(wsl_steps(&Wsl::Missing)[0].contains("wsl --install"));
        assert!(wsl_steps(&Wsl::NoV2Distro)[0].contains("--set-default-version 2"));
    }
}
