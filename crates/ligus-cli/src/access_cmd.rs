//! `ligus access …`: the access agents were given on access cards (agent
//! access requests), from a person's own CLI device or a box. Listing is
//! read-only. Revoking (the grantor's signed answer: every host stops
//! applying it) and dropping (this device stops applying a grant it holds;
//! nothing is written) need a yes at the terminal (`/dev/tty`), like every
//! answer from this CLI. Allowing access is never done here: an access card
//! is answered in the desktop app (a 2-second hold, or the passkey) or on
//! the phone (Face ID).

use anyhow::Result;
use ligus_runtime::chat_service::GrantRow;
use serde_json::json;
use uuid::Uuid;

use crate::checks::{Check, Report};
use crate::problem::{EXIT_ERROR, EXIT_HUMAN, EXIT_NOT_FOUND, EXIT_OK, EXIT_REFUSED, EXIT_USAGE};
use crate::{open_service, Config};

/// The flags `ligus access` reads.
#[derive(Debug, Default, Clone)]
pub struct Flags {
    pub chat: Option<String>,
    pub json: bool,
}

pub const USAGE: &str = "usage: ligus access [list] [--chat ID] [--json] | revoke <grant-id> [--json] | drop <grant-id> [--json]";

fn finish(report: Report, code: i32, json_out: bool, extra: Option<serde_json::Value>) -> Result<()> {
    if json_out {
        let mut j = report.to_json(code);
        j["schema"] = json!("ligus.agent-deploy.v1");
        if let Some(x) = extra {
            j["grants"] = x;
        }
        println!("{j}");
    } else {
        for c in &report.checks {
            eprintln!("{}", Report::check_text(c));
        }
    }
    if code != EXIT_OK {
        std::process::exit(code);
    }
    Ok(())
}

fn line(r: &GrantRow) -> String {
    let state = match r.ended {
        None => "in force".to_string(),
        Some(why) => format!("ended: {why}"),
    };
    let whose = match (r.mine, r.held_here) {
        (true, true) => "you allowed it; this device applies it",
        (true, false) => "you allowed it",
        (false, _) => "this device applies it",
    };
    format!(
        "{}  {} for this {} in {:?} by {} ({state}; {whose})\n    {}",
        r.grant_id,
        r.agent_name,
        r.scope,
        r.chat_title,
        r.grantor_name,
        r.items.join("; ")
    )
}

/// `ligus access …` (the words after `access`).
pub fn run(cfg: &Config, positional: &[&String], f: &Flags) -> Result<()> {
    let sub = positional.first().map(|s| s.as_str());
    let mut svc = open_service(cfg)?;
    let now = ligus_core::flow::now_ms();
    let mut rows = svc.access_grants(None, now)?;
    if let Some(c) = &f.chat {
        let id = Uuid::parse_str(c.trim()).map_err(|_| crate::help::usage_error(format!("--chat is an id, not {c:?}")))?;
        rows.retain(|r| r.chat_id == id.to_string());
    }
    match sub {
        Some("list") | None => {
            let mut r = Report::new("access list");
            r.add(Check::ok("access.grants", "Access given to agents", format!("{} grants, {} in force", rows.len(), rows.iter().filter(|r| r.in_force).count())));
            if !f.json {
                for g in &rows {
                    println!("{}", line(g));
                }
            }
            finish(r, EXIT_OK, f.json, Some(serde_json::to_value(&rows)?))
        }
        Some("revoke") | Some("drop") => {
            let sub = sub.unwrap_or_default();
            let mut r = Report::new(&format!("access {sub}"));
            let id = positional.get(1).map(|s| s.as_str()).unwrap_or("");
            let Ok(gid) = Uuid::parse_str(id.trim()) else {
                r.add(Check::fail("access.usage", "Which grant", USAGE));
                return finish(r, EXIT_USAGE, f.json, None);
            };
            let Some(row) = rows.iter().find(|g| g.grant_id == gid.to_string()).cloned() else {
                r.add(Check::fail("access.found", "The grant", format!("no access grant {gid} here")).fix("ligus access list"));
                return finish(r, EXIT_NOT_FOUND, f.json, None);
            };
            let revoke = sub == "revoke";
            if revoke && !row.mine {
                r.add(Check::fail("access.grantor", "Yours to revoke", "only the person who allowed it can revoke it everywhere").fix(if row.held_here { "ligus access drop <grant-id> stops it on this device" } else { "ask the person who allowed it" }));
                return finish(r, EXIT_REFUSED, f.json, None);
            }
            if !revoke && !row.held_here {
                r.add(Check::fail("access.held", "Held here", "this device doesn't apply that grant").fix("ligus access revoke <grant-id> (if you allowed it)"));
                return finish(r, EXIT_REFUSED, f.json, None);
            }
            let ask = if revoke {
                format!("Revoke the access you gave {} ({}) everywhere?", row.agent_name, row.items.join("; "))
            } else {
                format!("Stop applying {}'s access ({}) on this device?", row.agent_name, row.items.join("; "))
            };
            if !crate::hook_cmd::confirm_tty(&ask) {
                r.add(Check::fail("access.confirm", "Your yes", "this needs your yes at the terminal (/dev/tty)").fix("run it yourself in a terminal, or use Settings → Guards in the Ligus app"));
                return finish(r, EXIT_HUMAN, f.json, None);
            }
            let (Ok(chat), Ok(ws)) = (Uuid::parse_str(&row.chat_id), Uuid::parse_str(&row.workspace_id)) else {
                r.add(Check::fail("access.found", "The grant", "unreadable grant"));
                return finish(r, EXIT_ERROR, f.json, None);
            };
            let done = if revoke { svc.revoke_access(chat, ws, gid).map(|e| format!("revoked (event {})", e.event_id)) } else { svc.drop_access_grant(ws, gid).map(|_| "dropped on this device".to_string()) };
            match done {
                Ok(m) => {
                    r.add(Check::ok(&format!("access.{sub}"), "Done", m));
                    finish(r, EXIT_OK, f.json, None)
                }
                Err(ligus_runtime::chat_service::ChatError::Unauthorized(why)) => {
                    r.add(Check::fail(&format!("access.{sub}"), "Done", why));
                    finish(r, EXIT_REFUSED, f.json, None)
                }
                Err(e) => {
                    r.add(Check::fail(&format!("access.{sub}"), "Done", e.to_string()));
                    finish(r, EXIT_ERROR, f.json, None)
                }
            }
        }
        Some(other) => Err(crate::help::usage_error(format!("unknown `ligus access {other}`: {USAGE}"))),
    }
}
