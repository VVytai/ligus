//! Access grants on the host that applies them (agent access requests).
//!
//! A grant is a settled access card this device posted (`flow::access`).
//! There is no separate record of it: the host derives every grant from
//! its own fold, its own policy and its own clock each time it needs one,
//! so the ledger is always rebuilt from the chat log, and nothing a turn
//! writes can add one. The only device-local state is the set of grants
//! this device's person dropped here (`access_grant_drops`).
//!
//! A chat grant applies to a later turn only while all of these hold: not
//! revoked by its grantor, not dropped here, within its 7 days on this
//! host's clock, the chat not archived, the grantor still a member at
//! Contributor or above, the device that signed the allow not revoked, no
//! lockdown raised in the chat and Guarded mode not switched on since it
//! was given (a lockdown that is cleared again doesn't bring it back), and
//! the turn is the same agent's on this host with every person behind it
//! the grantor.

use std::collections::BTreeSet;

use ligus_core::flow::access::{self, AccessGrant, GrantScope};
use ligus_core::{workspace_config_session_id, ChatSession, SessionEvent, WorkspaceRole};
use serde::Serialize;
use uuid::Uuid;

use super::{ChatError, ChatService, Result};

/// `LIGUS_ACCESS_GRANTS=accept`: a headless host (`ligus serve`,
/// `ligus worker`) applies access grants from people using its agents who
/// aren't its own person. Off by default. The desktop keeps its own switch
/// (Settings → Guards).
pub const ACCESS_GRANTS_ENV: &str = "LIGUS_ACCESS_GRANTS";

/// Whether this headless host accepts grants from other people
/// ([`ACCESS_GRANTS_ENV`]).
pub fn accept_from_others_env() -> bool {
    ligus_core::names::var(ACCESS_GRANTS_ENV).is_ok_and(|v| v.trim().eq_ignore_ascii_case("accept"))
}

/// A lockdown or Guarded mode recorded this long before a grant was given
/// still ends it (the raiser's clock may run behind the host's).
const CLOCK_SKEW_MS: i64 = 10 * 60 * 1000;

/// One access grant as a list shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GrantRow {
    pub workspace_id: String,
    pub chat_id: String,
    pub chat_title: String,
    /// The card's id: what a revoke or a drop names.
    pub grant_id: String,
    pub agent_name: String,
    /// `turn` or `chat`.
    pub scope: &'static str,
    /// Ligus's words for each item ("Reach www.amazon.com (site: amazon.com)").
    pub items: Vec<String>,
    pub grantor_id: String,
    pub grantor_name: String,
    pub host_device_id: String,
    pub given_at_ms: i64,
    /// When a chat grant lapses (0 for a turn grant).
    pub expires_at_ms: i64,
    /// Still applies to new turns (a chat grant) on its host.
    pub in_force: bool,
    /// Why it no longer applies, when it doesn't.
    pub ended: Option<&'static str>,
    /// This device applies it.
    pub held_here: bool,
    /// This device's person gave it.
    pub mine: bool,
}

impl ChatService {
    /// Why `g` (on `session`) no longer applies on this host at `now`, if
    /// it doesn't. `drops` are this device's drops in the workspace.
    pub fn access_ended(&self, session: &ChatSession, g: &AccessGrant, now: i64, drops: &BTreeSet<Uuid>) -> Option<&'static str> {
        if g.revoked {
            return Some("revoked");
        }
        if drops.contains(&g.ask_id) {
            return Some("dropped on its host");
        }
        if g.scope == GrantScope::Turn {
            return Some("its turn ended");
        }
        if now >= g.expires_at_ms() {
            return Some("expired");
        }
        if session.archived {
            return Some("the chat was archived");
        }
        if session.guards.lockdown_active() {
            return Some("the chat is locked down");
        }
        if session.guards.dearth_on().is_some() {
            return Some("Guarded mode is on");
        }
        match session.members.iter().find(|m| m.id == g.grantor) {
            Some(m) if m.role.rank() >= WorkspaceRole::Contributor.rank() => {}
            _ => return Some("its grantor is no longer a member who can allow it"),
        }
        let ws = session.workspace_id;
        let config = self.load_in(ws, workspace_config_session_id(ws)).ok().flatten();
        if let (Some(c), Some(d)) = (&config, g.answer_device) {
            if c.guards.revoked_devices.contains(&d) {
                return Some("the device that allowed it was revoked");
            }
        }
        if self.guard_raised_since(ws, session.id, g.posted_at_ms - CLOCK_SKEW_MS) {
            return Some("a lockdown or Guarded mode ended it");
        }
        None
    }

    /// Whether a lockdown of `chat` was raised, or Guarded mode switched
    /// on, at or after `since_ms` (any copy on this device's config log;
    /// a later clear doesn't undo it).
    fn guard_raised_since(&self, workspace_id: Uuid, chat: Uuid, since_ms: i64) -> bool {
        let Ok(envs) = self.store.list_copies_in(workspace_id, workspace_config_session_id(workspace_id)) else { return true };
        envs.iter().any(|e| {
            let at = e.actor_stamp.as_ref().map(|s| (s.recorded_at.inner().unix_timestamp_nanos() / 1_000_000) as i64).unwrap_or(i64::MAX);
            let relevant = match &e.payload {
                SessionEvent::ChatLockdownRaised { chat_id, .. } => *chat_id == chat,
                SessionEvent::DearthModeChanged { dearth } => dearth.enabled,
                _ => false,
            };
            relevant && at >= since_ms
        })
    }

    /// The chat grants in force for a turn of `agent_key` on this device in
    /// `chat`, started by `people` (every person behind the turn, the
    /// grantor alone qualifies).
    pub fn access_in_force(&self, workspace_id: Uuid, chat: Uuid, agent_key: &str, people: &[String], now: i64) -> Result<Vec<AccessGrant>> {
        let Some(session) = self.load_in(workspace_id, chat)? else { return Ok(Vec::new()) };
        let me = self.device_id;
        let drops = self.store.dropped_access_grants(workspace_id)?;
        let mut out = Vec::new();
        for st in session.flow.asks.values() {
            let Some(g) = access::grant_of(st) else { continue };
            if g.host != me || g.scope != GrantScope::Chat || g.agent_key != agent_key {
                continue;
            }
            if people.is_empty() || people.iter().any(|p| *p != g.grantor) {
                continue;
            }
            if self.access_ended(&session, &g, now, &drops).is_some() {
                continue;
            }
            out.push(g);
        }
        Ok(out)
    }

    /// Whether the grant on card `ask_id` still applies to a running turn
    /// here: not revoked, not dropped, and the chat neither locked down nor
    /// under Guarded mode. What a running turn watches to take it back at
    /// once. Anything it can't read is a no.
    pub fn access_still_granted(&self, workspace_id: Uuid, chat: Uuid, ask_id: Uuid) -> bool {
        let Ok(Some(session)) = self.load_in(workspace_id, chat) else { return false };
        let Some(g) = session.flow.asks.get(&ask_id).and_then(access::grant_of) else { return false };
        let dropped = self.store.dropped_access_grants(workspace_id).map(|d| d.contains(&ask_id)).unwrap_or(true);
        !g.revoked && !dropped && !session.guards.lockdown_active() && session.guards.dearth_on().is_none()
    }

    /// Every access grant this device holds (it posted the card) or this
    /// device's person gave, newest first, in `workspace_id` or all.
    pub fn access_grants(&self, workspace_id: Option<Uuid>, now: i64) -> Result<Vec<GrantRow>> {
        let me = self.author.id.clone();
        self.access_grants_for(workspace_id, now, &me)
    }

    /// [`Self::access_grants`] for `person` (a phone's person on a box):
    /// the grants this device holds, and the ones `person` gave.
    pub fn access_grants_for(&self, workspace_id: Option<Uuid>, now: i64, person: &str) -> Result<Vec<GrantRow>> {
        let me = self.device_id;
        let my_id = person.to_string();
        let mut out = Vec::new();
        for session_id in self.store.list_session_ids()? {
            let Ok(Some(session)) = self.load(session_id) else { continue };
            if workspace_id.is_some_and(|w| w != session.workspace_id) {
                continue;
            }
            let mut drops: Option<BTreeSet<Uuid>> = None;
            for st in session.flow.asks.values() {
                let Some(g) = access::grant_of(st) else { continue };
                let held_here = g.host == me;
                let mine = g.grantor == my_id;
                if !held_here && !mine {
                    continue;
                }
                let drops = match &drops {
                    Some(d) => d,
                    None => drops.insert(self.store.dropped_access_grants(session.workspace_id)?),
                };
                let ended = self.access_ended(&session, &g, now, drops);
                let name = |id: &str| session.members.iter().find(|m| m.id == id).map(|m| ligus_proto::names::clean_display_name(&m.actor.display_name)).unwrap_or_else(|| id.to_string());
                let agent_name = ligus_core::flow::agent_from_key(&g.agent_key)
                    .and_then(|a| session.workspace_agents.iter().find(|x| x.id == a))
                    .map(|a| ligus_proto::names::clean_display_name(&a.name))
                    .unwrap_or_else(|| "Ligus".into());
                out.push(GrantRow {
                    workspace_id: session.workspace_id.to_string(),
                    chat_id: session.id.to_string(),
                    chat_title: session.title.clone(),
                    grant_id: g.ask_id.to_string(),
                    agent_name,
                    scope: if g.scope == GrantScope::Chat { "chat" } else { "turn" },
                    items: g.items.iter().map(|i| i.line()).collect(),
                    grantor_name: name(&g.grantor),
                    grantor_id: g.grantor.clone(),
                    host_device_id: g.host.to_string(),
                    given_at_ms: st.answered_by.first().map(|v| v.at_ms).unwrap_or(g.posted_at_ms),
                    expires_at_ms: if g.scope == GrantScope::Chat { g.expires_at_ms() } else { 0 },
                    in_force: ended.is_none(),
                    ended,
                    held_here,
                    mine,
                });
            }
        }
        out.sort_by_key(|r| std::cmp::Reverse(r.given_at_ms));
        Ok(out)
    }

    /// Drop the grant on card `ask_id` on this device (its host): it never
    /// applies here again. Only a grant this device holds.
    pub fn drop_access_grant(&self, workspace_id: Uuid, ask_id: Uuid) -> Result<()> {
        let held = self.access_grants(Some(workspace_id), ligus_core::flow::now_ms())?.into_iter().any(|r| r.held_here && r.grant_id == ask_id.to_string());
        if !held {
            return Err(ChatError::NotFound("no such access grant on this device".into()));
        }
        self.store.drop_access_grant(workspace_id, ask_id)?;
        Ok(())
    }

    /// Whether this host is `member`'s own machine: a person's own device
    /// (desktop, `lt`, their own CLI, or a box that signs as them). A box
    /// that is its own member (`ligus serve`, `ligus worker`) has no person
    /// of its own, so it is nobody's here: like any other member's machine,
    /// it applies grants only when its operator opted in
    /// (`LIGUS_ACCESS_GRANTS=accept`), and then never the shell, a path or a
    /// credential.
    pub fn access_host_is_own(&self, _session: &ChatSession, member: &str, _agent_id: Option<Uuid>) -> bool {
        !member.is_empty() && self.author.kind == ligus_core::ActorKind::Human && self.author.id == member
    }
}
