//! Who and where, for the phone: people (the workspace roster with avatars),
//! channels, and one chat's details — the desktop's right-hand panel (People,
//! Tools → answering runtime + agents, Context, Workflows, Skills/Vaults),
//! read-only. Contract: `docs/ios-app.md`.
//!
//! Avatars ride the synced roster as bounded `data:image/…` URLs (members on
//! `MemberAdded`, agents on `AgentRosterUpdated`); they are sent only on
//! `/v1/people`, `/v1/agents` and chat details, never per chat row, so a chat
//! list stays small. A chat row names its recent speakers by id instead.

use ligus_runtime::display::shown;
use std::collections::HashSet;
use std::sync::Arc;

use axum::extract::{Path, State};
use axum::Json;
use ligus_core::context_budget::{model_context_window, token_estimator};
use ligus_core::{
    ChatSession, HostKind, MessageRole, Timestamp, WorkspaceAgent, WorkspaceHost, WorkspaceMember,
    WorkspaceRuntime,
};
use serde_json::{json, Value};

use super::api::{agent_dto, hosts_and_agents, load_chat, ApiResult};
use super::Shared;

type S = State<Arc<Shared>>;

/// How many workflow runs chat details lists (newest first).
const RECENT_RUNS: usize = 10;

fn camel<T: serde::Serialize>(v: &T) -> Value {
    serde_json::to_value(v).unwrap_or(Value::Null)
}

fn clip(s: &str, n: usize) -> String {
    let s = s.trim();
    if s.chars().count() <= n {
        s.to_string()
    } else {
        format!(
            "{}…",
            s.chars().take(n.saturating_sub(1)).collect::<String>()
        )
    }
}

fn non_empty(s: Option<&String>) -> Option<&String> {
    s.filter(|v| !v.trim().is_empty())
}

/// An avatar the phone may draw: only an inline `data:image/` URL. The roster
/// is synced, so anything else came from another member's client and would
/// make the phone fetch a remote URL on render.
fn inline_avatar(s: Option<&String>) -> Option<&String> {
    s.filter(|v| {
        v.trim_start()
            .get(..11)
            .is_some_and(|p| p.eq_ignore_ascii_case("data:image/"))
    })
}

// ── Agents: avatar + where it runs ─────────────────────────────────────────

/// Where an agent runs, as the desktop's host badge says it: `ownerDevice`
/// (no host: its owner's own machine), `thisHost` (this `ligus serve` box),
/// `worker` or `device` (another registered host).
fn host_kind(
    s: &Shared,
    a: &WorkspaceAgent,
    hosts: &[WorkspaceHost],
) -> (&'static str, Option<bool>) {
    if a.host_id.is_empty() {
        return ("ownerDevice", None);
    }
    if a.host_id == s.host_id {
        return ("thisHost", Some(true));
    }
    let now = Timestamp::now();
    match hosts.iter().find(|h| h.id == a.host_id) {
        Some(h) => (
            if h.kind == HostKind::Worker {
                "worker"
            } else {
                "device"
            },
            Some(s.presence.is_online(h, &now)),
        ),
        None => ("worker", Some(false)),
    }
}

/// Adds the avatar, role and host kind to an agent DTO (`GET /v1/agents`).
pub fn decorate_agent(v: &mut Value, s: &Shared, a: &WorkspaceAgent, hosts: &[WorkspaceHost]) {
    if !a.role.trim().is_empty() {
        v["role"] = json!(a.role);
    }
    if let Some(u) = inline_avatar(a.avatar_url.as_ref()) {
        v["avatarUrl"] = json!(u);
    }
    if let Some(c) = non_empty(a.avatar_color_hex.as_ref()) {
        v["avatarColorHex"] = json!(c);
    }
    let (kind, online) = host_kind(s, a, hosts);
    v["hostKind"] = json!(kind);
    if let Some(o) = online {
        v["hostOnline"] = json!(o);
    }
}

// ── People ─────────────────────────────────────────────────────────────────

fn person_dto(m: &WorkspaceMember, me: &str) -> Value {
    let mut v = json!({
        "actorId": m.actor.id,
        "displayName": ligus_proto::names::clean_display_name(&m.actor.display_name),
        "kind": camel(&m.actor.kind),
        "role": camel(&m.role),
        "isSelf": m.actor.id == me,
    });
    let title = ligus_proto::names::clean_display_name(&m.title);
    if !title.is_empty() {
        v["title"] = json!(title);
    }
    if let Some(u) = inline_avatar(m.actor.avatar_url.as_ref()) {
        v["avatarUrl"] = json!(u);
    }
    v
}

/// The workspace roster, people only (agents are `GET /v1/agents`).
fn roster(config: &ChatSession) -> impl Iterator<Item = &WorkspaceMember> {
    config
        .members
        .iter()
        .filter(|m| m.actor.kind == ligus_core::ActorKind::Human)
}

/// `GET /v1/people` → `{people: [...]}`.
///
/// Each person also carries what the shared config logs say about their
/// account (`super::identity_api::person_extras`): `accountId`,
/// `safetyCode`, `keyConflict`, `lookAlike`, `devices`, `links` and the DM
/// with them (`dmChatId`). This box's own entry carries its safety code.
pub async fn list_people(State(s): S) -> ApiResult<Json<Value>> {
    let (_, config) = hosts_and_agents(&s)?;
    // "You" is the request's person (nobody for a phone this box can't
    // place), not this box.
    let me = super::api::principal().actor_id();
    let extras = super::identity_api::person_extras(&s);
    let my_account = s.my_account();
    let my_code = s
        .my_fingerprint()
        .as_deref()
        .and_then(ligus_runtime::directory_trust::safety_code);
    let list: Vec<Value> = roster(&config)
        .map(|m| {
            let mut v = person_dto(m, &me);
            match m.actor.account_id {
                Some(a) if Some(a) == my_account => {
                    v["accountId"] = json!(a.to_string());
                    if let Some(code) = &my_code {
                        v["safetyCode"] = json!(code);
                    }
                    let chips = super::identity_api::link_chips(&s, a);
                    if !chips.is_empty() {
                        v["links"] = json!(chips);
                    }
                }
                Some(a) => {
                    if let Some(Value::Object(extra)) = extras.get(&a) {
                        for (k, x) in extra {
                            v[k.as_str()] = x.clone();
                        }
                    }
                }
                None => {}
            }
            v
        })
        .collect();
    Ok(Json(json!({ "people": list })))
}

// ── Channels ───────────────────────────────────────────────────────────────

fn channel_dto(c: &ligus_core::Channel) -> Value {
    let mut v = json!({
        "id": c.id,
        "name": shown(&c.name),
        "position": c.position,
        "archived": c.archived,
        "defaultChatId": c.default_chat_id,
    });
    if let Some(p) = non_empty(c.purpose.as_ref()) {
        v["purpose"] = json!(shown(p));
    }
    v
}

/// `GET /v1/channels` → `{channels: [...]}`, in sidebar order.
pub async fn list_channels(State(s): S) -> ApiResult<Json<Value>> {
    let channels = s.lock().list_channels(s.ws)?;
    Ok(Json(
        json!({ "channels": channels.iter().map(channel_dto).collect::<Vec<_>>() }),
    ))
}

// ── Chat participants (chat rows) ──────────────────────────────────────────

/// Who spoke in the chat, newest first, at most `cap`: `{kind, id, name}`
/// where kind is `person` (id = actor id), `agent` (id = agent id) or
/// `primary` (the chat's own `@ligus`, id `ligus`).
pub fn participants(s: &ChatSession, cap: usize) -> Vec<Value> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for m in s.messages.iter().rev() {
        if out.len() >= cap {
            break;
        }
        if m.superseded {
            continue;
        }
        let (kind, id, name) = match m.role {
            MessageRole::System => continue,
            MessageRole::User => match &m.actor_identity {
                Some(a) => ("person", a.id.clone(), a.display_name.clone()),
                None => ("person", m.author.clone(), m.author.clone()),
            },
            _ => match m.responder_id {
                Some(id) => {
                    let name = s
                        .workspace_agents
                        .iter()
                        .find(|a| a.id == id)
                        .map(|a| a.name.clone());
                    (
                        "agent",
                        id.to_string(),
                        name.unwrap_or_else(|| m.author.clone()),
                    )
                }
                None if m.role == MessageRole::Assistant => {
                    ("primary", "ligus".to_string(), "ligus".to_string())
                }
                None => ("agent", m.author.clone(), m.author.clone()),
            },
        };
        if id.is_empty() || !seen.insert((kind, id.clone())) {
            continue;
        }
        out.push(json!({ "kind": kind, "id": id, "name": ligus_proto::names::clean_display_name(&name) }));
    }
    out
}

// ── Chat details ───────────────────────────────────────────────────────────

/// What runs the chat's primary (`@ligus`) turns: a workspace runtime, else
/// this box's own (`worker::local_runtimes`).
fn primary_runtime<'a>(
    chat: &ChatSession,
    known: &'a [WorkspaceRuntime],
) -> Option<&'a WorkspaceRuntime> {
    known.iter().find(|r| r.id == chat.runtime_id)
}

/// Whether the chat's `@ligus` can answer right now. Only a desktop runs the
/// primary, and the one that does is its owner's: the chat's creator, or — when
/// a linked box (this one, before it was enrolled as its owner's device) created
/// it — the person that box belongs to. Desktops heartbeat a `Device` host while
/// open.
///
/// What [`primary_availability`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Availability {
    /// Unknown: the owner's desktop is too old to heartbeat a Device host.
    Unknown,
    /// The owner's desktop is open (its label).
    Online(String),
    /// The owner's desktop is closed: the turn waits until it opens.
    DesktopOffline,
    /// The owner is this box itself (not linked to a person): no desktop
    /// will ever run this chat's `@ligus`.
    NoDesktop,
}

pub(super) fn primary_availability(
    s: &Shared,
    chat: &ChatSession,
    hosts: &[WorkspaceHost],
) -> Availability {
    let links = s.lock().device_links(s.ws).unwrap_or_default();
    let owner = links.person(&chat.creator_actor_id).to_string();
    let me = s.my_actor_id();
    if owner.is_empty() {
        return Availability::Unknown;
    }
    let now = Timestamp::now();
    let mut desktops: Vec<&WorkspaceHost> = hosts
        .iter()
        .filter(|h| h.kind == HostKind::Device && h.owner_actor_id == owner)
        .collect();
    if desktops.is_empty() {
        // This box's own identity never has a desktop; but once it's enrolled as
        // its owner's device, "me" is the owner, whose desktop may just predate
        // Device heartbeats.
        let box_only = owner == me
            && !matches!(
                s.standing(),
                ligus_runtime::device_enroll::Standing::OwnerDevice(_)
            );
        return if box_only {
            Availability::NoDesktop
        } else {
            Availability::Unknown
        };
    }
    // Liveness comes from the relay's presence channel (a desktop's beat), or
    // the durable record of a desktop still on an older build.
    desktops.sort_by_key(|h| std::cmp::Reverse(s.presence.last_seen(h)));
    match desktops.iter().find(|h| s.presence.is_online(h, &now)) {
        Some(h) => Availability::Online(shown(&h.label)),
        None => Availability::DesktopOffline,
    }
}

fn default_responder(
    s: &Shared,
    chat: &ChatSession,
    agents: &[Value],
    known: &[WorkspaceRuntime],
    hosts: &[WorkspaceHost],
) -> Value {
    // `ligus serve --default-agent` routes an un-addressed phone message to that
    // agent; otherwise the chat's `@ligus` answers it, as on the desktop.
    if let Some(name) = &s.opts.default_agent {
        if let Some(a) = agents.iter().find(|a| {
            a["name"]
                .as_str()
                .is_some_and(|n| n.eq_ignore_ascii_case(name))
        }) {
            let mut v = json!({ "kind": "agent", "name": a["name"], "agentId": a["id"], "via": "serveDefault" });
            for k in ["runtimeLabel", "model", "hostLabel", "hostKind"] {
                if !a[k].is_null() {
                    v[k] = a[k].clone();
                }
            }
            return v;
        }
    }
    let rt = primary_runtime(chat, known);
    let mut v = json!({
        "kind": "primary",
        "name": "ligus",
        "via": "untagged",
        "runtimeLabel": rt.map(|r| shown(&r.name)).unwrap_or_else(|| {
            if chat.runtime_id.trim().is_empty() { "Default runtime".into() } else { chat.runtime_id.clone() }
        }),
    });
    if let Some(r) = rt.filter(|r| !r.model.trim().is_empty()) {
        v["model"] = json!(r.model);
    }
    match primary_availability(s, chat, hosts) {
        Availability::Unknown => {}
        Availability::Online(label) => {
            v["available"] = json!(true);
            v["availableVia"] = json!(label);
        }
        Availability::DesktopOffline => {
            v["available"] = json!(false);
            v["unavailableReason"] = json!("desktopOffline");
        }
        Availability::NoDesktop => {
            v["available"] = json!(false);
            v["unavailableReason"] = json!("noDesktop");
        }
    }
    v
}

/// A coarse context-budget estimate (the desktop's Context pane plans the real
/// prompt; this box only knows the transcript, skills and the model name).
fn context_estimate(chat: &ChatSession, model: Option<&str>) -> Value {
    let visible = || chat.messages.iter().filter(|m| !m.superseded);
    let history: u64 = visible()
        .map(|m| token_estimator::estimate_message(m) as u64)
        .sum();
    let skills: u64 = chat
        .loaded_skills
        .iter()
        .map(|k| token_estimator::estimate_text(&k.instructions) as u64)
        .sum();
    let window = model
        .filter(|m| !m.trim().is_empty())
        .map(model_context_window::tokens_for_model)
        .unwrap_or(model_context_window::FALLBACK) as u64;
    let used = history + skills;
    let mut v = json!({
        "estimated": true,
        "windowTokens": window,
        "usedTokens": used,
        "historyTokens": history,
        "skillTokens": skills,
        "messageCount": visible().count(),
        // Over budget the oldest turns are summarized, as on the desktop.
        "compacting": used > window,
    });
    if let Some(m) = model.filter(|m| !m.trim().is_empty()) {
        v["model"] = json!(m);
    }
    v
}

/// The device driving a workflow run (its coordinator lease on the chat log),
/// for the phone's coordinator line: who holds it, at which epoch, whether it
/// was released, and whether that host is online by its presence beacon.
fn run_coordinator(
    s: &Shared,
    chat: &ChatSession,
    r: &ligus_core::WorkflowRun,
    hosts: &[ligus_core::WorkspaceHost],
) -> Value {
    use ligus_core::lease::{lease_key, LeaseScope};
    let Some(l) = chat
        .guards
        .leases
        .get(&lease_key(LeaseScope::WorkflowRun, &r.id.to_string()))
    else {
        return Value::Null;
    };
    let holder = l.current.holder.to_string();
    let is_this = holder == s.host_id;
    let host = hosts.iter().find(|h| h.id == holder);
    let label = if is_this {
        format!("{} (this host)", s.opts.label)
    } else {
        host.map(|h| shown(&h.label)).unwrap_or_default()
    };
    let now = ligus_core::Timestamp::now();
    json!({
        "holder": holder,
        "holderLabel": label,
        "epoch": l.current.epoch,
        "released": l.released,
        "isThis": is_this,
        "online": is_this || host.is_some_and(|h| s.presence.is_online(h, &now)),
    })
}

fn workflow_run_dto(chat: &ChatSession, r: &ligus_core::WorkflowRun) -> Value {
    use ligus_core::workflow::NodeRunStatus;
    let done = r
        .nodes
        .iter()
        .filter(|n| n.status == NodeRunStatus::Succeeded || n.status == NodeRunStatus::Skipped)
        .count();
    let initiator = chat
        .members
        .iter()
        .find(|m| m.actor.id == r.initiator_actor_id)
        .map(|m| ligus_proto::names::clean_display_name(&m.actor.display_name))
        .unwrap_or_default();
    let mut v = json!({
        "id": r.id,
        "name": shown(&r.definition.name),
        "status": camel(&r.status),
        "startedAt": super::api::iso(r.started_at),
        "updatedAt": super::api::iso(r.updated_at),
        "stepsDone": done,
        "stepsTotal": r.definition.nodes.len().max(r.nodes.len()),
    });
    if !initiator.is_empty() {
        v["initiator"] = json!(initiator);
    }
    v
}

/// `GET /v1/chats/:id/details`: the chat's right-hand panel, read-only.
pub async fn chat_details(State(s): S, Path(id): Path<String>) -> ApiResult<Json<Value>> {
    let chat = load_chat(&s, &id)?;
    let (hosts, config) = hosts_and_agents(&s)?;
    let who = super::api::principal();
    let unread = s.unread(&chat, &who);

    let spoke: HashSet<String> = participants(&chat, usize::MAX)
        .iter()
        .filter_map(|p| p["id"].as_str().map(str::to_string))
        .collect();

    let agents: Vec<Value> = config
        .workspace_agents
        .iter()
        .map(|a| {
            let mut v = agent_dto(&s, a, &config, &hosts, &who);
            v["inChat"] = json!(
                spoke.contains(&a.id.to_string()) || chat.participant_agent_ids.contains(&a.id)
            );
            v
        })
        .collect();
    let people: Vec<Value> = roster(&config)
        .map(|m| {
            let mut v = person_dto(m, &who.actor_id());
            v["inChat"] = json!(spoke.contains(&m.actor.id));
            v
        })
        .collect();

    let mut known = config.workspace_runtimes.clone();
    known.extend(crate::worker::local_runtimes(&s.cfg.data_dir));
    let responder = default_responder(&s, &chat, &agents, &known, &hosts);
    let model = responder["model"].as_str().map(str::to_string);

    let channel = s
        .lock()
        .list_channels(s.ws)?
        .into_iter()
        .find(|c| c.id == chat.channel_id);

    let mut runs: Vec<&ligus_core::WorkflowRun> = chat.workflow_runs.iter().collect();
    runs.sort_by_key(|r| std::cmp::Reverse(r.started_at));
    let runs: Vec<Value> = runs
        .into_iter()
        .take(RECENT_RUNS)
        .map(|r| {
            let mut v = workflow_run_dto(&chat, r);
            v["coordinator"] = run_coordinator(&s, &chat, r, &hosts);
            v
        })
        .collect();

    let skills: Vec<Value> = chat
        .loaded_skills
        .iter()
        .map(|k| {
            let summary = k.instructions.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or("");
            let mut v = json!({ "id": k.id, "name": shown(&k.name), "summary": clip(summary.trim_start_matches('#').trim(), 140) });
            if let Some(u) = non_empty(k.source_url.as_ref()) {
                v["sourceUrl"] = json!(u);
            }
            if !k.agent_ids.is_empty() {
                v["agentIds"] = json!(k.agent_ids);
            }
            v
        })
        .collect();
    let vaults: Vec<Value> = chat
        .vault_sources
        .iter()
        .map(|vs| {
            let mut v = json!({ "label": vs.label(), "url": vs.raw_url() });
            if !vs.agent_ids.is_empty() {
                v["agentIds"] = json!(vs.agent_ids);
            }
            v
        })
        .collect();

    let mut out = json!({
        "chat": super::api::chat_dto(&chat, unread),
        "people": people,
        "agents": agents,
        "defaultResponder": responder,
        "context": context_estimate(&chat, model.as_deref()),
        "workflowRuns": runs,
        "skills": skills,
        "vaults": vaults,
        // The checkout this chat works in on this host (`GET /v1/chats/:id/repo`).
        "repo": super::repos_api::details_repo(&s, chat.id),
        "workspaceRepo": super::workspace_repos_api::chat_repo(&s, chat.id).unwrap_or(serde_json::Value::Null),
    });
    if let Some(c) = channel {
        out["channel"] = channel_dto(&c);
    }
    Ok(Json(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The roster is synced, so a member's avatar URL comes from their client:
    /// only an inline `data:image/` avatar reaches the phone, never a remote
    /// URL it would fetch (and so tell that host who is looking, and when).
    #[test]
    fn only_inline_avatars_reach_the_phone() {
        let mut m: WorkspaceMember = serde_json::from_value(json!({
            "id": "mallory",
            "actor": { "id": "mallory", "displayName": "Mallory", "kind": "human" },
            "role": "contributor",
        }))
        .unwrap();
        m.actor.avatar_url = Some("https://evil.example/p.png?who=owner".into());
        assert!(
            person_dto(&m, "me").get("avatarUrl").is_none(),
            "a remote avatar URL reached the phone"
        );
        m.actor.avatar_url = Some("data:image/png;base64,iVBORw0KGgo=".into());
        assert_eq!(
            person_dto(&m, "me")["avatarUrl"],
            "data:image/png;base64,iVBORw0KGgo="
        );
    }
}
