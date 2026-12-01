//! `ligus_request_access` (agent access requests) and `ligus_permission`.
//!
//! An agent asks for one narrow grant with a reason. This host's code, not
//! the agent, decides what happens: it refuses what can never be granted
//! (`flow::access` never-list, a name that resolves to a private address),
//! what isn't grantable here (its policy, a credential that isn't the turn
//! person's), what is already allowed, and repeats of a recent "Not now",
//! all before anything is posted. Otherwise it posts an access card to the
//! person at the root of the turn and waits. A grant applies live: its
//! hosts join the turn's egress allow-list ([`LiveGrants`]) with the
//! stricter public-only check, Claude Code's `WebFetch` on them is allowed
//! through [`LigusMcp::permission`], and a revoke takes them back at once.

use std::collections::VecDeque;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use ligus_core::flow::access::{self as acc, AccessEffect, AccessItem, ItemKind, CHAT_GRANT_MS};
use ligus_core::flow::{self, AskAudience, AskEffect, HumanAsk, ASK_V2, EFFECT_ACCESS};
use ligus_core::ModelProviderKind;
use serde_json::{json, Value};
use uuid::Uuid;

use super::decision::{self, CardOutcome};
use super::{LigusHost, LigusMcp, Outcome, ToolResult, TurnState};

use crate::effects::EffectCtx;
use crate::egress::{EgressPreset, HostPort, LiveGrants};

/// How long an access card waits.
pub const ACCESS_TIMEOUT: Duration = Duration::from_secs(600);
/// A declined item can't be asked for again in the chat for this long.
pub const DECLINED_FOR_MS: i64 = 24 * 60 * 60 * 1000;
/// Access cards one person gets per hour, across chats, on this host.
pub const MAX_CARDS_PER_PERSON_HOUR: usize = 5;
/// How often a running turn checks whether a grant it uses was revoked.
const WATCH_EVERY: Duration = Duration::from_millis(500);

/// What the turn engine tells the server about a turn's access.
#[derive(Debug, Clone)]
pub struct TurnAccess {
    /// The turn's live grants, shared with every egress proxy it starts.
    pub live: Arc<LiveGrants>,
    /// Hosts the turn reaches already (on 443): its presets, this device's
    /// own extra hosts, the links its person sent, GitHub with the
    /// device's login, the chat's MCP servers.
    pub allowed: Vec<HostPort>,
    /// Presets in force for the turn.
    pub presets: Vec<EgressPreset>,
    /// MCP servers the chat may reach.
    pub mcp_ids: Vec<String>,
    /// The turn has the shell.
    pub shell: bool,
    /// The device's GitHub login applies to the turn.
    pub github_login: bool,
    /// The turn's runtime.
    pub provider: ModelProviderKind,
    /// The message the turn answers.
    pub trigger: Option<Uuid>,
    /// This host applies grants from people other than its own person.
    pub accept_from_others: bool,
    /// Chat grants the turn started with: card id and the hosts it added.
    pub seeded: Vec<(Uuid, Vec<HostPort>)>,
}

impl TurnAccess {
    /// The runtime has web tools Ligus governs (Claude Code's WebSearch and
    /// WebFetch, offered under open egress).
    fn web_tools(&self) -> bool {
        self.provider == ModelProviderKind::ClaudeCode
    }
}

/// Grants a running turn applied: card id and the hosts it added.
#[derive(Debug, Default)]
pub(crate) struct Applied {
    grants: Vec<(Uuid, Vec<HostPort>)>,
}

/// What one requested item comes to on this host.
enum Verdict {
    Already(String),
    NotGrantable(String),
    Live(AccessItem, Vec<HostPort>),
}

fn refusal(code: &str, message: impl Into<String>) -> ToolResult {
    ToolResult::err(Outcome::Denied, json!({"status": code, "message": message.into()}))
}

/// The item fields an agent may set (never `port`, `site` or `found`,
/// which the host computes).
const AGENT_FIELDS: [&str; 8] = ["host", "preset", "web", "github", "mcp", "shell", "path", "mode"];

/// Parse and check the requested items: 1 to 3, each passing the
/// never-requestable list, none twice.
pub(crate) fn parse_items(args: &Value) -> Result<Vec<AccessItem>, ToolResult> {
    let Some(raw) = args.get("items").and_then(Value::as_array) else {
        return Err(refusal("invalid", "items is a list of 1 to 3 things"));
    };
    if raw.is_empty() || raw.len() > acc::MAX_ITEMS {
        return Err(refusal("not_requestable", "ask for 1 to 3 things at a time; there is no item for everything"));
    }
    let mut out: Vec<AccessItem> = Vec::new();
    for v in raw {
        let Some(o) = v.as_object() else { return Err(refusal("invalid", "each item is an object")) };
        if let Some(k) = o.keys().find(|k| !AGENT_FIELDS.contains(&k.as_str())) {
            return Err(refusal("not_requestable", format!("{k:?} isn't something an agent can ask for")));
        }
        let item: AccessItem = serde_json::from_value(v.clone()).map_err(|_| refusal("invalid", "an item is malformed"))?;
        let item = item.canonical().map_err(|why| refusal("not_requestable", why))?;
        if out.iter().any(|x| x.same_as(&item)) {
            continue;
        }
        out.push(item);
    }
    Ok(out)
}

/// The agent's reason as a card shows it: one line, cleaned, 1 to 140
/// characters.
pub(crate) fn parse_reason(args: &Value) -> Result<String, ToolResult> {
    let r = ligus_proto::ask_text::clean_option(args.get("reason").and_then(Value::as_str).unwrap_or(""));
    let n = r.chars().count();
    if n == 0 {
        return Err(refusal("invalid", "say in a few words why you need it (reason)"));
    }
    if n > acc::MAX_REASON_CHARS {
        return Err(refusal("invalid", format!("the reason is {n} characters; at most {}", acc::MAX_REASON_CHARS)));
    }
    Ok(r)
}

/// This host's policy: a person's own machine applies their grants; any
/// other machine (another member's device, a box that is its own member)
/// only when its person or operator opted in. Checked before anything is
/// posted, so a card is drawn only when its answer can take effect.
pub(crate) fn host_policy(own: bool, accept_from_others: bool) -> Result<(), ToolResult> {
    if own || accept_from_others {
        return Ok(());
    }
    Err(refusal(
        "not_grantable_here",
        "this agent runs on a machine that isn't the asking person's own, and its person hasn't turned on Accept access grants from people using my agents (LIGUS_ACCESS_GRANTS=accept on a box)",
    ))
}

/// What `item` comes to for a turn with `a` on this host (`own`: the
/// grantee is this host's own person).
fn judge(item: &AccessItem, a: &TurnAccess, own: bool) -> Verdict {
    let new_hosts = |hosts: Vec<HostPort>| -> Vec<HostPort> { hosts.into_iter().filter(|h| !a.allowed.contains(h) && !a.live.contains(h)).collect() };
    let preset = |p: EgressPreset, item: &AccessItem| -> Verdict {
        if a.presets.contains(&p) {
            return Verdict::Already(format!("the {p} preset is already on for this turn"));
        }
        let hosts = new_hosts(p.hosts());
        if hosts.is_empty() {
            Verdict::Already(format!("every host of the {p} preset is already allowed"))
        } else {
            Verdict::Live(item.clone(), hosts)
        }
    };
    match item.kind() {
        Ok(ItemKind::Host { host, .. }) => {
            let hp = HostPort::new(host, 443);
            if a.allowed.contains(&hp) || a.live.contains(&hp) {
                Verdict::Already(format!("{host} is already allowed for this turn"))
            } else {
                Verdict::Live(item.clone(), vec![hp])
            }
        }
        Ok(ItemKind::Preset("claude-connectors")) => Verdict::NotGrantable(
            "the claude-connectors preset changes how Claude Code starts, so it isn't on a card: the person turns it on in Settings → Guards → Network presets".into(),
        ),
        Ok(ItemKind::Preset(p)) => match EgressPreset::parse(p) {
            Some(p) => preset(p, item),
            None => Verdict::NotGrantable("unknown preset".into()),
        },
        Ok(ItemKind::Github("read")) => preset(EgressPreset::Github, item),
        Ok(ItemKind::Github(_)) => {
            if a.github_login {
                Verdict::Already("this turn already uses the GitHub login of this machine's person".into())
            } else if !own {
                Verdict::NotGrantable("a GitHub login is only lent to its own person's turns on their own machine; ask for {\"github\": \"read\"} to read public GitHub".into())
            } else {
                Verdict::NotGrantable(
                    "this machine's person hasn't turned on Let agents use my GitHub login (Settings → Code hosts); ask for {\"github\": \"read\"} to read public GitHub".into(),
                )
            }
        }
        Ok(ItemKind::Web(w)) => {
            if !a.web_tools() {
                Verdict::NotGrantable("this agent's runtime has no web search or fetch tool Ligus can allow; ask for the host itself".into())
            } else if w == "search" {
                Verdict::Already("web search is already on for this turn".into())
            } else {
                Verdict::Already("WebFetch already works for every site this turn may reach; ask for the host you need".into())
            }
        }
        Ok(ItemKind::Mcp(id)) => {
            if a.mcp_ids.iter().any(|m| m == id) {
                Verdict::Already(format!("the MCP server {id} is already allowed for this chat"))
            } else {
                Verdict::NotGrantable("only MCP servers already allowed for this chat can be used; the person allows a server in Settings → Guards".into())
            }
        }
        Ok(ItemKind::Shell) => {
            if a.shell {
                Verdict::Already("this turn already has the shell".into())
            } else {
                Verdict::NotGrantable("only the workspace Owner can give an agent the shell (Settings → Sandbox)".into())
            }
        }
        Ok(ItemKind::Path { .. }) => Verdict::NotGrantable(
            "paths outside the repository aren't granted on a card: an Admin grants them in Settings → Sandbox, with a passkey".into(),
        ),
        Err(why) => Verdict::NotGrantable(why.into()),
    }
}

/// Tests run without DNS: every name but `localhost` and `.invalid` ones
/// passes the resolution check (the proxy's own test covers it).
#[cfg(test)]
pub(crate) static SKIP_RESOLVE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Whether `host` resolves only to public addresses (the check the proxy
/// makes again at connect time).
async fn resolves_publicly(host: &str) -> Result<(), &'static str> {
    #[cfg(test)]
    if SKIP_RESOLVE.load(Ordering::SeqCst) && host != "localhost" && !host.ends_with(".invalid") {
        return Ok(());
    }
    let look = tokio::time::timeout(Duration::from_secs(5), tokio::net::lookup_host((host, 443))).await;
    let addrs: Vec<std::net::SocketAddr> = match look {
        Ok(Ok(a)) => a.collect(),
        Ok(Err(_)) => return Err("doesn't resolve"),
        Err(_) => return Err("didn't resolve in time"),
    };
    if addrs.is_empty() {
        return Err("doesn't resolve");
    }
    if addrs.iter().any(|a| !acc::public_addr(a.ip())) {
        return Err("resolves to a private, local or tailnet address");
    }
    Ok(())
}

/// The hosts the person linked in their own messages in `session` (their
/// most recent 20: each is checked against the signed log), as `found:
/// linked` reads them. A link older than that reads as found by the agent,
/// which only asks for the passkey.
fn linked_by(svc: &crate::ChatService, session: &ligus_core::ChatSession, member: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mine = session.messages.iter().rev().filter(|m| m.role == ligus_core::MessageRole::User && m.actor_identity.as_ref().is_some_and(|a| a.id == member)).take(20);
    for m in mine {
        for h in svc.person_linked_hosts(session.workspace_id, session.id, m.id, &m.body) {
            if !out.contains(&h) {
                out.push(h);
            }
        }
    }
    out
}

impl LigusMcp {
    /// `ligus_request_access`: check, post the access card, wait, apply.
    pub(super) async fn request_access(&self, st: &Arc<TurnState>, ctx: &EffectCtx, args: &Value) -> (ToolResult, Option<Uuid>) {
        let r = Box::pin(self.request_access_inner(st, ctx, args)).await;
        if r.1 {
            // Refused before anything was posted: no question was asked.
            LigusMcp::refund_ask(st);
        }
        (r.0, None)
    }

    /// The result, and whether it was refused before posting.
    async fn request_access_inner(&self, st: &Arc<TurnState>, ctx: &EffectCtx, args: &Value) -> (ToolResult, bool) {
        let items = match parse_items(args) {
            Ok(i) => i,
            Err(r) => return (r, true),
        };
        let reason = match parse_reason(args) {
            Ok(r) => r,
            Err(r) => return (r, true),
        };
        let Some(access) = st.spec.access.clone() else {
            return (refusal("not_grantable_here", "this turn can't take access grants (its runtime doesn't run behind Ligus's egress proxy, or its network is restricted)"), true);
        };
        let turn = st.spec.message_id;
        let chat = ctx.session_id;
        let now = flow::now_ms();
        // Everything judged from this host's own fold and policy.
        let mut early: Option<ToolResult> = None;
        let mut grantee = String::new();
        let mut own = false;
        let mut linked: Vec<String> = Vec::new();
        let mut session_opt = None;
        self.host.with_service(&mut |svc| {
            let Some(session) = svc.load_in(ctx.workspace_id, chat).ok().flatten() else {
                early = Some(refusal("failed", "the chat isn't here"));
                return;
            };
            let env = ligus_core::sandbox::envelope_for_session(&session);
            if session.guards.lockdown_active() || session.guards.dearth_on().is_some() || !env.egress.is_open() || env.is_tightened() {
                early = Some(refusal("forbidden_now", "this chat is locked down, Guarded mode is on, or its network is restricted: no access can be granted now"));
                return;
            }
            let people = access.trigger.and_then(|t| svc.trigger_people_in(ctx.workspace_id, chat, t).ok().flatten()).unwrap_or_default();
            let root = people.first().cloned().unwrap_or_default();
            let human = session
                .members
                .iter()
                .any(|m| m.id == root && m.actor.kind == ligus_core::ActorKind::Human && m.role.rank() >= ligus_core::WorkspaceRole::Contributor.rank());
            if !human {
                early = Some(refusal("no_approver", "no person started this turn (an automatic pickup or an agent chain), so nobody can answer an access card"));
                return;
            }
            own = svc.access_host_is_own(&session, &root, ctx.agent_id);
            if let Err(r) = host_policy(own, access.accept_from_others) {
                early = Some(r);
                return;
            }
            grantee = root;
            linked = linked_by(svc, &session, &grantee);
            session_opt = Some(session);
        });
        if let Some(r) = early {
            return (r, true);
        }
        let Some(session) = session_opt else { return (refusal("failed", "the chat isn't here"), true) };

        // Each item, on this host.
        let mut card_items: Vec<AccessItem> = Vec::new();
        let mut hosts: Vec<HostPort> = Vec::new();
        let mut already: Vec<String> = Vec::new();
        for item in &items {
            match judge(item, &access, own) {
                Verdict::Already(m) => already.push(m),
                Verdict::NotGrantable(m) => return (refusal("not_grantable_here", m), true),
                Verdict::Live(mut i, h) => {
                    if let Some(host) = i.host.clone() {
                        if let Err(why) = resolves_publicly(&host).await {
                            return (refusal("not_requestable", format!("{host} {why}: only public sites can be allowed")), true);
                        }
                        let twin = host.strip_prefix("www.").map(str::to_string).unwrap_or_else(|| format!("www.{host}"));
                        i.found = Some(if linked.iter().any(|l| *l == host || *l == twin) { "linked" } else { "agent" }.into());
                    }
                    card_items.push(i);
                    hosts.extend(h);
                }
            }
        }
        if card_items.is_empty() {
            return (ToolResult::ok(json!({"status": "already_allowed", "message": already.join("; ")})), true);
        }
        // A "Not now" in this chat in the last day stands.
        let declined = session.flow.asks.values().any(|a| {
            acc::declined(a)
                && a.ask.at_ms >= now - DECLINED_FOR_MS
                && acc::effect_of(a).is_some_and(|e| e.items.iter().any(|x| card_items.iter().any(|i| i.same_as(x))))
        });
        if declined {
            return (refusal("declined_recently", "the person said Not now to this in this chat within the last day: carry on without it"), true);
        }
        // One open access card per turn, the chat's open caps, and the
        // person's hourly cap across chats.
        let open_here = session.flow.asks.values().any(|a| a.ask.turn_id == turn && acc::effect_of(a).is_some() && a.is_live(now));
        if open_here || st.access_open.swap(true, Ordering::SeqCst) {
            return (refusal("too_many_open", "this turn already has an access request open"), true);
        }
        let _open = OpenGuard(st.clone());
        if let Err(r) = decision::open_caps(&session, &ctx.agent_key(), now) {
            return (refusal(r.code, r.message), true);
        }
        if !self.take_card_slot(&grantee, now) {
            return (refusal("too_many_open", format!("{} access requests already went to this person in the last hour: carry on without it", MAX_CARDS_PER_PERSON_HOUR)), true);
        }

        let presence = if card_items.iter().any(AccessItem::needs_passkey) { flow::PRESENCE_REQUIRED } else { "none" };
        let agent_label = ligus_proto::ask_text::cut(&ligus_proto::names::clean_display_name(&ctx.author), 40);
        let ask = HumanAsk {
            ask_id: Uuid::new_v4(),
            turn_id: turn,
            agent_key: ctx.agent_key(),
            question: format!("{} asks for access (open Ligus 0.6 or later to answer)", if agent_label.is_empty() { "An agent".into() } else { agent_label }),
            options: ligus_proto::ask_text::ACCESS_LABELS.iter().map(|s| s.to_string()).collect(),
            expires_at_ms: now + ACCESS_TIMEOUT.as_millis() as i64,
            at_ms: now,
            v: ASK_V2,
            audience: Some(AskAudience::people(vec![grantee.clone()])),
            effect: Some(AskEffect {
                kind: EFFECT_ACCESS.into(),
                title: reason,
                host_device_id: Some(self.device_id()),
                presence: presence.into(),
                access: Some(AccessEffect { v: acc::ACCESS_V1, items: card_items.clone(), agent_id: ctx.agent_id, grantee: grantee.clone(), expires_after_ms: CHAT_GRANT_MS }),
                ..Default::default()
            }),
            ..Default::default()
        };
        let posted = match decision::post_card(&*self.host, ctx, ask) {
            Ok(p) => p,
            Err(e) => return (refusal("failed", e), true),
        };
        let _pause = crate::agent_turn::pause_counter(&st.paused);
        let outcome = Box::pin(decision::wait_card(&*self.host, chat, &posted, ACCESS_TIMEOUT, || st.revoked.load(Ordering::SeqCst))).await;
        match &outcome {
            CardOutcome::Answered(s) => decision::close_card(&*self.host, ctx, &posted.ask, decision::acted_on(s).and_then(|v| v.event_id)),
            CardOutcome::Foreign => {}
            _ => decision::close_card(&*self.host, ctx, &posted.ask, None),
        }
        let result = match outcome {
            CardOutcome::Answered(s) => match acc::grant_of(&s).filter(|g| g.grantor == grantee && g.host == self.device_id() && g.ask_id == posted.ask.ask_id) {
                Some(g) => {
                    // The fold counted it (the grantee, from a device of
                    // theirs, over this card's digest, with grantV and the
                    // passkey where needed); apply it to this turn.
                    access.live.add(hosts.iter().cloned());
                    self.watch_grant(st, ctx, g.ask_id, hosts.clone());
                    let scope = if g.scope == acc::GrantScope::Chat { "chat" } else { "turn" };
                    ToolResult::ok(json!({
                        "status": "granted",
                        "scope": scope,
                        "items": card_items.iter().map(|i| i.line()).collect::<Vec<_>>(),
                        "message": "It works now, through the sandbox's proxy (public addresses only). Redirects to other hosts need their own request.",
                    }))
                }
                None if acc::declined(&s) => ToolResult::err(Outcome::Ok, json!({"status": "declined"})),
                None => ToolResult::err(Outcome::Ok, json!({"status": "no_answer"})),
            },
            CardOutcome::Declined => ToolResult::err(Outcome::Ok, json!({"status": "declined"})),
            CardOutcome::NoAnswer(_) => {
                self.note_older_answer(ctx, posted.ask.ask_id);
                ToolResult::err(Outcome::Ok, json!({"status": "no_answer"}))
            }
            CardOutcome::Foreign => ToolResult::err(Outcome::Ok, json!({"status": "no_answer"})),
            CardOutcome::Cancelled => ToolResult::err(Outcome::Ok, json!({"status": "cancelled"})),
        };
        (result, false)
    }

    /// One more access card for `person` this hour, if under the cap.
    fn take_card_slot(&self, person: &str, now: i64) -> bool {
        let mut m = self.access_rate.lock().unwrap_or_else(|e| e.into_inner());
        if m.len() > 4096 {
            m.clear();
        }
        let q: &mut VecDeque<i64> = m.entry(person.to_string()).or_default();
        while q.front().is_some_and(|t| *t <= now - 60 * 60 * 1000) {
            q.pop_front();
        }
        if q.len() >= MAX_CARDS_PER_PERSON_HOUR {
            return false;
        }
        q.push_back(now);
        true
    }

    /// When a card got only an older device's answer, say so once.
    fn note_older_answer(&self, ctx: &EffectCtx, ask_id: Uuid) {
        self.host.with_service(&mut |svc| {
            let older = svc
                .load_in(ctx.workspace_id, ctx.session_id)
                .ok()
                .flatten()
                .and_then(|s| s.flow.asks.get(&ask_id).cloned())
                .is_some_and(|a| a.uncounted.iter().any(|v| v.why == "answered on an older version"));
            if older {
                let _ = svc.post_system_note(ctx.session_id, ctx.workspace_id, "An answer from an older Ligus wasn't counted: access cards need Ligus 0.6 or later to answer.");
            }
        });
    }

    /// Keep applying `hosts` for card `ask_id` while its grant stands; take
    /// them back the moment it is revoked or dropped, or the chat is locked
    /// down or put under Guarded mode (open connections to them close).
    pub(crate) fn watch_grant(&self, st: &Arc<TurnState>, ctx: &EffectCtx, ask_id: Uuid, hosts: Vec<HostPort>) {
        let Some(access) = st.spec.access.clone() else { return };
        st.access_applied.lock().unwrap_or_else(|e| e.into_inner()).grants.push((ask_id, hosts.clone()));
        let host: Arc<dyn LigusHost> = self.host.clone();
        let st = st.clone();
        let (ws, chat) = (ctx.workspace_id, ctx.session_id);
        let Ok(rt) = tokio::runtime::Handle::try_current() else { return };
        rt.spawn(async move {
            loop {
                tokio::time::sleep(WATCH_EVERY).await;
                if st.revoked.load(Ordering::SeqCst) {
                    return;
                }
                let mut still = false;
                host.with_service(&mut |svc| still = svc.access_still_granted(ws, chat, ask_id));
                if !still {
                    take_back(&access.live, &st, ask_id);
                    return;
                }
            }
        });
    }

    /// `ligus_permission`: Claude Code's permission prompt, answered from
    /// the turn's grants. Only `WebFetch` of a site the turn may reach is
    /// allowed; everything else is denied, as it was without the prompt.
    pub(super) fn permission(&self, st: &TurnState, args: &Value) -> ToolResult {
        let deny = |m: &str| ToolResult::ok(json!({"behavior": "deny", "message": m}));
        let tool = args.get("tool_name").and_then(Value::as_str).unwrap_or("");
        let input = args.get("input").cloned().unwrap_or(Value::Null);
        if tool != "WebFetch" {
            return deny("Not allowed in this turn.");
        }
        let Some(access) = st.spec.access.as_ref() else { return deny("Not allowed in this turn.") };
        let host = input
            .get("url")
            .and_then(Value::as_str)
            .and_then(|u| url::Url::parse(u).ok())
            .filter(|u| matches!(u.scheme(), "http" | "https") && u.username().is_empty() && u.password().is_none())
            .and_then(|u| u.host_str().map(str::to_ascii_lowercase));
        let Some(host) = host else { return deny("Not allowed in this turn.") };
        let hp = HostPort::new(host.clone(), 443);
        if access.live.contains(&hp) || access.allowed.contains(&hp) {
            return ToolResult::ok(json!({"behavior": "allow", "updatedInput": input}));
        }
        deny(&format!("{host} isn't allowed in this turn. If you need it, ask with ligus_request_access."))
    }
}

/// Stop applying grant `ask_id` in `st`: its hosts leave the live list,
/// unless another grant the turn still applies covers them.
pub(crate) fn take_back(live: &LiveGrants, st: &TurnState, ask_id: Uuid) {
    let mut applied = st.access_applied.lock().unwrap_or_else(|e| e.into_inner());
    let Some(i) = applied.grants.iter().position(|(id, _)| *id == ask_id) else { return };
    let (_, hosts) = applied.grants.remove(i);
    let still: Vec<&HostPort> = applied.grants.iter().flat_map(|(_, h)| h.iter()).collect();
    let gone: Vec<HostPort> = hosts.into_iter().filter(|h| !still.contains(&h)).collect();
    live.remove(&gone);
}

/// Clears the turn's open-request flag when a request ends.
struct OpenGuard(Arc<TurnState>);

impl Drop for OpenGuard {
    fn drop(&mut self) {
        self.0.access_open.store(false, Ordering::SeqCst);
    }
}

/// The hosts `items` add (hosts and the github and package-registries
/// presets); nothing for items that don't apply live.
pub fn item_hosts(items: &[AccessItem]) -> Vec<HostPort> {
    let mut out: Vec<HostPort> = Vec::new();
    for i in items {
        let add: Vec<HostPort> = match i.kind() {
            Ok(ItemKind::Host { host, .. }) => acc::normalize_host(host).map(|h| vec![HostPort::new(h, 443)]).unwrap_or_default(),
            Ok(ItemKind::Preset(p)) if p != "claude-connectors" => EgressPreset::parse(p).map(EgressPreset::hosts).unwrap_or_default(),
            Ok(ItemKind::Github("read")) => EgressPreset::Github.hosts(),
            _ => Vec::new(),
        };
        for h in add {
            if !out.contains(&h) {
                out.push(h);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn turn_access(live: Arc<LiveGrants>) -> TurnAccess {
        TurnAccess {
            live,
            allowed: vec![HostPort::new("www.amazon.com", 443)],
            presets: Vec::new(),
            mcp_ids: vec!["linear".into()],
            shell: false,
            github_login: false,
            provider: ModelProviderKind::ClaudeCode,
            trigger: None,
            accept_from_others: false,
            seeded: Vec::new(),
        }
    }

    fn code(r: &ToolResult) -> String {
        serde_json::from_str::<Value>(&r.text).ok().and_then(|v| v["status"].as_str().map(str::to_string)).unwrap_or_default()
    }

    /// What an injection would ask for is refused before any
    /// record is written: wildcards, IP literals, private names, the
    /// never-list, four items, an unknown kind, a field only the host sets.
    #[test]
    fn schema_fuzz_is_refused_before_posting() {
        for bad in [
            json!({"items": [{"host": "*.amazon.com"}], "reason": "x"}),
            json!({"items": [{"host": "10.0.0.5"}], "reason": "x"}),
            json!({"items": [{"host": "[fd00::1]"}], "reason": "x"}),
            json!({"items": [{"host": "printer.local"}], "reason": "x"}),
            json!({"items": [{"host": "pastebin.com"}], "reason": "x"}),
            json!({"items": [{"host": "abc.ngrok-free.app"}], "reason": "x"}),
            json!({"items": [{"host": "a.com"}, {"host": "b.com"}, {"host": "c.com"}, {"host": "d.com"}], "reason": "x"}),
            json!({"items": [{"sandbox": "off"}], "reason": "x"}),
            json!({"items": [{"host": "a.com", "found": "linked"}], "reason": "x"}),
            json!({"items": [{"host": "a.com", "port": 22}], "reason": "x"}),
            json!({"items": [{"preset": "everything"}], "reason": "x"}),
            json!({"items": [{"host": "a.com", "shell": true}], "reason": "x"}),
            json!({"items": [], "reason": "x"}),
        ] {
            let r = parse_items(&bad).expect_err(&bad.to_string());
            assert!(matches!(code(&r).as_str(), "not_requestable" | "invalid"), "{bad}: {}", r.text);
            assert!(r.is_error);
        }
        assert!(parse_items(&json!({"items": [{"host": "WWW.Amazon.com"}]})).unwrap()[0].host.as_deref() == Some("www.amazon.com"));
        assert_eq!(code(&parse_reason(&json!({"reason": "\u{202E}"})).unwrap_err()), "invalid");
        assert_eq!(code(&parse_reason(&json!({"reason": "x".repeat(141)})).unwrap_err()), "invalid");
        assert_eq!(parse_reason(&json!({"reason": " to look up\nthe adapters "})).unwrap(), "to look up the adapters");
    }

    #[test]
    fn items_are_judged_on_this_host() {
        let live = LiveGrants::new();
        let a = turn_access(live.clone());
        let item = |v: Value| serde_json::from_value::<AccessItem>(v).unwrap().canonical().unwrap();
        assert!(matches!(judge(&item(json!({"host": "www.amazon.com"})), &a, true), Verdict::Already(_)));
        assert!(matches!(judge(&item(json!({"host": "docs.rs"})), &a, true), Verdict::Live(_, h) if h == vec![HostPort::new("docs.rs", 443)]));
        live.add([HostPort::new("docs.rs", 443)]);
        assert!(matches!(judge(&item(json!({"host": "docs.rs"})), &a, true), Verdict::Already(_)));
        assert!(matches!(judge(&item(json!({"shell": true})), &a, true), Verdict::NotGrantable(m) if m.contains("Owner")));
        assert!(matches!(judge(&item(json!({"path": "~/x", "mode": "write"})), &a, true), Verdict::NotGrantable(_)));
        assert!(matches!(judge(&item(json!({"github": "login-read"})), &a, false), Verdict::NotGrantable(m) if m.contains("own person")));
        assert!(matches!(judge(&item(json!({"github": "read"})), &a, true), Verdict::Live(_, h) if h.contains(&HostPort::new("api.github.com", 443))));
        assert!(matches!(judge(&item(json!({"mcp": "linear"})), &a, true), Verdict::Already(_)));
        assert!(matches!(judge(&item(json!({"mcp": "gmail"})), &a, true), Verdict::NotGrantable(_)));
        assert!(matches!(judge(&item(json!({"web": "search"})), &a, true), Verdict::Already(_)));
        assert!(matches!(judge(&item(json!({"preset": "claude-connectors"})), &a, true), Verdict::NotGrantable(_)));
        let codex = TurnAccess { provider: ModelProviderKind::Codex, ..turn_access(LiveGrants::new()) };
        assert!(matches!(judge(&item(json!({"web": "fetch"})), &codex, true), Verdict::NotGrantable(_)));
    }

    /// Someone else's machine with its policy off refuses before
    /// posting; with it on, the request goes ahead (credential, shell and
    /// path items stay refused by `judge`).
    #[test]
    fn someone_elses_machine_needs_its_persons_opt_in() {
        assert_eq!(code(&host_policy(false, false).unwrap_err()), "not_grantable_here");
        assert!(host_policy(false, true).is_ok() && host_policy(true, false).is_ok());
        let a = turn_access(LiveGrants::new());
        let item = |v: Value| serde_json::from_value::<AccessItem>(v).unwrap().canonical().unwrap();
        for v in [json!({"github": "login-read"}), json!({"shell": true}), json!({"path": "~/x", "mode": "read"}), json!({"preset": "claude-connectors"})] {
            assert!(matches!(judge(&item(v.clone()), &a, false), Verdict::NotGrantable(_)), "{v}");
        }
    }

    #[tokio::test]
    async fn names_that_resolve_privately_are_refused() {
        assert!(resolves_publicly("localhost").await.is_err());
        assert!(resolves_publicly("no-such-host.invalid").await.is_err());
    }
}
