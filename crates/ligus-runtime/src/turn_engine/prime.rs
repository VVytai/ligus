//! What every host adds around an agent turn so agents coordinate wherever
//! they run (the desktop, `ligus worker`, `ligus serve`, `lt`):
//!
//! - **Before the turn** ([`prime`]): the hand-off notes waiting for the
//!   responder, the workspace's working notes (marks), the other agents' live
//!   task state and, while the review queue is full, the note asking agents to
//!   finish open work first, appended to the latest user message under
//!   `[Ligus flow context]` (kept out of the system prompt so its prefix
//!   stays byte-stable for caching). [`guidance`] teaches the directives.
//! - **Before a proposal is filed** ([`before_file_proposal`]): the review
//!   bar from the path review rules, and a plain note when the change touches
//!   a file someone else is working on or asked not to touch.
//! - **After the turn** ([`turn_tag`]): the measured facts of the turn (a
//!   device-local fact), which also marks a hand-off as consumed so its notes
//!   aren't primed again.
//!
//! Everything here is best effort: a failure is logged and never fails or
//! delays a turn.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use ligus_core::flow::{self, FlowRecord, TurnTag};
use ligus_core::{ActionProposal, ChatSession};
use uuid::Uuid;

use crate::{ChatService, ChatTurn};

/// The header the context block is appended under.
pub const CONTEXT_HEADER: &str = "[Ligus flow context]";

/// Teaches the hand-off directive (removed when the Ligus tools replace the
/// directives).
pub const HANDOFF_GUIDANCE: &str = r#"When you hand work to another agent with an @mention, give it compact hand-off notes so it starts primed instead of rereading the chat: end the reply with [[handoff: {"keyFiles": ["path", …], "decisions": ["…"], "ruledOut": ["…"], "notes": "…"}]]. Keep it short; it is stripped from the visible reply. If you receive a hand-off, its card and notes appear under "[Ligus flow context]" in the latest message."#;

/// Teaches the mark directives (removed when the Ligus tools replace the
/// directives).
pub const MARK_GUIDANCE: &str = r#"Coordinate through workspace marks rather than mentions when you only need to signal: before working on a file, claim it with [[mark: {"kind": "claim", "path": "src/x.rs", "note": "…"}]]; lock a file or range you are mid-way through with [[mark: {"kind": "lock", "path": "src/x.rs", "lines": [10, 40]}]]; flag something for a reviewer with [[mark: {"kind": "review", "path": "…", "note": "…"}]]; clear yours with [[unmark: {"path": "src/x.rs"}]]. Respect other agents' locks and don't redo claimed work. Active marks appear under "[Ligus flow context]"."#;

/// Both directive guidance blocks.
pub const DIRECTIVE_GUIDANCE: [&str; 2] = [HANDOFF_GUIDANCE, MARK_GUIDANCE];

/// The most marks shown in an agent's context.
pub const MARKS_IN_CONTEXT: usize = 15;
/// Other agents' task-state slots put in a turn's context, at most.
pub const TASK_STATE_IN_CONTEXT: usize = 8;

/// What a host primes its turns with. The default is what a host without
/// settings of its own (a worker, `ligus serve`, `lt`) uses: everything on.
#[derive(Debug, Clone)]
pub struct Priming {
    /// The hand-off card and notes waiting for the responder.
    pub handoff_notes: bool,
    /// The workspace's working notes (marks), and the mark guidance.
    pub marks: bool,
    /// The full-review-queue note, when the queue is over its limit (the
    /// host decided it for this chat).
    pub upstream_note: bool,
    /// When the review queue counts as full.
    pub queue: flow::tremble::TremblePolicy,
}

impl Default for Priming {
    fn default() -> Self {
        Self { handoff_notes: true, marks: true, upstream_note: true, queue: Default::default() }
    }
}

/// What [`prime`] added.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Primed {
    /// The responder got hand-off notes with its hand-off.
    pub parcel: bool,
    /// The full-review-queue note was in the context.
    pub upstream_note: bool,
}

/// `system` with the directive guidance `p` enables. Constant per settings,
/// so the cached prompt prefix is unaffected turn to turn.
pub fn guidance(p: &Priming, system: String) -> String {
    let mut parts: Vec<&str> = Vec::new();
    if p.handoff_notes {
        parts.push(HANDOFF_GUIDANCE);
    }
    if p.marks {
        parts.push(MARK_GUIDANCE);
    }
    if parts.is_empty() {
        system
    } else {
        format!("{system}\n\n{}", parts.join("\n"))
    }
}

/// The chats of `workspace_id` (not its config log), cached until the log or
/// the facts grow: what the review queue counts.
pub fn workspace_chats(svc: &ChatService, workspace_id: Uuid) -> Arc<Vec<ChatSession>> {
    type Cache = Mutex<HashMap<Uuid, ((i64, i64), Arc<Vec<ChatSession>>)>>;
    static CACHE: OnceLock<Cache> = OnceLock::new();
    let cache = CACHE.get_or_init(Default::default);
    let row = (svc.store().max_row_id().unwrap_or(0), svc.store().max_fact_row().unwrap_or(0));
    if let Some((at, chats)) = cache.lock().unwrap_or_else(|e| e.into_inner()).get(&workspace_id) {
        if *at == row {
            return chats.clone();
        }
    }
    let config_id = ligus_core::workspace_config_session_id(workspace_id);
    let chats: Vec<ChatSession> = svc
        .store()
        .list_session_ids()
        .unwrap_or_default()
        .into_iter()
        .filter(|id| *id != config_id)
        .filter_map(|id| svc.load_in(workspace_id, id).ok().flatten())
        .filter(|s| s.workspace_id == workspace_id)
        .collect();
    let chats = Arc::new(chats);
    cache.lock().unwrap_or_else(|e| e.into_inner()).insert(workspace_id, (row, chats.clone()));
    chats
}

/// Append the context block to the turn's last user message: the hand-off
/// card and notes waiting for `agent_id`'s responder, the active working
/// notes, the other agents' task state and the full-queue note. `chats`:
/// the workspace's chats, for the review queue (read only when the note is
/// on). Records how long the hand-off waited.
pub fn prime(
    svc: &mut ChatService,
    session: &ChatSession,
    agent_id: Option<Uuid>,
    p: &Priming,
    chats: &dyn Fn(&ChatService) -> Arc<Vec<ChatSession>>,
    turns: &mut [ChatTurn],
) -> Primed {
    let me = flow::agent_key(agent_id);
    let now = flow::now_ms();
    let mut blocks: Vec<String> = Vec::new();
    let mut primed = Primed::default();
    if p.handoff_notes {
        if let Some(card) = session.flow.pending_handoff_for(&me) {
            primed.parcel = card.parcel.as_ref().is_some_and(|x| !x.is_empty());
            blocks.push(card.render());
            // How long the hand-off waited for its receiver (a device-local fact).
            let wait = flow::EdgeWait { edge: "handoff".into(), reference: card.id.to_string(), wait_ms: (now - card.at_ms).max(0), host_id: String::new(), at_ms: now };
            if let Err(e) = svc.record_flow(session.id, session.workspace_id, FlowRecord::EdgeWait(wait)) {
                tracing::warn!(target: "flow", "couldn't record a hand-off wait: {e}");
            }
        }
    }
    if p.marks {
        let config = svc.flow_config(session.workspace_id).unwrap_or_default();
        if let Some(block) = flow::marks::context_block(config.marks.values(), now, MARKS_IN_CONTEXT) {
            blocks.push(block);
        }
    }
    // Live task state: what the other agents on this chat report, as
    // untrusted, delimited data (ligus_core::memory).
    if let Some(block) = ligus_core::memory::task_context_block(&session.flow.tasks, &me, now, TASK_STATE_IN_CONTEXT, &ligus_core::memory::fresh_nonce()) {
        blocks.push(block);
    }
    if p.upstream_note {
        let gate = flow::tremble::gate_queue(&chats(svc), &p.queue, now);
        if gate.over_limit {
            blocks.push(flow::tremble::stop_upstream_note(&gate));
            primed.upstream_note = true;
        }
    }
    if blocks.is_empty() {
        return primed;
    }
    if let Some(last) = turns.iter_mut().rev().find(|t| t.role == "user") {
        last.content.push_str("\n\n");
        last.content.push_str(CONTEXT_HEADER);
        last.content.push('\n');
        last.content.push_str(&blocks.join("\n"));
    }
    primed
}

/// Before a turn's diff is filed for review: the review bar from the path
/// review rules, and a note on the proposal (and one plain line in the chat)
/// when it touches a file someone else is working on or asked not to touch.
/// The proposal still goes up; a person decides.
pub fn before_file_proposal(svc: &mut ChatService, session_id: Uuid, workspace_id: Uuid, agent_id: Option<Uuid>, proposal: &mut ActionProposal) {
    let config = svc.flow_config(workspace_id).unwrap_or_default();
    // A change under a workspace guard's human gate (dearth brood paths, a
    // lockdown) keeps the strictest bar: a low-bar path rule can't lower it.
    let protected = svc
        .load_in(workspace_id, session_id)
        .ok()
        .flatten()
        .is_some_and(|s| ligus_core::guard::guards_protect(&s, &proposal.changed_files));
    if let Some(kind) = flow::zones::apply_review_bar(proposal, &config.zones, protected) {
        let why = match kind {
            flow::ZoneKind::Core => "it touches core paths",
            flow::ZoneKind::LowBar => "every file is in a low-bar path",
        };
        proposal.body.push_str(&format!(
            "\n\n_Review bar: {} approval(s) from {:?} or above, because {why}._",
            proposal.required_approvals, proposal.approval_role_floor
        ));
    }
    let me = flow::agent_key(agent_id);
    let hits = flow::marks::conflicts(config.marks.values(), &proposal.changed_files, &me, flow::now_ms());
    if hits.is_empty() {
        return;
    }
    let lines: Vec<String> = hits.iter().map(|m| format!("- {}", m.describe_plain())).collect();
    proposal.body.push_str(&format!("\n\n**Touches files others are working on:**\n{}", lines.join("\n")));
    let _ = svc.post_system_note(session_id, workspace_id, conflict_note(&hits));
}

/// The one plain chat line for a change touching others' notes: "Touches
/// src/x.rs, which @b is working on."
pub fn conflict_note(hits: &[&flow::WorkspaceMark]) -> String {
    let parts: Vec<String> = hits.iter().map(|m| m.conflict_phrase()).collect();
    format!("Touches {}.", parts.join("; "))
}

/// What a host saw while a turn ran, for its tag.
#[derive(Debug, Default, Clone)]
pub struct TurnActivity {
    pub calls: u32,
    test_calls: Vec<String>,
    /// How the last test command ended (the tool runner's exit status).
    pub last_test: Option<bool>,
}

impl TurnActivity {
    /// Watch one piece of live tool activity.
    pub fn observe(&mut self, act: &crate::provider::dispatch::StreamActivity) {
        use crate::provider::dispatch::StreamActivity;
        match act {
            StreamActivity::Tool { id, input_json, .. } => {
                self.calls += 1;
                if flow::task_class::is_test_command(input_json) {
                    self.test_calls.push(id.clone());
                }
            }
            StreamActivity::ToolResult { call_id, is_error, .. } => {
                if self.test_calls.contains(call_id) {
                    self.last_test = Some(!is_error);
                }
            }
            StreamActivity::Thinking { .. } | StreamActivity::RateLimit { .. } => {}
        }
    }
}

/// Facts about a finished turn, for [`turn_tag`].
pub struct TagFacts<'a> {
    pub message_id: Uuid,
    pub trigger: Option<&'a ligus_core::ChatMessage>,
    /// The routing decision recorded for the trigger, if any.
    pub decision: Option<&'a flow::RouteDecision>,
    pub agent_id: Option<Uuid>,
    pub runtime_id: &'a str,
    pub host_id: String,
    pub error: Option<&'a str>,
    pub activity: &'a TurnActivity,
    pub proposals: Vec<Uuid>,
    pub primed: Primed,
    pub started_ms: i64,
}

/// The tag a host without a richer one of its own records for a finished
/// turn (a device-local fact): its measured facts, and the hand-off it
/// consumed.
pub fn turn_tag(f: TagFacts<'_>) -> TurnTag {
    let me = flow::agent_key(f.agent_id);
    let text = f.trigger.map(|t| t.body.as_str()).unwrap_or("");
    let decision = f.decision;
    let class = decision.map(|d| d.task_class.clone()).unwrap_or_else(|| flow::task_class::classify(text).to_string());
    let role = if text.contains("[Workflow ·") {
        flow::roles::STAGE
    } else if !f.proposals.is_empty() {
        flow::roles::PROPOSER
    } else if class == flow::task_class::REVIEW {
        flow::roles::REVIEWER
    } else if f.activity.calls > 0 {
        flow::roles::TOOL_RUNNER
    } else {
        flow::roles::CONVERSATION
    };
    let arm = match decision {
        Some(d) if d.mode == flow::RouteMode::Live && d.chosen == me => flow::arms::ROUTED,
        Some(d) if d.mode != flow::RouteMode::Live => flow::arms::SHADOW,
        _ => flow::arms::DIRECT,
    };
    let now = flow::now_ms();
    TurnTag {
        message_id: f.message_id,
        trigger_id: f.trigger.map(|t| t.id),
        agent: me,
        runtime_id: f.runtime_id.to_string(),
        host_id: f.host_id,
        task_class: class,
        role: role.to_string(),
        arm: arm.to_string(),
        upstream_arm: String::new(),
        error: f.error.is_some(),
        error_kind: f.error.map(|e| flow::route::classify_failure(e).as_str().to_string()).unwrap_or_default(),
        tests_passed: f.activity.last_test,
        tool_calls: f.activity.calls,
        duration_ms: (now - f.started_ms).max(0),
        cost_usd: 0.0,
        proposal_ids: f.proposals,
        handoff_parcel: f.primed.parcel,
        at_ms: now,
    }
}
