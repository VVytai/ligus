//! Event-sourced session state — ported from `LigusModels.swift`
//! (`SessionEventKind`, `SessionEvent`, `SessionEventEnvelope`, `EventScope`,
//! `MemberRoleChange`) and the `SessionProjector` in `SessionPersistence.swift`.
//!
//! Swift modeled `SessionEvent` as one struct with a `kind` plus a bag of
//! optional payload fields. Per the clean-replacement plan we use an idiomatic
//! Rust enum — payload data lives on the variant — and the projector is an
//! exhaustive `match`. The internally-tagged `"kind"` discriminant keeps the
//! JSON tags equal to Swift's `SessionEventKind` raw values.
//!
//! Only the Phase-1 spine variants (snapshot, message lifecycle, membership,
//! agent roster, reactions) are implemented; later phases add proposals, runs,
//! actions, review queue, trust, artifacts, vaults, keys, devices, MCP.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::agent::WorkspaceAgent;
use crate::channel::Channel;
use crate::chat::{ChatMessage, MessageReaction};
use crate::crypto::DeviceCertificate;
use crate::identity::{ActorStamp, WorkspaceMember, WorkspaceRole};
use crate::proposal_sets::{PreflightReport, ProposalSet, ScoutAssessment, SetChange, StopReason};
use crate::proposals::{ActionProposal, ProposalApproval, ProposalRefinement};
use crate::session::ChatSession;
use crate::skills::SkillProfile;
use crate::time_util::Timestamp;
use crate::vault::MountedVault;
use crate::workflow::{WorkflowDefinition, WorkflowRun};
use crate::workspace_host::WorkspaceHost;
use crate::workspace_runtime::WorkspaceRuntime;

/// Which log a signed event belongs to. Workspace-scoped events fold into the
/// canonical roster; run-scoped events are run-internal; the rest are session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum EventScope {
    Workspace,
    Session,
    Run,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MemberRoleChange {
    pub member_id: String,
    pub old_role: WorkspaceRole,
    pub new_role: WorkspaceRole,
}

/// A session event. The `"kind"` tag matches Swift's `SessionEventKind` raw
/// values (camelCase).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum SessionEvent {
    /// Full state seed — the base a delta stream is folded onto.
    SessionSnapshot {
        session: Box<ChatSession>,
    },
    MessageAppended {
        message: ChatMessage,
    },
    MessageChunkReceived {
        message_id: Uuid,
        chunk: String,
    },
    /// A streamed reply is finished. `outcome` (additive, 0.5) is the
    /// author's report of how the turn ended and what answered
    /// ([`crate::outcome::ReplyOutcome`]); absent from older writers, which
    /// reads as posted. Display only.
    MessageCompleted {
        message_id: Uuid,
        body: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        outcome: Option<crate::outcome::ReplyOutcome>,
    },
    /// Drop a message from the transcript (used by "regenerate" to replace the
    /// last assistant turn). Idempotent — removing an unknown id is a no-op.
    MessageRemoved {
        message_id: Uuid,
    },
    /// A device claims the right to answer `trigger_id`: despite its wire
    /// name, a claim key ([`crate::turn_claim_key`]), which is the trigger
    /// message itself for a turn with one responder. Because
    /// ownership is account-scoped, all of a person's online devices otherwise
    /// self-elect and double-answer. The fold applies events in canonical
    /// `(lamport, event_id)` order, so the FIRST claim seen per trigger wins
    /// deterministically on every device (see `ChatSession::turn_claims`); a
    /// device that has synced another device's winning claim backs off. Benign
    /// coordination — not projection-gated.
    ///
    /// The device-keyed dispatcher (`crate::dispatch`, design
    /// repos-and-checkouts 11) adds three optional fields, all absent on a
    /// plain first claim (which then folds exactly as before): `epoch`, the
    /// claim generation (absent = 1); `supersedes`, the holder a hand-over
    /// takes the turn from (required past epoch 1); and `repo_id`, the
    /// claiming device's signed statement that it holds a confirmed checkout
    /// of the chat's repo (a covering claim displaces a non-covering holder).
    TurnClaimed {
        trigger_id: Uuid,
        device_id: Uuid,
        #[serde(default, skip_serializing_if = "is_zero_u32")]
        epoch: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        supersedes: Option<Uuid>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        repo_id: Option<Uuid>,
    },
    /// "Run here this time" (chat log; workspace model v3, 5.3): the agent's
    /// owner (or an Admin, for a shared agent) lets the device it signs from
    /// answer the turn `trigger_id` starts for `agent_id`, once, with the
    /// agent's own run spec. Under rules 4 the reply of that one turn from
    /// `device_id` is accepted wherever the agent is placed (G14). Inert
    /// under rules 3 (where only the owner's own devices answer an unbound
    /// agent), and an older build decodes it as `Unknown`.
    TurnDelegated {
        trigger_id: Uuid,
        agent_id: Uuid,
        device_id: Uuid,
    },
    MemberAdded {
        member: WorkspaceMember,
        /// The Admin-issued invite a self-enrollment redeems (an id whose
        /// `JoinApproved { subject: "invite:<id>" }` an Admin signed). Every
        /// self-add into a non-empty workspace needs one; each invite admits
        /// one member. Left out when absent.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        invite: Option<Uuid>,
        /// Redeeming a box admission (Phase B): the admission's redeem key's
        /// signature over [`crate::admission::redemption_message`]; redeeming
        /// a person invite issued with a `redeemKey`: that key's signature
        /// over [`crate::admission::person_redemption_message`]. Left out
        /// when absent.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        proof: Option<Vec<u8>>,
    },
    /// Remove a member. `watermark` names, per signing device (and agent
    /// key) of the member and per log, the newest of their events the remover
    /// held ([`crate::watermark`]): their later events (any not reachable
    /// back from those heads) are judged as of this removal, whatever config
    /// frontier they claim. Left out when empty.
    MemberRemoved {
        member_id: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        watermark: Vec<crate::watermark::Watermark>,
    },
    /// Change a member's role. A demotion carries a `watermark` like a
    /// removal: the member's later events are judged with the new role.
    MemberRoleChanged {
        change: MemberRoleChange,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        watermark: Vec<crate::watermark::Watermark>,
    },
    AgentRosterUpdated {
        agents: Vec<WorkspaceAgent>,
    },
    /// Upsert a single workspace agent (by id) — the per-item delta that
    /// supersedes the whole-list `AgentRosterUpdated`. Two admins each adding a
    /// *different* agent concurrently from their own base both survive; the
    /// list-replace form dropped whichever event sorted earlier in canonical
    /// order. Rides the config log; workspace-scoped.
    AgentUpserted {
        agent: WorkspaceAgent,
    },
    /// Remove a single workspace agent by id (delta). Idempotent — removing an
    /// unknown id is a no-op. Supersedes list-replace `AgentRosterUpdated`.
    AgentRemoved {
        agent_id: Uuid,
    },
    SessionRuntimeChanged {
        runtime_id: String,
    },
    /// Rename the session (manual, or auto-generated from the first exchange).
    SessionTitleChanged {
        title: String,
    },
    /// Soft delete / restore — flips the session's `archived` flag.
    SessionArchivedChanged {
        archived: bool,
    },
    /// Replace the session's loaded skill set.
    SkillsUpdated {
        skills: Vec<SkillProfile>,
    },
    /// Create or update a proposal (upsert by id) — carries the full snapshot.
    /// Used for creation/metadata only; votes ride `ProposalVoteCast` so they
    /// don't clobber each other.
    ProposalUpserted {
        proposal: ActionProposal,
    },
    /// A single vote on a proposal (a delta, not a whole-object snapshot). It
    /// merges into the proposal's approvals set — per-actor last-writer-wins by
    /// canonical order, with quorum recomputed deterministically — so concurrent
    /// votes from different actors are all preserved. Replaces the former
    /// read-modify-write-full-snapshot vote, which silently dropped one of two
    /// concurrent votes.
    ProposalVoteCast {
        proposal_id: Uuid,
        approval: ProposalApproval,
    },
    /// Hide (or restore) a proposal in the Review inbox. A delta, like a vote,
    /// rather than a full-proposal upsert — so clearing the inbox on one device
    /// can't clobber a concurrent vote from another. Deliberately *not* a row
    /// delete: the session is an event-sourced log, so a delete wouldn't survive
    /// a re-fold and wouldn't replicate.
    ProposalDismissed {
        proposal_id: Uuid,
        dismissed: bool,
    },
    /// Set how many days a settled proposal stays in the Review inbox before
    /// it is auto-archived (config log; Admin; 0 = off). Auto-archive is a
    /// view rule over the settled time every device folds alike
    /// ([`crate::proposal_archive`]): no event is written when a proposal
    /// ages out. Additive: an older build decodes it as `Unknown`.
    ProposalArchivePolicySet {
        policy: crate::proposal_archive::ProposalArchivePolicy,
    },
    /// Append a note to a proposal's refinement thread (a comment or change
    /// request) from a human member or role-qualified agent. A delta, like a vote
    /// — it merges into the proposal's `refinements` (idempotent by note id) so
    /// concurrent notes from different actors are all preserved.
    ProposalRefined {
        proposal_id: Uuid,
        refinement: ProposalRefinement,
    },
    /// Open a proposal set: one question, several alternative proposals (filed
    /// first, as ordinary `ProposalUpserted`s carrying `set_id`). The fold
    /// resets every folded field, so an opener can't seed scores or a decision.
    /// See `proposal_sets` for the whole process.
    ProposalSetOpened {
        set: Box<ProposalSet>,
    },
    /// Add an alternative to an open set — a revision of one (`revises`), or a
    /// later agent's competing proposal for the same request.
    ProposalSetAlternativeAdded {
        set_id: Uuid,
        proposal_id: Uuid,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        revises: Option<Uuid>,
    },
    /// One scout agent's blind assessment of one alternative (a delta; the
    /// latest per scout and alternative wins). The fold stamps its round.
    ScoutAssessmentPosted {
        set_id: Uuid,
        assessment: ScoutAssessment,
    },
    /// New evidence arrived (a revision, a human comment, test results): the
    /// set's evaluation round advances and agent support decays. Only
    /// `round == current + 1` folds, so concurrent advances collapse.
    ProposalSetRoundAdvanced {
        set_id: Uuid,
        round: u32,
        #[serde(default)]
        reason: String,
    },
    /// An alternative reached agent quorum ("piping"), or won the tie-break
    /// after the scouting deadline (`tie_break`). Folds only if true at that
    /// point; the first in canonical order wins.
    ProposalSetQuorumReached {
        set_id: Uuid,
        proposal_id: Uuid,
        #[serde(default)]
        tie_break: bool,
        at: Timestamp,
    },
    /// A stop signal: cross-inhibition from the front-runner (`stopped_by`), or
    /// a withdrawal.
    ProposalSetAlternativeStopped {
        set_id: Uuid,
        proposal_id: Uuid,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stopped_by: Option<Uuid>,
        reason: StopReason,
    },
    /// The "fast ↔ careful" dial: agent quorum `k`, human approvals and the
    /// quality bar. Re-stamps every alternative's human gate.
    ProposalSetTuned {
        set_id: Uuid,
        agent_quorum: u32,
        required_approvals: u32,
        quality_bar: u32,
    },
    /// Phase one of the two-phase commit: the pre-flight checks for an
    /// alternative. A failing report returns the set to scouting.
    ProposalSetPreflightRecorded {
        set_id: Uuid,
        proposal_id: Uuid,
        report: PreflightReport,
        at: Timestamp,
    },
    /// The human's final call: the winner that was applied, or `None` to close
    /// the set without one. A winner folds only with human quorum on it and a
    /// passing pre-flight in the current attempt.
    ProposalSetDecided {
        set_id: Uuid,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        winner: Option<Uuid>,
        at: Timestamp,
    },
    /// An applied proposal's change was reverted.
    ProposalReverted {
        proposal_id: Uuid,
        at: Timestamp,
    },
    /// Replace the session's vault source set.
    VaultSourcesUpdated {
        sources: Vec<MountedVault>,
    },
    /// Replace the session's workflow definition set.
    WorkflowDefinitionsUpdated {
        definitions: Vec<WorkflowDefinition>,
    },
    /// Create or update a workflow run (upsert by id) — full snapshot.
    WorkflowRunUpserted {
        run: Box<WorkflowRun>,
    },
    MessageReactionAdded {
        message_id: Uuid,
        reaction: MessageReaction,
    },
    MessageReactionRemoved {
        message_id: Uuid,
        actor_id: String,
        emoji: String,
    },
    /// Publishes an account's signing public key (GitHub-anchored: `account_id`
    /// is derived from the GitHub user id). This is the root a `DeviceCertificate`
    /// chains to. Trust metadata — inert in the session projection; consumed by
    /// the device-roster builder for signature verification. See
    /// docs/security-hardening-plan.md S1.
    AccountKeyRegistered {
        account_id: Uuid,
        signing_public_key: Vec<u8>,
    },
    /// Rotate an account's signing key. `succession_signature` is the NEW key,
    /// signed by the account's CURRENT (pre-rotation) key — proof that the same
    /// owner performed the rotation, not an attacker. The roster accepts the new
    /// key only when that signature verifies against the currently-pinned key; an
    /// absent/forged signature is a contested binding (disputed, fail-closed). This
    /// is what lets a legitimate owner rotate a key without tripping the
    /// first-wins/dispute protection (P2-2). It does NOT re-open the initial
    /// land-grab (a forged FIRST registration) — that still needs an external
    /// anchor (Option C).
    AccountKeyRotated {
        account_id: Uuid,
        new_signing_public_key: Vec<u8>,
        succession_signature: Vec<u8>,
    },
    /// Publishes a device certificate (`device_id → device signing key`, signed
    /// by the account key), extending trust from an account to one of its
    /// devices. Trust metadata — inert in projection; consumed by the roster.
    DeviceCertificateAdded {
        certificate: DeviceCertificate,
    },
    /// Revoke a single device (e.g. a lost/compromised laptop) without removing its
    /// whole account. Folded into the roster's revoked set, so the device can no
    /// longer sign events — even though its account is still a member. Pair with a
    /// `WorkspaceKeyRotation` that excludes the device to also cut its read access.
    /// `watermark` names the device's newest events (per log) the revoker
    /// held; its later events never fold.
    DeviceRevoked {
        device_id: Uuid,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        watermark: Vec<crate::watermark::Watermark>,
    },
    /// Create (or upsert by id) a channel. Rides the workspace-config log
    /// (spec §11); folded into `ChatSession.channels`. Workspace-scoped.
    ChannelCreated {
        channel: Channel,
    },
    /// Rename a channel and/or set its one-line purpose (by id). `purpose` is a
    /// field-level delta, not a co-overwrite of the name: `None` means **leave the
    /// existing purpose unchanged** (a plain rename must not wipe a concurrently or
    /// previously set purpose), while `Some(s)` overwrites it — including `Some("")`
    /// as an explicit *clear*. This decouples the two fields so a rename and a
    /// purpose-set on the same channel no longer clobber each other all-or-nothing.
    ChannelRenamed {
        channel_id: String,
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        purpose: Option<String>,
    },
    /// Reorder channels; `channel_ids` is the new order (ascending position).
    ChannelReordered {
        channel_ids: Vec<String>,
    },
    /// Soft delete / restore a channel and its chats (by id).
    ChannelArchived {
        channel_id: String,
        archived: bool,
    },
    /// Assign THIS chat to a channel (per-chat, session-scoped — not on the
    /// config log). Empty clears the assignment.
    ChatChannelChanged {
        channel_id: String,
    },
    /// Replace the workspace-owned runtime set (spec §12.5) — detached/headless
    /// agents run on these. Rides the config log; workspace-scoped.
    WorkspaceRuntimesUpdated {
        runtimes: Vec<WorkspaceRuntime>,
    },
    /// Upsert a single workspace runtime (by id) — the per-item delta that
    /// supersedes whole-list `WorkspaceRuntimesUpdated`, so two concurrent adds
    /// of different runtimes both survive. Rides the config log; workspace-scoped.
    WorkspaceRuntimeUpserted {
        runtime: WorkspaceRuntime,
    },
    /// Remove a single workspace runtime by id (delta). Idempotent.
    WorkspaceRuntimeRemoved {
        runtime_id: String,
    },
    /// Replace the workspace host roster (spec §12.4) — devices + workers.
    /// Rides the config log; workspace-scoped.
    WorkspaceHostsUpdated {
        hosts: Vec<WorkspaceHost>,
    },
    /// Upsert a single workspace host (by id) — the per-item delta that
    /// supersedes whole-list `WorkspaceHostsUpdated`, so two concurrent host
    /// registrations/heartbeats don't clobber each other. Rides the config log;
    /// workspace-scoped.
    WorkspaceHostUpserted {
        host: WorkspaceHost,
    },
    /// Remove a single workspace host by id (delta). Idempotent.
    WorkspaceHostRemoved {
        host_id: String,
    },
    /// A device claims the coordinator lease for a scope (a workflow run on its
    /// chat log, or the workspace on the config log) at `lease.epoch`. Folded by
    /// `lease::fold_claim`: strictly increasing epochs, first claim per epoch in
    /// canonical order wins (split-brain fencing). Projection also requires the
    /// envelope to be signed by the device it names as holder.
    CoordinatorLeaseClaimed {
        lease: crate::lease::CoordinatorLease,
    },
    /// The holder releases its lease, optionally naming a successor (planned
    /// handover). Must be signed by the holder.
    CoordinatorLeaseReleased {
        release: crate::lease::LeaseRelease,
    },
    /// Switch dearth mode (a workspace-wide tight entrance) on or off, with its
    /// settings. Config log; Admin+, re-checked on ingest.
    DearthModeChanged {
        dearth: crate::guard::DearthMode,
    },
    /// An Admin's approval of a pending join: `subject` is a member id (added
    /// during dearth mode) or a device id (certified during dearth mode). A
    /// second approval from another Admin admits it. Config log; Admin+.
    /// `subject` `invite:<id>` issues a single-use invite; with `admission`
    /// it is a box admission (Phase B, [`crate::admission`]): it admits only
    /// a service member, until it expires. Left out when absent.
    /// `redeemKey` (a person's invite, never with `admission`, which carries
    /// its own): the Ed25519 public key whose secret rides only in the
    /// invite code; the redemption must carry its signature
    /// ([`crate::admission::person_redemption_message`]), so a member who
    /// reads the invite id on the log can't redeem it in the invitee's place.
    /// Left out when absent (an invite issued before it existed redeems as it
    /// always did).
    JoinApproved {
        subject: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        admission: Option<crate::admission::Admission>,
        #[serde(default, rename = "redeemKey", skip_serializing_if = "Option::is_none")]
        redeem_key: Option<Vec<u8>>,
    },
    /// An Admin closes box admission `invite` (Phase B,
    /// [`crate::admission`]): `redeemed` names the one redemption the closer
    /// had seen in time (none: nobody redeemed it). Every other redemption
    /// of that invite is denied wherever it sorts, so neither a backdated
    /// redemption nor a thief of the code admits anyone after the close. It
    /// only narrows: Admin+, no presence, config log.
    AdmissionClosed {
        invite: Uuid,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        redeemed: Option<Uuid>,
    },
    /// The sandbox grants in force (config log; the whole set, replacing the
    /// previous one): extra paths agents may read or write on the host that
    /// runs them, for every agent or per agent, and per agent the shell for
    /// turns a member other than the Owner starts. Admin + presence; turning
    /// an agent's shell grant on or off is the Owner's. Agents never set it
    /// (they hold no presence). Additive (Phase C): an older build decodes it
    /// as `Unknown`, and its agents run without the grants (narrower).
    WorkspaceSandboxSet {
        grants: crate::sandbox::SandboxGrants,
    },
    /// An infection signal locked a chat down (self-medication): its envelope
    /// closes egress and every proposal needs a human approval until a member
    /// clears it. Config log (so the workspace roster authorizes the clear);
    /// any keyholder may raise one, since it only ever tightens.
    ChatLockdownRaised {
        chat_id: Uuid,
        lockdown: crate::guard::ChatLockdown,
    },
    /// A human member (Contributor+) clears lockdowns of a chat: exactly the
    /// raises it names (`raises`, the `ChatLockdownRaised` event ids, at
    /// least one and at most `MAX_LOCKDOWNS_PER_CHAT`), as the clearer saw
    /// them. A raise it doesn't name, or one that sorts after it (which the
    /// clearer can't have held, see `crate::lamport`), stays in force.
    /// Config log; re-checked on ingest.
    ChatLockdownCleared {
        chat_id: Uuid,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        raises: Vec<Uuid>,
    },
    /// The hygiene sweep found a proposal's diff no longer applies to its
    /// chat's branch ("capped dead brood"): marked stale. Session-scoped
    /// content, like a dismissal.
    ProposalMarkedStale {
        proposal_id: Uuid,
    },
    /// A flow record (routing decision, hand-off card, workspace mark, …; see
    /// [`crate::flow::FlowRecord`]). Additive: an older build decodes it as
    /// `Unknown`. Config records ride the workspace-config log.
    FlowRecorded {
        record: crate::flow::FlowRecord,
    },
    /// Set the workspace rules version (config log; Owner only). The fold picks
    /// rules by config position; a version this build doesn't enforce makes
    /// the workspace read-only here (see [`crate::authz::RULES_SUPPORTED`]).
    /// `presence` sets the workspace's WebAuthn relying party (written at
    /// genesis; absent = keep the one in force, `ligus.ai` by default).
    WorkspaceRulesSet {
        version: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        presence: Option<crate::presence::PresencePolicy>,
    },
    /// A proposal's change was carried out. The only way a proposal becomes
    /// `Applied`: a human member (Contributor+) applies exactly the content
    /// that was approved (`diff_digest`, see [`crate::authz::votes::diff_digest`]).
    ProposalApplied {
        proposal_id: Uuid,
        diff_digest: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        commit: Option<String>,
        at: Timestamp,
        /// The proposal's repo (must equal it when the proposal has one).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        repo_id: Option<Uuid>,
        /// The host device that applied it (must be the signer).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        applied_on: Option<Uuid>,
        /// The commit the change was applied onto (40/64 hex).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        base_commit: Option<String>,
        /// The git tree hash after applying (40/64 hex): lets every device
        /// check a replay produced the same tree.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        applied_tree_hash: Option<String>,
        /// The `ProposalApplyRequested` this fulfils (a host applying on a
        /// person's request), if any.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        request_id: Option<Uuid>,
    },
    /// A person asks a host to apply an approved proposal (chat log; a human
    /// Contributor+ through their own device; never an agent; presence when
    /// the proposal is human-gated). See
    /// [`crate::workspace_repo::ApplyRequest`].
    ProposalApplyRequested {
        request: crate::workspace_repo::ApplyRequest,
    },
    /// The host an open apply request named couldn't apply it (chat log;
    /// signed by that very host; Phase B). Closes the request, so a person
    /// may ask again (on this host or another): one applier per proposal.
    ProposalApplyFailed {
        request_id: Uuid,
        proposal_id: Uuid,
        /// Why, in words (at most [`crate::workspace_repo::MAX_APPLY_FAILURE_CHARS`]).
        reason: String,
    },
    /// A person withdraws an open apply request (chat log; its requester or
    /// an Admin, a human through their own device; Phase B). Closes the
    /// request; a host that sees it no longer applies it.
    ProposalApplyWithdrawn {
        request_id: Uuid,
        proposal_id: Uuid,
    },
    /// Add a repository to the workspace (config log; Admin, presence).
    WorkspaceRepoAdded {
        repo: crate::workspace_repo::WorkspaceRepo,
    },
    /// Edit a live repo's display name and default branch (config log;
    /// Admin, no presence: cosmetic). Its canonical name and id never change.
    WorkspaceRepoUpdated {
        repo_id: Uuid,
        display_name: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        default_branch: String,
        /// `Some(false)`: the repo was kept, so it is no longer a scratch
        /// repository (additive; a display hint like
        /// `WorkspaceRepo::scratch`). `Some(true)` is ignored: a repo never
        /// becomes scratch after it was added.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        scratch: Option<bool>,
    },
    /// Remove a repository (config log; Admin, presence). A tombstone until a
    /// later add of the same id.
    WorkspaceRepoRemoved {
        repo_id: Uuid,
    },
    /// Name other spellings of a live repo (config log; Admin, presence;
    /// never an agent): normal-form canonicals the same repo also goes by
    /// (an old owner, a case split on a case-sensitive forge). Replaces the
    /// repo's list; at most 8; disjoint from every live canonical and alias
    /// and no look-alike of one (`workspace_repo::repo_aliases_ok`). Names
    /// only: identity matching on a device that accepted them, never where a
    /// clone connects (design repos-and-checkouts 12).
    WorkspaceRepoAliasesSet {
        repo_id: Uuid,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        aliases: Vec<String>,
    },
    /// Map a host name (an SSH host a forge serves from, say) to a live
    /// repo's canonical host for identity matching (config log; Admin,
    /// presence; never an agent). `host` empty clears the alias. At most 16;
    /// never shadows a live repo's host (`workspace_repo::host_alias_ok`).
    WorkspaceHostAliasSet {
        alias: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        host: String,
    },
    /// Pick this chat's repository (chat log; Contributor; never an agent).
    /// `None` = no repo. Must name a live repo at the author's position.
    ChatRepoSet {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        repo_id: Option<Uuid>,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        base_branch: String,
    },
    /// Pin the commit this chat's branch was cut from, for its repo (chat
    /// log; Contributor; never an agent).
    ChatBasePinned {
        repo_id: Uuid,
        commit: String,
    },
    /// Move this chat's pinned base for its repo from `previous` to `commit`
    /// (chat log; Admin or the chat's creator, a human through their own
    /// device, with presence under rules v2). The only way a pin changes:
    /// `ChatBasePinned` is first-pin-wins. `previous` must be the pin in
    /// force, so two re-pins racing can't both land. Every host with a chat
    /// branch on an earlier pin rebases it onto `commit` by replaying the
    /// chat's ledger there, or refuses the chat's turns visibly.
    ChatBaseRepinned {
        repo_id: Uuid,
        commit: String,
        previous: String,
    },
    /// A host device certifies an agent's own signing key (config log;
    /// Contributor, plus the certificate's own checks in `authz`). Agent-signed
    /// events are judged with the capped Agent tier (`authz::agent`).
    AgentKeyCertified {
        cert: crate::crypto::AgentKeyCertificate,
    },
    /// A signed workspace-key rotation (Phase 0, B1; config log, Admin, plus
    /// presence under rules v2). Its version must follow the authorized head
    /// by one; see [`crate::keys`].
    WorkspaceKeyRotated {
        rotation: crate::keys::SignedRotation,
    },
    /// A device publishes its own X25519 key-agreement key (config log;
    /// signed by that device, `signer_device_id == device_id`). Rotations
    /// seal only to keys published this way, never to a relay directory entry.
    DeviceKeyAgreementPublished {
        device_id: Uuid,
        ka_public: Vec<u8>,
    },
    /// A passkey (or recovery key) for one account (Phase 0, B3; config log).
    /// Signed by a certified, non-delegated device of that account. The
    /// account's first carries its own proof (an assertion by the new
    /// credential over this event, or the recovery key's signature); every
    /// later one needs
    /// presence from a credential the account already has.
    PasskeyRegistered {
        credential: crate::presence::PasskeyCredential,
    },
    /// Remove one of an account's credentials (the account itself, or an
    /// Admin; presence under rules v2).
    PasskeyRemoved {
        account_id: Uuid,
        credential_id: String,
    },
    /// A linked identity for one account (IDENTITY-AND-FORGES §2.2; config
    /// log). Published by a certified, non-delegated device of that account;
    /// a newer link with the same `(provider, host, subject)` supersedes an
    /// older one. Grants nothing: whether it verifies against its forge is
    /// device-local, never fold state. Read by the roster tracker.
    IdentityLinkPublished {
        link: crate::identity_link::IdentityLink,
    },
    /// A person's name and picture (config log; identity model v2, 5):
    /// render-only. Written by the account itself from one of its own,
    /// non-delegated, non-phone devices; content checks in
    /// [`crate::profile::change_ok`]. Never read by a rule.
    ProfileUpdated {
        profile: crate::profile::ProfileChange,
    },
    /// A device's name under one account (config log; identity model v2, 6):
    /// render-only. Written by the device itself or by a non-delegated,
    /// non-phone device of the account. Never read by a rule.
    DeviceLabelSet {
        label: crate::profile::DeviceLabel,
    },
    /// A computer that linked as its person retires the separate member it
    /// was (config log; identity model v2, 8.3). Rules 3 only: removes that
    /// member like a self-leave. See [`crate::retirement`].
    MemberRetired {
        retirement: crate::retirement::MemberRetirement,
    },
    /// A member leaves on its own (config log; workspace model v3, 10.4): a
    /// person from a non-delegated, non-phone device of their account (with
    /// a passkey when the account holds one), a box with `ligus serve
    /// leave`. Never the founder or the last Owner. Under rules 3 it is
    /// display only ("asked to leave"): the member stays, writes and gets
    /// key rotations, so authorization is the same with and without it.
    /// `watermark` names the leaver's own heads, as a removal's does, for
    /// the rules that make a leave a removal. See [`crate::leave`].
    MemberLeft {
        member_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        account_id: Option<Uuid>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        watermark: Vec<crate::watermark::Watermark>,
    },
    /// Remove a linked identity (the account itself, or an Admin for
    /// moderation).
    IdentityLinkRemoved {
        account_id: Uuid,
        link_id: Uuid,
    },
    /// The workspace attachment policy (issue #118; config log; Admin, with
    /// presence): part of the workspace rules. Off until one is set; see
    /// [`crate::attachment::AttachmentPolicy`]. Read by the roster tracker.
    AttachmentPolicySet {
        policy: crate::attachment::AttachmentPolicy,
    },
    /// Block a file by the SHA-256 of its plaintext (config log; Admin; no
    /// presence: it only narrows). A blocked file is refused when shared and
    /// when downloaded, whenever it was shared.
    AttachmentHashBlocked {
        sha256: String,
    },
    /// Lift a block (config log; Admin, with presence).
    AttachmentHashUnblocked {
        sha256: String,
    },
    /// A file shared in a chat (chat log): binds the relay blob to its
    /// author's device, the plaintext's hash and size, its declared type and
    /// its cleaned name. Judged against the attachment policy and the
    /// blocklist at its author's position; a download that doesn't open to
    /// exactly these bytes is refused. An agent never signs one: a file an
    /// agent produced is shared by its host only once a person approved the
    /// proposal it was filed as (`proposal_id`).
    AttachmentShared {
        attachment: crate::attachment::AttachmentRef,
    },
    /// Remove a shared file (chat log; its sharer or an Admin). Every client
    /// stops offering it; the sharer's or the Admin's device also deletes the
    /// blob from the relay.
    AttachmentDeleted {
        attachment_id: Uuid,
    },
    /// Forward-compat catch-all: an event `kind` this build does not recognize
    /// (produced by a newer client). Serde deserializes an unknown tag here
    /// instead of failing the whole stream; it projects as a no-op. The raw
    /// envelope JSON is preserved verbatim in the event store, so a newer peer
    /// still receives the original event intact — only *this* build treats it
    /// as inert. Adding new variants above is therefore backward-compatible.
    #[serde(other)]
    Unknown,
}

impl SessionEvent {
    /// Stable kind string (also the SQLite `kind` column / index key).
    pub fn kind_str(&self) -> &'static str {
        match self {
            SessionEvent::SessionSnapshot { .. } => "sessionSnapshot",
            SessionEvent::MessageAppended { .. } => "messageAppended",
            SessionEvent::MessageChunkReceived { .. } => "messageChunkReceived",
            SessionEvent::MessageCompleted { .. } => "messageCompleted",
            SessionEvent::MessageRemoved { .. } => "messageRemoved",
            SessionEvent::TurnClaimed { .. } => "turnClaimed",
            SessionEvent::TurnDelegated { .. } => "turnDelegated",
            SessionEvent::MemberAdded { .. } => "memberAdded",
            SessionEvent::MemberRemoved { .. } => "memberRemoved",
            SessionEvent::MemberRoleChanged { .. } => "memberRoleChanged",
            SessionEvent::AgentRosterUpdated { .. } => "agentRosterUpdated",
            SessionEvent::AgentUpserted { .. } => "agentUpserted",
            SessionEvent::AgentRemoved { .. } => "agentRemoved",
            SessionEvent::SessionRuntimeChanged { .. } => "sessionRuntimeChanged",
            SessionEvent::SessionTitleChanged { .. } => "sessionTitleChanged",
            SessionEvent::SessionArchivedChanged { .. } => "sessionArchivedChanged",
            SessionEvent::SkillsUpdated { .. } => "skillsUpdated",
            SessionEvent::ProposalUpserted { .. } => "proposalUpserted",
            SessionEvent::ProposalVoteCast { .. } => "proposalVoteCast",
            SessionEvent::ProposalDismissed { .. } => "proposalDismissed",
            SessionEvent::ProposalArchivePolicySet { .. } => "proposalArchivePolicySet",
            SessionEvent::ProposalRefined { .. } => "proposalRefined",
            SessionEvent::ProposalSetOpened { .. } => "proposalSetOpened",
            SessionEvent::ProposalSetAlternativeAdded { .. } => "proposalSetAlternativeAdded",
            SessionEvent::ScoutAssessmentPosted { .. } => "scoutAssessmentPosted",
            SessionEvent::ProposalSetRoundAdvanced { .. } => "proposalSetRoundAdvanced",
            SessionEvent::ProposalSetQuorumReached { .. } => "proposalSetQuorumReached",
            SessionEvent::ProposalSetAlternativeStopped { .. } => "proposalSetAlternativeStopped",
            SessionEvent::ProposalSetTuned { .. } => "proposalSetTuned",
            SessionEvent::ProposalSetPreflightRecorded { .. } => "proposalSetPreflightRecorded",
            SessionEvent::ProposalSetDecided { .. } => "proposalSetDecided",
            SessionEvent::ProposalReverted { .. } => "proposalReverted",
            SessionEvent::VaultSourcesUpdated { .. } => "vaultSourcesUpdated",
            SessionEvent::WorkflowDefinitionsUpdated { .. } => "workflowDefinitionsUpdated",
            SessionEvent::WorkflowRunUpserted { .. } => "workflowRunUpserted",
            SessionEvent::MessageReactionAdded { .. } => "messageReactionAdded",
            SessionEvent::MessageReactionRemoved { .. } => "messageReactionRemoved",
            SessionEvent::AccountKeyRegistered { .. } => "accountKeyRegistered",
            SessionEvent::AccountKeyRotated { .. } => "accountKeyRotated",
            SessionEvent::DeviceCertificateAdded { .. } => "deviceCertificateAdded",
            SessionEvent::DeviceRevoked { .. } => "deviceRevoked",
            SessionEvent::ChannelCreated { .. } => "channelCreated",
            SessionEvent::ChannelRenamed { .. } => "channelRenamed",
            SessionEvent::ChannelReordered { .. } => "channelReordered",
            SessionEvent::ChannelArchived { .. } => "channelArchived",
            SessionEvent::ChatChannelChanged { .. } => "chatChannelChanged",
            SessionEvent::WorkspaceRuntimesUpdated { .. } => "workspaceRuntimesUpdated",
            SessionEvent::WorkspaceRuntimeUpserted { .. } => "workspaceRuntimeUpserted",
            SessionEvent::WorkspaceRuntimeRemoved { .. } => "workspaceRuntimeRemoved",
            SessionEvent::WorkspaceHostsUpdated { .. } => "workspaceHostsUpdated",
            SessionEvent::WorkspaceHostUpserted { .. } => "workspaceHostUpserted",
            SessionEvent::WorkspaceHostRemoved { .. } => "workspaceHostRemoved",
            SessionEvent::CoordinatorLeaseClaimed { .. } => "coordinatorLeaseClaimed",
            SessionEvent::CoordinatorLeaseReleased { .. } => "coordinatorLeaseReleased",
            SessionEvent::DearthModeChanged { .. } => "dearthModeChanged",
            SessionEvent::JoinApproved { .. } => "joinApproved",
            SessionEvent::AdmissionClosed { .. } => "admissionClosed",
            SessionEvent::WorkspaceSandboxSet { .. } => "workspaceSandboxSet",
            SessionEvent::ChatLockdownRaised { .. } => "chatLockdownRaised",
            SessionEvent::ChatLockdownCleared { .. } => "chatLockdownCleared",
            SessionEvent::ProposalMarkedStale { .. } => "proposalMarkedStale",
            SessionEvent::FlowRecorded { .. } => "flowRecorded",
            SessionEvent::WorkspaceRulesSet { .. } => "workspaceRulesSet",
            SessionEvent::ProposalApplied { .. } => "proposalApplied",
            SessionEvent::AgentKeyCertified { .. } => "agentKeyCertified",
            SessionEvent::WorkspaceKeyRotated { .. } => "workspaceKeyRotated",
            SessionEvent::DeviceKeyAgreementPublished { .. } => "deviceKeyAgreementPublished",
            SessionEvent::PasskeyRegistered { .. } => "passkeyRegistered",
            SessionEvent::PasskeyRemoved { .. } => "passkeyRemoved",
            SessionEvent::IdentityLinkPublished { .. } => "identityLinkPublished",
            SessionEvent::ProfileUpdated { .. } => "profileUpdated",
            SessionEvent::DeviceLabelSet { .. } => "deviceLabelSet",
            SessionEvent::MemberRetired { .. } => "memberRetired",
            SessionEvent::MemberLeft { .. } => "memberLeft",
            SessionEvent::IdentityLinkRemoved { .. } => "identityLinkRemoved",
            SessionEvent::ProposalApplyRequested { .. } => "proposalApplyRequested",
            SessionEvent::ProposalApplyFailed { .. } => "proposalApplyFailed",
            SessionEvent::ProposalApplyWithdrawn { .. } => "proposalApplyWithdrawn",
            SessionEvent::WorkspaceRepoAdded { .. } => "workspaceRepoAdded",
            SessionEvent::WorkspaceRepoUpdated { .. } => "workspaceRepoUpdated",
            SessionEvent::WorkspaceRepoRemoved { .. } => "workspaceRepoRemoved",
            SessionEvent::WorkspaceRepoAliasesSet { .. } => "workspaceRepoAliasesSet",
            SessionEvent::WorkspaceHostAliasSet { .. } => "workspaceHostAliasSet",
            SessionEvent::ChatRepoSet { .. } => "chatRepoSet",
            SessionEvent::ChatBasePinned { .. } => "chatBasePinned",
            SessionEvent::ChatBaseRepinned { .. } => "chatBaseRepinned",
            SessionEvent::AttachmentPolicySet { .. } => "attachmentPolicySet",
            SessionEvent::AttachmentHashBlocked { .. } => "attachmentHashBlocked",
            SessionEvent::AttachmentHashUnblocked { .. } => "attachmentHashUnblocked",
            SessionEvent::AttachmentShared { .. } => "attachmentShared",
            SessionEvent::AttachmentDeleted { .. } => "attachmentDeleted",
            SessionEvent::Unknown => "unknown",
        }
    }

    /// Event scope — mirrors `scope(for:)` in `SignedEnvelopeBuilder`.
    pub fn scope(&self) -> EventScope {
        match self {
            SessionEvent::MemberAdded { .. }
            | SessionEvent::MemberRemoved { .. }
            | SessionEvent::MemberRoleChanged { .. }
            | SessionEvent::AgentRosterUpdated { .. }
            | SessionEvent::AgentUpserted { .. }
            | SessionEvent::AgentRemoved { .. }
            | SessionEvent::AccountKeyRegistered { .. }
            | SessionEvent::DeviceCertificateAdded { .. }
            | SessionEvent::ChannelCreated { .. }
            | SessionEvent::ChannelRenamed { .. }
            | SessionEvent::ChannelReordered { .. }
            | SessionEvent::ChannelArchived { .. }
            | SessionEvent::WorkspaceRuntimesUpdated { .. }
            | SessionEvent::WorkspaceRuntimeUpserted { .. }
            | SessionEvent::WorkspaceRuntimeRemoved { .. }
            | SessionEvent::WorkspaceHostsUpdated { .. }
            | SessionEvent::WorkspaceHostUpserted { .. }
            | SessionEvent::WorkspaceHostRemoved { .. }
            | SessionEvent::DearthModeChanged { .. }
            | SessionEvent::JoinApproved { .. }
            | SessionEvent::AdmissionClosed { .. }
            | SessionEvent::WorkspaceSandboxSet { .. }
            | SessionEvent::ProposalArchivePolicySet { .. }
            | SessionEvent::ChatLockdownRaised { .. }
            | SessionEvent::ChatLockdownCleared { .. }
            | SessionEvent::WorkspaceRulesSet { .. }
            | SessionEvent::AgentKeyCertified { .. }
            | SessionEvent::WorkspaceKeyRotated { .. }
            | SessionEvent::DeviceKeyAgreementPublished { .. }
            | SessionEvent::PasskeyRegistered { .. }
            | SessionEvent::PasskeyRemoved { .. }
            | SessionEvent::IdentityLinkPublished { .. }
            | SessionEvent::IdentityLinkRemoved { .. }
            | SessionEvent::ProfileUpdated { .. }
            | SessionEvent::DeviceLabelSet { .. }
            | SessionEvent::MemberRetired { .. }
            | SessionEvent::MemberLeft { .. }
            | SessionEvent::WorkspaceRepoAdded { .. }
            | SessionEvent::WorkspaceRepoUpdated { .. }
            | SessionEvent::WorkspaceRepoRemoved { .. }
            | SessionEvent::WorkspaceRepoAliasesSet { .. }
            | SessionEvent::WorkspaceHostAliasSet { .. }
            | SessionEvent::AttachmentPolicySet { .. }
            | SessionEvent::AttachmentHashBlocked { .. }
            | SessionEvent::AttachmentHashUnblocked { .. } => EventScope::Workspace,
            SessionEvent::FlowRecorded { record } if record.is_config() => EventScope::Workspace,
            SessionEvent::WorkflowRunUpserted { .. } => EventScope::Run,
            _ => EventScope::Session,
        }
    }
}

/// A sequenced, optionally-signed event on a workspace log. Signing
/// (`signer_device_id` / `signature`) is populated in Phase 2.
///
/// Serde is hand-written in [`crate::envelope_wire`]: a received envelope keeps
/// the bytes it arrived as (`raw`), its signature is checked over them, and it
/// is stored and re-sent byte for byte, unknown fields and kinds included. The
/// JSON shape is the camelCase form of the fields below, in this order.
#[derive(Debug, Clone)]
pub struct SessionEventEnvelope {
    pub id: Uuid,
    pub event_id: Uuid,
    pub session_id: Uuid,
    pub workspace_id: Uuid,
    pub sequence: i64,
    /// Lamport timestamp assigned at authoring; it travels with the event and is
    /// never reassigned on ingest. The canonical fold order is
    /// `(lamport, event_id)` — a deterministic total order every device shares,
    /// so projection converges regardless of arrival/insertion order. Absent on
    /// legacy events (`#[serde(default)]` → 0, so they sort first, tie-broken by
    /// `event_id`).
    pub lamport: u64,
    /// Absent on the wire for legacy events: decoded as the default.
    pub timestamp: Timestamp,
    pub actor_stamp: Option<ActorStamp>,
    pub payload: SessionEvent,
    /// Absent on the wire for legacy events: decoded as `Session`.
    pub scope: EventScope,
    pub signer_device_id: Option<Uuid>,
    pub signature: Option<Vec<u8>>,
    /// The bytes this envelope was received as (`None` for one authored here
    /// and not yet round-tripped). Never a key of its own on the wire.
    pub(crate) raw: Option<crate::envelope_wire::RawSigned>,
    /// The key epoch this envelope arrived sealed under (device-local, see
    /// [`SessionEventEnvelope::sealed_epoch`]). Never on the wire.
    pub(crate) sealed_epoch: Option<u32>,
}

/// Equality is over the typed fields; the received bytes are not compared.
impl PartialEq for SessionEventEnvelope {
    fn eq(&self, o: &Self) -> bool {
        self.id == o.id
            && self.event_id == o.event_id
            && self.session_id == o.session_id
            && self.workspace_id == o.workspace_id
            && self.sequence == o.sequence
            && self.lamport == o.lamport
            && self.timestamp == o.timestamp
            && self.actor_stamp == o.actor_stamp
            && self.payload == o.payload
            && self.scope == o.scope
            && self.signer_device_id == o.signer_device_id
            && self.signature == o.signature
    }
}

impl SessionEventEnvelope {
    /// Build an unsigned envelope, deriving scope from the payload.
    pub fn new(session_id: Uuid, workspace_id: Uuid, sequence: i64, payload: SessionEvent) -> Self {
        let scope = payload.scope();
        // A new memory entry and a memory proposal are known by the event
        // that made them (`memory::bound_event_id`).
        let event_id = match &payload {
            SessionEvent::FlowRecorded { record } => crate::memory::bound_event_id(record),
            _ => None,
        }
        .unwrap_or_else(Uuid::new_v4);
        Self {
            id: Uuid::new_v4(),
            event_id,
            session_id,
            workspace_id,
            sequence,
            // Default Lamport = the authoring sequence (monotonic on the author
            // device). Cross-device correctness comes from the runtime stamping a
            // true Lamport clock (bumped on receive) before signing.
            lamport: sequence.max(0) as u64,
            timestamp: Timestamp::now(),
            actor_stamp: None,
            payload,
            scope,
            signer_device_id: None,
            signature: None,
            raw: None,
            sealed_epoch: None,
        }
    }

    /// The canonical, device-independent ordering key. Every device folds events
    /// by this key, so projection is a pure function of the event *set*, not of
    /// arrival order. The `event_id` is the deterministic tie-break for events
    /// that share a Lamport value (concurrent or legacy-zero).
    pub fn canonical_key(&self) -> (u64, Uuid) {
        (self.lamport, self.event_id)
    }
}

impl ChatSession {
    /// The member `member_id` is removed: the readmissions issued for its
    /// account before now no longer let it back in (rules 4,
    /// [`crate::admission::readmission`]).
    fn void_readmissions(&mut self, member_id: &str) {
        let Some(account) = self
            .members
            .iter()
            .find(|m| m.id == member_id)
            .and_then(|m| m.actor.account_id)
        else {
            return;
        };
        let crate::guard::GuardState {
            readmissions,
            service_invites,
            ..
        } = &mut self.guards;
        readmissions.retain(|id| {
            service_invites
                .get(id)
                .is_none_or(|a| a.account_id != Some(account))
        });
    }

    fn next_transcript_seq(&mut self) -> u64 {
        self.transcript_seq += 1;
        self.transcript_seq
    }

    /// Fold a `MessageCompleted` (workspace model v3, 8.1); whether it took
    /// effect. `signer`: the envelope's signer, when the fold has one.
    ///
    /// - A completion without an outcome (an older writer) is `ok`.
    /// - A `canceled` never replaces a reply that already finished another
    ///   way: the stale-stream sweep can't undo a completion it raced.
    /// - A `canceled` reply is taken over by a later completion only from
    ///   the placeholder's own signer (another device of the same account
    ///   may still have been streaming it, E7), or when either signer is
    ///   unknown (an unsigned legacy fold).
    /// - Otherwise the last completion in canonical order wins, as before.
    pub(crate) fn fold_completion(
        &mut self,
        message_id: Uuid,
        body: &str,
        outcome: Option<&crate::outcome::ReplyOutcome>,
        signer: Option<Option<Uuid>>,
    ) -> bool {
        use crate::outcome::ReplyStatus;
        let Some(idx) = self.message_index(message_id) else {
            return false;
        };
        let incoming = outcome.cloned().map(|o| o.sanitized()).unwrap_or_default();
        let m = &self.messages[idx];
        match m.outcome.as_ref().map(|o| o.status) {
            Some(prev) if prev != ReplyStatus::Canceled && incoming.is_canceled() => return false,
            Some(ReplyStatus::Canceled) if !incoming.is_canceled() => {
                let from_signer = match (signer.flatten(), m.appended_by) {
                    (Some(s), Some(first)) => s == first,
                    _ => true,
                };
                if !from_signer {
                    return false;
                }
            }
            _ => {}
        }
        let seq = self.next_transcript_seq();
        let m = &mut self.messages[idx];
        m.body = body.to_string();
        m.is_streaming = false;
        m.outcome = Some(incoming);
        m.posted_seq = Some(seq);
        true
    }

    /// Apply a single delta event in place. `SessionSnapshot` is a base seed,
    /// not a delta, so it is ignored here (handled by [`project`]). Agent
    /// records merge under the rules-3 mirror ([`Self::apply_at`]).
    pub fn apply(&mut self, event: &SessionEvent) {
        self.apply_at(event, crate::agent_run::RunRules::Mirror)
    }

    /// [`Self::apply`] with the agent merge in force at the event's position:
    /// rules 4 ([`crate::agent_run::RunRules::Full`]) keeps full run specs
    /// and the `pool` and `chatCreator` placements; below it they only
    /// mirror the legacy fields.
    pub fn apply_at(&mut self, event: &SessionEvent, run_rules: crate::agent_run::RunRules) {
        match event {
            SessionEvent::SessionSnapshot { .. } => {}
            SessionEvent::MessageAppended { message } => {
                // `superseded` is fold state (`crate::dispatch::note_answer`),
                // never the author's.
                let mut message = message.clone();
                message.superseded = false;
                message.completed_at = None;
                message.appended_at = None;
                message.outcome = None;
                message.appended_by = None;
                // A finished message is posted where it is appended; a
                // streaming placeholder where it completes.
                message.posted_seq = (!message.is_streaming).then(|| self.next_transcript_seq());
                if let Some(idx) = self.message_index(message.id) {
                    // A re-append keeps the first append's time and signer.
                    message.appended_at = self.messages[idx].appended_at;
                    message.appended_by = self.messages[idx].appended_by;
                    self.messages[idx] = message;
                } else {
                    self.messages.push(message);
                }
            }
            SessionEvent::MessageChunkReceived { message_id, chunk } => {
                if let Some(idx) = self.message_index(*message_id) {
                    self.messages[idx].body.push_str(chunk);
                    self.messages[idx].is_streaming = true;
                }
            }
            SessionEvent::MessageCompleted {
                message_id,
                body,
                outcome,
            } => {
                self.fold_completion(*message_id, body, outcome.as_ref(), None);
            }
            SessionEvent::MessageRemoved { message_id } => {
                self.messages.retain(|m| &m.id != message_id);
                crate::dispatch::note_removed(self, *message_id);
            }
            SessionEvent::TurnClaimed {
                trigger_id,
                device_id,
                epoch,
                supersedes,
                repo_id,
            } => {
                // The dispatcher's fold (`crate::dispatch`): a plain first
                // claim wins in canonical order as it always did; a covering
                // claim or a hand-over may move the turn. Deterministic.
                crate::dispatch::fold_claim(
                    self,
                    *trigger_id,
                    crate::dispatch::Claim {
                        device: *device_id,
                        epoch: *epoch,
                        supersedes: *supersedes,
                        repo_id: *repo_id,
                    },
                );
            }
            // Folded with its signed event in projection (`fold_pass`), and
            // only under rules 4.
            SessionEvent::TurnDelegated { .. } => {}
            SessionEvent::MemberAdded { member, invite, .. } => {
                if let Some(id) = invite {
                    self.guards.used_invites.insert(*id);
                }
                // Only reached once authorized: an Admin's re-add (or an
                // allowed self-add) lifts a removal.
                self.guards.removed_members.remove(&member.id);
                if let Some(idx) = self.members.iter().position(|m| m.id == member.id) {
                    self.members[idx] = member.clone();
                } else {
                    // Added back after leaving and being removed: a new stay.
                    self.left.remove(&member.id);
                    self.members.push(member.clone());
                }
            }
            SessionEvent::MemberRemoved { member_id, .. } => {
                if self.members.iter().any(|m| &m.id == member_id) {
                    self.guards.removed_members.insert(member_id.clone());
                }
                self.void_readmissions(member_id);
                self.members.retain(|m| &m.id != member_id);
                self.left.remove(member_id);
            }
            SessionEvent::MemberRoleChanged { change, .. } => {
                if let Some(m) = self.members.iter_mut().find(|m| m.id == change.member_id) {
                    m.role = change.new_role;
                }
            }
            // Whole-list replace — kept for backward-compat (old stored events).
            // New writes use the per-item `AgentUpserted`/`AgentRemoved` deltas
            // below; mixing the two is safe because the canonical fold order
            // resolves them deterministically on every device.
            // Each entry starts over: no sticky field carries across a
            // whole-list replace (workspace model v3, 5.6 rule 4).
            SessionEvent::AgentRosterUpdated { agents } => {
                self.workspace_agents = agents
                    .iter()
                    .map(|a| crate::agent_run::normalize(a, crate::agent_run::RunRules::Mirror))
                    .collect();
                self.workspace_agents
                    .iter_mut()
                    .for_each(WorkspaceAgent::sanitize_color);
            }
            // Per-item agent delta — upsert by id (mirrors `ChannelCreated`),
            // merged with the record it replaces: `run` and `placement` are
            // sticky and always agree with `runtime_id` and `host_id`, which
            // win (`crate::agent_run::merge_upsert`). Rules 3 keeps them a
            // mirror of the legacy fields; rules 4 keeps full run specs.
            SessionEvent::AgentUpserted { agent } => {
                let prev = self.workspace_agents.iter().find(|a| a.id == agent.id);
                let mut agent = crate::agent_run::merge_upsert(prev, agent, run_rules);
                agent.sanitize_color();
                if let Some(slot) = self.workspace_agents.iter_mut().find(|a| a.id == agent.id) {
                    *slot = agent;
                } else {
                    self.workspace_agents.push(agent);
                }
            }
            SessionEvent::AgentRemoved { agent_id } => {
                self.workspace_agents.retain(|a| &a.id != agent_id);
            }
            SessionEvent::SessionRuntimeChanged { runtime_id } => {
                self.runtime_id = runtime_id.clone();
            }
            SessionEvent::SessionTitleChanged { title } => {
                self.title = title.clone();
            }
            SessionEvent::SessionArchivedChanged { archived } => {
                self.archived = *archived;
            }
            SessionEvent::SkillsUpdated { skills } => {
                self.loaded_skills = skills.clone();
            }
            SessionEvent::ProposalUpserted { proposal } => {
                // The repo is derived, not asserted (repos review F1): from
                // the chat's repo when the proposal is created, and never
                // changed by a later upsert.
                let mut proposal = proposal.clone();
                if let Some(slot) = self.proposals.iter_mut().find(|p| p.id == proposal.id) {
                    proposal.repo_id = slot.repo_id;
                    // The comment thread is append-only: it grows by signed
                    // `ProposalRefined` events, never by an edit. An edit
                    // that carries a stale copy (an older client re-upserting
                    // to set `superseded_by`) or extra comments changes
                    // nothing here.
                    proposal.refinements = std::mem::take(&mut slot.refinements);
                    // Settled and archived times are the fold's
                    // (`crate::proposal_archive`), never the writer's.
                    proposal.settled_at = slot.settled_at;
                    proposal.archived_at = slot.archived_at;
                    proposal.archived_by = slot.archived_by;
                    proposal.archive_mark = slot.archive_mark;
                    proposal.keep_unarchived = slot.keep_unarchived;
                    // A verified human approval is for the change that was
                    // reviewed: a re-upsert that changes what would be
                    // applied (patch, files, kind, workflow, command, base)
                    // drops it, so the human gate re-arms for the new content.
                    if crate::authz::votes::diff_digest(slot)
                        != crate::authz::votes::diff_digest(&proposal)
                    {
                        self.guards.verified_approvals.remove(&proposal.id);
                    }
                    *slot = proposal.clone();
                } else {
                    proposal.repo_id = self.repo.as_ref().and_then(|r| r.repo_id);
                    // A new proposal starts with an empty thread.
                    proposal.refinements.clear();
                    proposal.settled_at = None;
                    proposal.archived_at = None;
                    proposal.archived_by = None;
                    // Filed in the inbox, whatever flag its writer set.
                    proposal.archive_mark = Some(false);
                    proposal.keep_unarchived = false;
                    self.proposals.push(proposal.clone());
                }
                crate::proposal_sets::restamp(
                    &self.proposal_sets,
                    &mut self.proposals,
                    proposal.id,
                );
            }
            SessionEvent::ProposalVoteCast {
                proposal_id,
                approval,
            } => {
                if let Some(p) = self.proposals.iter_mut().find(|p| p.id == *proposal_id) {
                    // Per-actor LWW + quorum recompute; folded in canonical order
                    // so the latest vote per actor wins on every device.
                    p.cast_vote(approval.clone());
                }
            }
            SessionEvent::ProposalDismissed {
                proposal_id,
                dismissed,
            } => {
                if let Some(p) = self.proposals.iter_mut().find(|p| p.id == *proposal_id) {
                    p.dismissed = *dismissed;
                }
            }
            SessionEvent::ProposalRefined {
                proposal_id,
                refinement,
            } => {
                if let Some(p) = self.proposals.iter_mut().find(|p| p.id == *proposal_id) {
                    // Idempotent by note id (add_refinement dedups), so a re-folded
                    // event from sync doesn't duplicate the note.
                    p.add_refinement(refinement.clone());
                }
            }
            SessionEvent::ProposalApplied {
                proposal_id,
                diff_digest,
                request_id,
                commit,
                ..
            } => {
                if let Some(p) = self.proposals.iter_mut().find(|p| p.id == *proposal_id) {
                    if p.ready_to_apply() && crate::authz::votes::diff_digest(p) == *diff_digest {
                        p.status = crate::proposals::ProposalStatus::Applied;
                        if !self.applied_order.contains(proposal_id) {
                            self.applied_order.push(*proposal_id);
                        }
                    }
                }
                if let Some(rid) = request_id.filter(|r| self.apply_requests.contains_key(r)) {
                    self.apply_outcomes.entry(rid).or_insert_with(|| {
                        crate::workspace_repo::ApplyOutcome::Applied {
                            commit: commit.clone(),
                        }
                    });
                }
            }
            SessionEvent::ProposalApplyRequested { request } => {
                self.apply_requests
                    .entry(request.id)
                    .or_insert_with(|| request.clone());
            }
            SessionEvent::ProposalApplyFailed {
                request_id, reason, ..
            } => {
                if self.apply_requests.contains_key(request_id) {
                    self.apply_outcomes.entry(*request_id).or_insert_with(|| {
                        crate::workspace_repo::ApplyOutcome::Failed {
                            reason: reason.clone(),
                        }
                    });
                }
            }
            SessionEvent::ProposalApplyWithdrawn { request_id, .. } => {
                if self.apply_requests.contains_key(request_id) {
                    self.apply_outcomes
                        .entry(*request_id)
                        .or_insert(crate::workspace_repo::ApplyOutcome::Withdrawn);
                }
            }
            // A chat's pin is per repo and outlives switching repos: pointing
            // the chat away and back restores the repo's pin, never clears
            // it (else any Contributor could re-pin by switching twice,
            // review residual 3).
            SessionEvent::ChatRepoSet {
                repo_id,
                base_branch,
            } => {
                let base_commit = repo_id
                    .and_then(|r| self.repo_bases.get(&r))
                    .and_then(|h| h.last().cloned());
                self.repo = Some(crate::workspace_repo::ChatRepo {
                    repo_id: *repo_id,
                    base_branch: base_branch.clone(),
                    base_commit,
                });
            }
            // First pin wins: a later `ChatBasePinned` for a repo that has a
            // pin (two hosts cutting the branch at once, or a member trying
            // to move it) changes nothing. Moving it is `ChatBaseRepinned`.
            SessionEvent::ChatBasePinned { repo_id, commit } => {
                if !self.repo_bases.contains_key(repo_id)
                    && self
                        .repo
                        .as_ref()
                        .is_some_and(|r| r.repo_id == Some(*repo_id))
                {
                    self.repo_bases.insert(*repo_id, vec![commit.clone()]);
                    if let Some(r) = self.repo.as_mut() {
                        r.base_commit = Some(commit.clone());
                    }
                }
            }
            // A re-pin lands only on the pin it names as `previous` (a
            // compare-and-swap in the fold; authz checks the same), and
            // keeps the earlier pins: a host's branch on any of them
            // follows by rebasing.
            SessionEvent::ChatBaseRepinned {
                repo_id,
                commit,
                previous,
            } => {
                let current = self.repo_bases.get(repo_id).and_then(|h| h.last());
                if current == Some(previous)
                    && commit != previous
                    && self
                        .repo
                        .as_ref()
                        .is_some_and(|r| r.repo_id == Some(*repo_id))
                {
                    let history = self.repo_bases.entry(*repo_id).or_default();
                    if history.len() < crate::workspace_repo::MAX_BASE_PINS {
                        history.push(commit.clone());
                        if let Some(r) = self.repo.as_mut() {
                            r.base_commit = Some(commit.clone());
                        }
                    }
                }
            }
            // Read by the roster tracker (authz::timeline), not the session.
            SessionEvent::WorkspaceRepoAdded { .. }
            | SessionEvent::WorkspaceRepoUpdated { .. }
            | SessionEvent::WorkspaceRepoRemoved { .. }
            | SessionEvent::WorkspaceRepoAliasesSet { .. }
            | SessionEvent::WorkspaceHostAliasSet { .. } => {}
            // Read by the roster tracker (authz::timeline), not the session.
            SessionEvent::WorkspaceRulesSet { .. }
            | SessionEvent::AgentKeyCertified { .. }
            | SessionEvent::WorkspaceKeyRotated { .. }
            | SessionEvent::DeviceKeyAgreementPublished { .. }
            | SessionEvent::PasskeyRegistered { .. }
            | SessionEvent::PasskeyRemoved { .. }
            | SessionEvent::IdentityLinkPublished { .. }
            | SessionEvent::IdentityLinkRemoved { .. }
            | SessionEvent::AttachmentPolicySet { .. }
            | SessionEvent::AttachmentHashBlocked { .. }
            | SessionEvent::AttachmentHashUnblocked { .. } => {}
            // Folded with their signed author in projection (`fold_pass`),
            // never from a bare payload.
            SessionEvent::AttachmentShared { .. } | SessionEvent::AttachmentDeleted { .. } => {}
            // Folded with their signed event in projection (`fold_pass`).
            SessionEvent::ProfileUpdated { .. } | SessionEvent::DeviceLabelSet { .. } => {}
            // Allowed only under rules 3 (`authz::retire`): the member leaves.
            SessionEvent::MemberRetired { retirement } => {
                if self.members.iter().any(|m| m.id == retirement.member_id) {
                    self.guards
                        .removed_members
                        .insert(retirement.member_id.clone());
                }
                self.void_readmissions(&retirement.member_id);
                // The linked computer's host passes to the person (8.3).
                let successor = self
                    .members
                    .iter()
                    .find(|m| m.actor.account_id == Some(retirement.successor_account_id))
                    .map(|m| m.id.clone());
                if let Some(s) = successor {
                    let device = retirement.device_id.to_string();
                    for h in self.workspace_hosts.iter_mut() {
                        if h.id == device && h.owner_actor_id == retirement.member_id {
                            h.owner_actor_id = s.clone();
                        }
                    }
                }
                self.members.retain(|m| m.id != retirement.member_id);
                self.retired.insert(
                    retirement.member_id.clone(),
                    retirement.successor_account_id,
                );
                self.left.remove(&retirement.member_id);
            }
            // Folded with its signed event in projection (`fold_pass`):
            // display only under rules 3 (`crate::leave`).
            SessionEvent::MemberLeft { .. } => {}
            SessionEvent::ProposalReverted { proposal_id, .. } => {
                if let Some(p) = self.proposals.iter_mut().find(|p| p.id == *proposal_id) {
                    p.reverted = p.status == crate::proposals::ProposalStatus::Applied;
                }
            }
            SessionEvent::ProposalSetOpened { .. }
            | SessionEvent::ProposalSetAlternativeAdded { .. }
            | SessionEvent::ScoutAssessmentPosted { .. }
            | SessionEvent::ProposalSetRoundAdvanced { .. }
            | SessionEvent::ProposalSetQuorumReached { .. }
            | SessionEvent::ProposalSetAlternativeStopped { .. }
            | SessionEvent::ProposalSetTuned { .. }
            | SessionEvent::ProposalSetPreflightRecorded { .. }
            | SessionEvent::ProposalSetDecided { .. } => {
                if let Some(change) = set_change(event) {
                    crate::proposal_sets::apply(
                        &mut self.proposal_sets,
                        &mut self.proposals,
                        change,
                    );
                }
            }
            SessionEvent::VaultSourcesUpdated { sources } => {
                self.vault_sources = sources.clone();
            }
            SessionEvent::WorkflowDefinitionsUpdated { definitions } => {
                self.workflow_definitions = definitions.clone();
            }
            SessionEvent::WorkflowRunUpserted { run } => {
                // A coordinator write under an epoch a newer claim has superseded
                // is fenced (the laying-worker case: two devices both driving).
                if !crate::lease::write_is_current(
                    &self.guards.leases,
                    crate::lease::LeaseScope::WorkflowRun,
                    &run.id.to_string(),
                    run.lease_epoch,
                ) {
                    return;
                }
                if let Some(slot) = self.workflow_runs.iter_mut().find(|r| r.id == run.id) {
                    // Who created the run is fixed by its first write (S4).
                    let (creator, initiator) =
                        (slot.creator_device_id, slot.initiator_actor_id.clone());
                    *slot = (**run).clone();
                    slot.creator_device_id = creator;
                    slot.initiator_actor_id = initiator;
                } else {
                    self.workflow_runs.push((**run).clone());
                }
            }
            SessionEvent::MessageReactionAdded {
                message_id,
                reaction,
            } => {
                if let Some(idx) = self.message_index(*message_id) {
                    let msg = &mut self.messages[idx];
                    if !msg.reactions.iter().any(|r| r.is_same_vote(reaction)) {
                        msg.reactions.push(reaction.clone());
                    }
                }
            }
            SessionEvent::MessageReactionRemoved {
                message_id,
                actor_id,
                emoji,
            } => {
                if let Some(idx) = self.message_index(*message_id) {
                    self.messages[idx]
                        .reactions
                        .retain(|r| !(&r.actor_id == actor_id && &r.emoji == emoji));
                }
            }
            // Channels — folded on the workspace-config log (upsert/patch by id).
            SessionEvent::ChannelCreated { channel } => {
                if let Some(slot) = self.channels.iter_mut().find(|c| c.id == channel.id) {
                    *slot = channel.clone();
                } else {
                    self.channels.push(channel.clone());
                }
            }
            SessionEvent::ChannelRenamed {
                channel_id,
                name,
                purpose,
            } => {
                if let Some(c) = self.channels.iter_mut().find(|c| &c.id == channel_id) {
                    c.name = name.clone();
                    // Field-level delta: `None` leaves the existing purpose intact
                    // (a rename never wipes a concurrently/previously set purpose);
                    // `Some(s)` overwrites, with an empty string being a clear.
                    if let Some(p) = purpose {
                        c.purpose = if p.is_empty() { None } else { Some(p.clone()) };
                    }
                }
            }
            SessionEvent::ChannelReordered { channel_ids } => {
                for (pos, id) in channel_ids.iter().enumerate() {
                    if let Some(c) = self.channels.iter_mut().find(|c| &c.id == id) {
                        c.position = pos as i32;
                    }
                }
            }
            SessionEvent::ChannelArchived {
                channel_id,
                archived,
            } => {
                if let Some(c) = self.channels.iter_mut().find(|c| &c.id == channel_id) {
                    c.archived = *archived;
                }
            }
            // Per-chat channel assignment (session-scoped).
            SessionEvent::ChatChannelChanged { channel_id } => {
                self.channel_id = channel_id.clone();
            }
            // Whole-list replace — kept for backward-compat (old stored events).
            SessionEvent::WorkspaceRuntimesUpdated { runtimes } => {
                self.workspace_runtimes = runtimes.clone();
            }
            // Per-item runtime delta — upsert / remove by id.
            SessionEvent::WorkspaceRuntimeUpserted { runtime } => {
                if let Some(slot) = self
                    .workspace_runtimes
                    .iter_mut()
                    .find(|r| r.id == runtime.id)
                {
                    *slot = runtime.clone();
                } else {
                    self.workspace_runtimes.push(runtime.clone());
                }
            }
            SessionEvent::WorkspaceRuntimeRemoved { runtime_id } => {
                self.workspace_runtimes.retain(|r| &r.id != runtime_id);
            }
            // Whole-list replace — kept for backward-compat (old stored events).
            SessionEvent::WorkspaceHostsUpdated { hosts } => {
                self.workspace_hosts = hosts.clone();
            }
            // Per-item host delta — upsert / remove by id.
            SessionEvent::WorkspaceHostUpserted { host } => {
                crate::workspace_host::upsert_sticky(&mut self.workspace_hosts, host)
            }
            SessionEvent::WorkspaceHostRemoved { host_id } => {
                self.workspace_hosts.retain(|h| &h.id != host_id);
            }
            SessionEvent::FlowRecorded { record } => self.flow.apply(record),
            // Trust metadata — inert in the session projection; consumed only by
            // the device-roster builder (see ligus-runtime::envelope_verifier).
            SessionEvent::AccountKeyRegistered { .. }
            | SessionEvent::AccountKeyRotated { .. }
            | SessionEvent::DeviceCertificateAdded { .. } => {}
            // Recorded once authorized (Admin+, checked on ingest), so the
            // trust roster can tell a real revocation from a forged one.
            SessionEvent::DeviceRevoked { device_id, .. } => {
                self.guards.revoked_devices.insert(*device_id);
            }
            SessionEvent::CoordinatorLeaseClaimed { lease } => {
                crate::lease::fold_claim(&mut self.guards.leases, lease);
            }
            SessionEvent::CoordinatorLeaseReleased { release } => {
                crate::lease::fold_release(&mut self.guards.leases, release);
            }
            SessionEvent::DearthModeChanged { dearth } => {
                // Switching off returns to normal rules: pending joins land.
                if !dearth.enabled {
                    for p in std::mem::take(&mut self.guards.pending_members) {
                        self.guards.removed_members.remove(&p.member.id);
                        if !self.members.iter().any(|m| m.id == p.member.id) {
                            self.members.push(p.member);
                        }
                    }
                }
                self.guards.dearth = Some(dearth.clone());
            }
            // Folded with its author in projection (`guard::fold_authored`).
            SessionEvent::JoinApproved { .. } => {}
            // A closed admission admits no one later in the fold; the
            // redemptions it doesn't name are denied in a second pass
            // (`fold_log`).
            SessionEvent::AdmissionClosed { invite, redeemed } => {
                self.guards.used_invites.insert(*invite);
                self.guards
                    .closed_admissions
                    .entry(*invite)
                    .or_default()
                    .push(*redeemed);
            }
            SessionEvent::WorkspaceSandboxSet { grants } => {
                self.guards.sandbox_grants = grants.clone();
            }
            SessionEvent::ProposalArchivePolicySet { policy } => {
                self.guards.proposal_archive = Some(*policy);
            }
            SessionEvent::ChatLockdownRaised { chat_id, lockdown } => {
                let list = self.guards.lockdowns.entry(*chat_id).or_default();
                // A lockdown is known by the event that raised it, never by
                // the id its raiser picked: a raise reusing another's id
                // (backdated before it, say) is a lockdown of its own, so it
                // can't hide that raise or have a clear that names only
                // itself lift it. Two signers' copies under one raise id
                // (`crate::copies`) are both shown.
                let same = |l: &crate::guard::ChatLockdown| match lockdown.raise_event_id {
                    Some(_) => l == lockdown,
                    None => l.raise_event_id.is_none() && l.id == lockdown.id,
                };
                if !list.iter().any(same) {
                    list.push(lockdown.clone());
                }
            }
            SessionEvent::ChatLockdownCleared { chat_id, raises } => {
                if let Some(list) = self.guards.lockdowns.get_mut(chat_id) {
                    list.retain(|l| !l.raise_event_id.is_some_and(|r| raises.contains(&r)));
                    if list.is_empty() {
                        self.guards.lockdowns.remove(chat_id);
                    }
                }
            }
            SessionEvent::ProposalMarkedStale { proposal_id } => {
                if self.proposals.iter().any(|p| p.id == *proposal_id) {
                    self.guards.stale_proposals.insert(*proposal_id);
                }
            }
            // Unrecognized (newer-client) event — inert in this build.
            SessionEvent::Unknown => {}
        }
    }
}

/// The proposal-set view of a `SessionEvent`, for [`crate::proposal_sets::apply`].
fn is_zero_u32(n: &u32) -> bool {
    *n == 0
}

fn set_change(event: &SessionEvent) -> Option<SetChange<'_>> {
    Some(match event {
        SessionEvent::ProposalSetOpened { set } => SetChange::Opened(set),
        SessionEvent::ProposalSetAlternativeAdded {
            set_id,
            proposal_id,
            revises,
        } => SetChange::AlternativeAdded {
            set_id: *set_id,
            proposal_id: *proposal_id,
            revises: *revises,
        },
        SessionEvent::ScoutAssessmentPosted { set_id, assessment } => SetChange::Assessed {
            set_id: *set_id,
            assessment,
        },
        SessionEvent::ProposalSetRoundAdvanced { set_id, round, .. } => SetChange::RoundAdvanced {
            set_id: *set_id,
            round: *round,
        },
        SessionEvent::ProposalSetQuorumReached {
            set_id,
            proposal_id,
            tie_break,
            at,
        } => SetChange::QuorumReached {
            set_id: *set_id,
            proposal_id: *proposal_id,
            tie_break: *tie_break,
            at: *at,
        },
        SessionEvent::ProposalSetAlternativeStopped {
            set_id,
            proposal_id,
            stopped_by,
            reason,
        } => SetChange::Stopped {
            set_id: *set_id,
            proposal_id: *proposal_id,
            stopped_by: *stopped_by,
            reason: *reason,
        },
        SessionEvent::ProposalSetTuned {
            set_id,
            agent_quorum,
            required_approvals,
            quality_bar,
        } => SetChange::Tuned {
            set_id: *set_id,
            agent_quorum: *agent_quorum,
            required_approvals: *required_approvals,
            quality_bar: *quality_bar,
        },
        SessionEvent::ProposalSetPreflightRecorded {
            set_id,
            proposal_id,
            report,
            at,
        } => SetChange::Preflight {
            set_id: *set_id,
            proposal_id: *proposal_id,
            report,
            at: *at,
        },
        SessionEvent::ProposalSetDecided { set_id, winner, at } => SetChange::Decided {
            set_id: *set_id,
            winner: *winner,
            at: *at,
        },
        _ => return None,
    })
}

/// Fold an envelope set into the current session state.
///
/// Convergence contract: projection is a pure function of the event **set**, not
/// of arrival or insertion order. Events are folded in the canonical total order
/// `(lamport, event_id)` (see [`SessionEventEnvelope::canonical_key`]), so two
/// devices that hold the same events — in any order — project identical state.
///
/// The state is seeded by the base snapshot (see base selection below), then
/// every later event is folded on top (later snapshots are inert — see
/// [`ChatSession::apply`]). Seeding from the *latest* snapshot instead would drop
/// any concurrent delta that a peer authored before that snapshot but which the
/// snapshot's creator hadn't yet seen — a real divergence/loss under multi-device
/// compaction. Seeding from the earliest (valid) snapshot replays every delta, so
/// nothing is dropped and all devices converge on the identical set. (A device
/// that joined mid-stream seeds from the recent snapshot it was handed — that
/// snapshot is simply its earliest.) Returns `None` if the set contains no
/// snapshot.
///
/// ## Seed trust root (security residual B2)
///
/// `lamport` is an attacker-settable envelope field and `SessionSnapshot` is a
/// full-state overwrite, so a malicious keyholder could forge a `lamport: 0`
/// snapshot that sorts *before* the genuine creation seed and rewrite the roster
/// for every peer (workspace takeover). The base is therefore chosen not as the
/// bare earliest snapshot but as the earliest **self-consistent creation seed**
/// (see [`is_self_consistent_seed`]): one authored by the very actor it names as
/// `creator_actor_id`, who is the *sole* Owner it grants. A forged snapshot that
/// keeps the victim's roster while elevating the attacker, or that names a creator
/// it was not signed by, fails this test and is skipped as a base candidate — the
/// real creation seed (always self-consistent, per `ChatService::create_chat` /
/// `ensure_workspace_config`) wins, and the forgery, sorting before it, is dropped
/// entirely.
///
/// If the set contains no self-consistent creation seed — a joiner holding only a
/// compaction tail (authored by a non-creator Owner, multi-owner roster), or a
/// legacy unsigned/unstamped seed — the base falls back to the earliest snapshot
/// of any kind, so legitimate compaction, joins, and legacy logs still project.
/// The predicate is a deterministic function of each envelope, so every device
/// reaches the identical base choice ⇒ convergence is preserved.
///
/// ## B2 residual closed: the out-of-band founder pin
///
/// A fully self-consistent seed a keyholder mints *as themselves* (`creator =
/// self`, self as the lone Owner, `lamport: 0`) is indistinguishable *in-band*
/// from a genuine founding: it satisfies [`is_self_consistent_seed`] and, sorting
/// first, would displace the real seed as base once it syncs (a fork/eviction
/// takeover). Closing it requires an out-of-band anchor — **who legitimately
/// founded this workspace** — carried by the `hivews1:` invite (see
/// `WorkspaceConn::founder_actor_id` in `app`) and threaded into projection via
/// [`project_with_founder`].
///
/// When a `trusted_founder` is pinned, the base MUST be a self-consistent seed
/// *authored by and naming that founder* as `creator_actor_id`. A forged
/// self-consistent seed from anyone else is rejected as base **even if its lamport
/// is lower**, so the real founder's seed wins regardless of a competing lamport-0
/// forgery — and the forgery, sorting before the chosen base, is dropped entirely.
/// The pin is a fixed string identical on every device (it rode the same invite),
/// so base selection stays a deterministic function of the event set ⇒ convergence
/// holds. [`project`] (no pin) keeps the pre-existing earliest-self-consistent-seed
/// behavior for workspaces created locally, joined without a founder-bearing
/// invite, or on legacy logs.
///
/// Residual: a peer that holds a forged seed but has **not yet synced** the real
/// founder's seed has no founder-matching base to prefer, so it falls back to the
/// earliest self-consistent seed (possibly the forgery) until the genuine seed
/// arrives — at which point the pin makes the founder's seed win. Likewise a
/// joiner who never received an invite carrying `founder_actor_id` (`None` pin)
/// gets only the in-band self-consistency guarantee.
///
/// Cost note: this replays from the base snapshot rather than the newest, trading
/// a bounded-load optimization for correctness. Causal-frontier snapshots (a
/// per-source watermark that lets a newer snapshot safely subsume deltas) are the
/// future optimization; correctness comes first.
pub fn project(envelopes: &[SessionEventEnvelope]) -> Option<ChatSession> {
    project_with_founder(envelopes, None)
}

/// [`project`], but pinned to a `trusted_founder` (an out-of-band account id from
/// the workspace invite) — the B2 residual fix. See [`project`] for the base
/// selection rule and convergence argument. `None` is exactly [`project`].
pub fn project_with_founder(
    envelopes: &[SessionEventEnvelope],
    trusted_founder: Option<&str>,
) -> Option<ChatSession> {
    project_with_options(envelopes, trusted_founder, None)
}

/// Like [`project_with_founder`], but events whose `workspace_id` equals
/// `trusted_workspace` skip ingest-time authorization. This is ONLY for the
/// device-local workspace — private, single-device, never-synced — where there is
/// no untrusted peer to defend against and an identity churn would otherwise make
/// the projection drop the sole user's own governance events (leaving them a
/// stranded Contributor in their own Home). Convergence is unaffected: a local
/// workspace lives on one device, so there is no second projector to disagree.
///
/// This fold has no workspace roster: use it for a workspace-config log (which
/// is its own roster) and in tests. A chat log is folded with
/// [`project_authorized`].
pub fn project_with_options(
    envelopes: &[SessionEventEnvelope],
    trusted_founder: Option<&str>,
    trusted_workspace: Option<Uuid>,
) -> Option<ChatSession> {
    fold(
        envelopes,
        trusted_founder,
        trusted_workspace,
        WorkspaceAuthz::Unchecked,
        None,
        None,
    )
}

/// How a chat log's workspace-authorized events are judged.
#[derive(Debug, Clone, Copy)]
pub enum WorkspaceAuthz<'a> {
    /// No workspace roster (the config log itself, tests): legacy semantics.
    Unchecked,
    /// Against the workspace config log's roster history.
    Timeline(&'a crate::authz::ConfigTimeline),
    /// The workspace's config log hasn't synced: such events are held.
    NoConfigLog,
}

/// Fold a **chat** log, judging every event that needs the workspace roster
/// against the config-log roster at the event's frontier (see
/// [`crate::authz`]). Deterministic over the chat's event set and the config
/// log's, so devices holding the same events project the same chat.
pub fn project_authorized(
    envelopes: &[SessionEventEnvelope],
    trusted_founder: Option<&str>,
    trusted_workspace: Option<Uuid>,
    workspace: WorkspaceAuthz<'_>,
) -> Option<ChatSession> {
    fold(
        envelopes,
        trusted_founder,
        trusted_workspace,
        workspace,
        None,
        None,
    )
}

/// Fold a **workspace-config** log and record its roster at every position.
pub fn project_config(
    envelopes: &[SessionEventEnvelope],
    trusted_founder: Option<&str>,
    trusted_workspace: Option<Uuid>,
) -> (Option<ChatSession>, crate::authz::ConfigTimeline) {
    let mut timeline = crate::authz::ConfigTimeline::default();
    let session = fold(
        envelopes,
        trusted_founder,
        trusted_workspace,
        WorkspaceAuthz::Unchecked,
        Some(&mut timeline),
        None,
    );
    (session, timeline.finish_if_begun())
}

/// The fold's verdict on one event (see [`fold_decisions`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Allowed,
    Denied,
    Held,
}

/// Every event's verdict in a fold (the base seed and anything sorting before
/// it are absent), for audits and the authorization property tests.
///
/// By event id. An id kept under more than one copy (different signers, see
/// [`crate::copies`]) is `Allowed` when any copy is (else `Held` when any
/// is); an id none of whose copies is kept is `Denied`. Code that acts on
/// one envelope's verdict reads [`fold_copy_decisions`] instead.
pub fn fold_decisions(
    envelopes: &[SessionEventEnvelope],
    trusted_founder: Option<&str>,
    trusted_workspace: Option<Uuid>,
    workspace: WorkspaceAuthz<'_>,
) -> std::collections::BTreeMap<Uuid, Verdict> {
    let mut out = std::collections::BTreeMap::new();
    fold(
        envelopes,
        trusted_founder,
        trusted_workspace,
        workspace,
        None,
        Some(&mut out),
    );
    out
}

/// Every kept copy's verdict in a fold (see [`crate::copies`]).
#[derive(Debug, Clone, Default)]
pub struct CopyVerdicts {
    by_copy: std::collections::BTreeMap<crate::copies::CopyRef, Verdict>,
    copies: crate::copies::Copies,
}

impl CopyVerdicts {
    /// The verdict on this very envelope: a copy the fold left out (another
    /// signer's forgery under a real id, an equivocation) is `Denied`, never
    /// the verdict of the copy it shares an id with. `None` for an envelope
    /// the fold never judged (the base seed, anything before it) and for a
    /// lamport witness.
    pub fn get(&self, env: &SessionEventEnvelope) -> Option<Verdict> {
        if crate::lamport::is_witness(env) {
            return None;
        }
        match self.copies.of(env) {
            Some(r) => self.by_copy.get(&r).copied(),
            None => Some(Verdict::Denied),
        }
    }
}

/// [`fold_decisions`] by copy: what each envelope's own verdict is.
pub fn fold_copy_decisions(
    envelopes: &[SessionEventEnvelope],
    trusted_founder: Option<&str>,
    trusted_workspace: Option<Uuid>,
    workspace: WorkspaceAuthz<'_>,
) -> CopyVerdicts {
    let mut by_copy = std::collections::BTreeMap::new();
    let (_, copies, _) = fold_copies(
        envelopes,
        trusted_founder,
        trusted_workspace,
        workspace,
        None,
        Some(&mut by_copy),
    );
    CopyVerdicts { by_copy, copies }
}

/// Fold one log. A workspace-config log is folded twice when it holds a cut
/// (Phase A, item 2): the first pass finds the allowed removals, demotions
/// and revocations; the second denies the cut members' and devices' events
/// that sort before their cut and aren't covered by its watermark (a
/// backdated config event), then is the result. Both passes are functions of
/// the event set, so the result is the same in any delivery order.
fn fold(
    envelopes: &[SessionEventEnvelope],
    trusted_founder: Option<&str>,
    trusted_workspace: Option<Uuid>,
    workspace: WorkspaceAuthz<'_>,
    timeline: Option<&mut crate::authz::ConfigTimeline>,
    decisions: Option<&mut std::collections::BTreeMap<Uuid, Verdict>>,
) -> Option<ChatSession> {
    let mut by_copy = decisions
        .as_ref()
        .map(|_| std::collections::BTreeMap::new());
    let (out, _, dropped) = fold_copies(
        envelopes,
        trusted_founder,
        trusted_workspace,
        workspace,
        timeline,
        by_copy.as_mut(),
    );
    if let (Some(d), Some(by_copy)) = (decisions, by_copy) {
        let rank = |v: Verdict| match v {
            Verdict::Allowed => 2,
            Verdict::Held => 1,
            Verdict::Denied => 0,
        };
        for ((id, _), v) in by_copy {
            let e = d.entry(id).or_insert(v);
            if rank(v) > rank(*e) {
                *e = v;
            }
        }
        for id in dropped {
            d.entry(id).or_insert(Verdict::Denied);
        }
    }
    out
}

/// [`fold`], by copy: also returns how the kept copies are told apart and
/// the ids none of whose copies is kept.
fn fold_copies(
    envelopes: &[SessionEventEnvelope],
    trusted_founder: Option<&str>,
    trusted_workspace: Option<Uuid>,
    workspace: WorkspaceAuthz<'_>,
    timeline: Option<&mut crate::authz::ConfigTimeline>,
    decisions: Option<&mut std::collections::BTreeMap<crate::copies::CopyRef, Verdict>>,
) -> (
    Option<ChatSession>,
    crate::copies::Copies,
    std::collections::BTreeSet<Uuid>,
) {
    // Lamport bounds (see [`crate::lamport`]): judged over every envelope
    // the log holds, every copy of an id included (any event is a witness).
    let bounds = crate::lamport::Bounds::of(envelopes);
    // Lamport witnesses count for the bounds only: they fold as nothing, and
    // one sharing an id with a stored event is never a copy of it.
    let real: std::borrow::Cow<'_, [SessionEventEnvelope]> =
        if envelopes.iter().any(crate::lamport::is_witness) {
            std::borrow::Cow::Owned(
                envelopes
                    .iter()
                    .filter(|e| !crate::lamport::is_witness(e))
                    .cloned()
                    .collect(),
            )
        } else {
            std::borrow::Cow::Borrowed(envelopes)
        };
    // Copies of one id (see [`crate::copies`]): only an attested copy
    // counts against an attested one, and only the same signer's second
    // copy is an equivocation (review P-A2c, owner decision): that signer's
    // copies drop out before anything else, so none folds, coverage never
    // passes through them, and the result doesn't depend on which copy a
    // device saw first. A config fold records its signers for the chats.
    let resolved = crate::copies::resolve(&real, || {
        let mut d = crate::copies::SignerDirectory::of(&real);
        if let WorkspaceAuthz::Timeline(t) = workspace {
            d.extend(t.signers());
        }
        d
    });
    let mut timeline = timeline;
    let out = fold_log(
        &resolved.kept,
        trusted_founder,
        trusted_workspace,
        workspace,
        timeline.as_deref_mut(),
        decisions,
        &bounds,
        &resolved.copies,
    );
    if let Some(t) = timeline {
        t.set_signer_events(crate::copies::signer_events(&real));
    }
    (out, resolved.copies, resolved.dropped)
}

/// Whether `a` and `b` (one event id, one log) are different events: two
/// copies [`crate::copies`] tells apart (an equivocation only when one
/// signer signed both).
pub fn equivocates(a: &SessionEventEnvelope, b: &SessionEventEnvelope) -> bool {
    a.event_id == b.event_id
        && a.session_id == b.session_id
        && crate::copies::copy_key(a) != crate::copies::copy_key(b)
}

#[allow(clippy::too_many_arguments)]
fn fold_log(
    envelopes: &[SessionEventEnvelope],
    trusted_founder: Option<&str>,
    trusted_workspace: Option<Uuid>,
    workspace: WorkspaceAuthz<'_>,
    timeline: Option<&mut crate::authz::ConfigTimeline>,
    decisions: Option<&mut std::collections::BTreeMap<crate::copies::CopyRef, Verdict>>,
    bounds: &crate::lamport::Bounds,
    copies: &crate::copies::Copies,
) -> Option<ChatSession> {
    let none = std::collections::BTreeSet::new();
    let is_config = envelopes.first().is_some_and(|e| {
        e.session_id == crate::channel::workspace_config_session_id(e.workspace_id)
    });
    if !is_config {
        return fold_pass(
            envelopes,
            trusted_founder,
            trusted_workspace,
            workspace,
            timeline,
            decisions,
            LeftOut {
                cut: &none,
                bounds,
                copies,
            },
        );
    }
    let mut first = crate::authz::ConfigTimeline::default();
    let pass1 = fold_pass(
        envelopes,
        trusted_founder,
        trusted_workspace,
        workspace,
        Some(&mut first),
        None,
        LeftOut {
            cut: &none,
            bounds,
            copies,
        },
    );
    let mut deny = config_denials_with_rejudged_cuts(
        envelopes,
        trusted_founder,
        trusted_workspace,
        workspace,
        &first,
        bounds,
        copies,
    );
    // Closed box admissions (Phase B): the redemptions no allowed closure
    // names, wherever they sort. The closures are read from the fold the
    // denials so far leave, never from the first pass alone: a denial can
    // allow a closure as well as refuse one (a cut that denies a member's
    // re-add naming the invite un-spends it, so its later issue, and the
    // closure of it, stand), and denying a redemption can in turn let a
    // later issue or redemption of the same invite stand. So the closure
    // denials grow to a fixed point over the cuts' denials: add what the
    // allowed closures deny until that adds nothing. The set only grows and
    // is finite, so this ends (at most once per redemption), and each step
    // is a function of the event set, so every device reaches the same set
    // in any arrival order. A denial a later step would no longer make stays
    // (fail closed).
    if envelopes
        .iter()
        .any(|e| matches!(e.payload, SessionEvent::AdmissionClosed { .. }))
    {
        loop {
            let (closed, invites) = if deny.is_empty() {
                pass1
                    .as_ref()
                    .map(|s| {
                        (
                            s.guards.closed_admissions.clone(),
                            s.guards.service_invites.clone(),
                        )
                    })
                    .unwrap_or_default()
            } else {
                fold_pass(
                    envelopes,
                    trusted_founder,
                    trusted_workspace,
                    workspace,
                    None,
                    None,
                    LeftOut {
                        cut: &deny,
                        bounds,
                        copies,
                    },
                )
                .map(|s| (s.guards.closed_admissions, s.guards.service_invites))
                .unwrap_or_default()
            };
            let more = crate::admission::closure_denials(envelopes, &closed, &invites, copies);
            if more.is_subset(&deny) {
                break;
            }
            deny.extend(more);
        }
    }
    if deny.is_empty() && decisions.is_none() {
        if let Some(t) = timeline {
            *t = first;
        }
        return pass1;
    }
    fold_pass(
        envelopes,
        trusted_founder,
        trusted_workspace,
        workspace,
        timeline,
        decisions,
        LeftOut {
            cut: &deny,
            bounds,
            copies,
        },
    )
}

/// The config events a cut denies outright: by a cut member or device,
/// sorting before the cut, not covered by its watermark (Phase A, item 2).
fn config_cut_denials(
    envelopes: &[SessionEventEnvelope],
    t: &crate::authz::ConfigTimeline,
    copies: &crate::copies::Copies,
) -> std::collections::BTreeSet<crate::copies::CopyRef> {
    let mut out = std::collections::BTreeSet::new();
    if t.cuts().is_empty() {
        return out;
    }
    let all: Vec<&SessionEventEnvelope> = envelopes.iter().collect();
    let chains = crate::watermark::Chains::of(&all);
    for cut in t.cuts() {
        out.extend(cut_exclusion(envelopes, &chains, cut, copies));
    }
    out
}

/// One cut's subject's config events it denies: sorting before it (any
/// position for a revocation), not covered by its watermark.
fn cut_exclusion(
    envelopes: &[SessionEventEnvelope],
    chains: &crate::watermark::Chains,
    cut: &crate::authz::Cut,
    copies: &crate::copies::Copies,
) -> std::collections::BTreeSet<crate::copies::CopyRef> {
    let mut out = std::collections::BTreeSet::new();
    let Some(log) = envelopes.first().map(|e| e.session_id) else {
        return out;
    };
    let covered = cut.covered(log, chains);
    for e in envelopes {
        // Before the cut in the fold's order: another signer's copy under
        // the cut's own id and lamport is no exception.
        let copy = copies.kept(e);
        let before =
            cut.is_before(e, copy.1) || matches!(cut.kind, crate::authz::CutKind::Revoked(_));
        // Judged as of the cut, not erased: a removed or demoted member's
        // self-validating publications (keys, certificates, passkeys) stand,
        // as they would after the cut. Any other uncovered config event of
        // theirs is denied (fail closed; for a demotion that over-applies to
        // acts the new role could do, review P-A2e), except a demoted
        // member's lockdowns (below).
        let still_ok = match &cut.kind {
            crate::authz::CutKind::Removed(_) => {
                crate::authz::is_trust_publication(&e.payload)
                    || matches!(e.payload, SessionEvent::PasskeyRegistered { .. })
            }
            // A demoted member stays a member, and every role may raise a
            // lockdown (it only tightens), so their uncovered lockdowns stand
            // as they would after the cut. Denying them would let a demotion
            // whose watermark is stale or empty lift a lockdown with no
            // `ChatLockdownCleared`, no human Contributor and no presence.
            crate::authz::CutKind::Demoted(..) => {
                crate::authz::is_trust_publication(&e.payload)
                    || matches!(
                        e.payload,
                        SessionEvent::PasskeyRegistered { .. }
                            | SessionEvent::ChatLockdownRaised { .. }
                    )
            }
            // A revoked device's own certificate stands (the revocation is
            // of a certified device); nothing else it signed uncovered does.
            crate::authz::CutKind::Revoked(d) => {
                matches!(&e.payload, SessionEvent::DeviceCertificateAdded { certificate } if certificate.device_id == *d)
            }
        };
        let is_cut = (e.canonical_key(), copy.1) == (cut.key, cut.copy);
        // Covered: on its signer's chain at an id the watermark reaches.
        let is_covered = covered.contains(&(e.signer_device_id, e.event_id));
        if before && !still_ok && !is_cut && cut.applies(e) && !is_covered {
            out.insert(copy);
        }
    }
    out
}

/// The cut a config event would make if allowed (none for leaving or
/// demoting yourself, or a device revoking itself; a role change counts
/// when the payload says it lowers the role, which the re-judging pass
/// confirms against the roster).
fn candidate_cut(
    env: &SessionEventEnvelope,
    roster: &crate::authz::RosterState,
    copy: u32,
) -> Option<crate::authz::Cut> {
    use crate::authz::CutKind;
    let author = env
        .actor_stamp
        .as_ref()
        .map(|s| s.actor.id.as_str())
        .unwrap_or("");
    let (kind, agent_keys, watermark) = match &env.payload {
        SessionEvent::MemberRemoved {
            member_id,
            watermark,
        } if member_id != author => (
            CutKind::Removed(member_id.clone()),
            roster
                .agent_keys
                .iter()
                .filter(|(_, k)| {
                    roster
                        .agents
                        .get(&k.agent_id)
                        .is_some_and(|a| a.owner == *member_id)
                })
                .map(|(id, _)| *id)
                .collect(),
            watermark.clone(),
        ),
        SessionEvent::MemberRoleChanged { change, watermark }
            if change.member_id != author && change.new_role.rank() < change.old_role.rank() =>
        {
            (
                CutKind::Demoted(change.member_id.clone()),
                Default::default(),
                watermark.clone(),
            )
        }
        SessionEvent::DeviceRevoked {
            device_id,
            watermark,
        } if env.signer_device_id != Some(*device_id) => (
            CutKind::Revoked(*device_id),
            Default::default(),
            watermark.clone(),
        ),
        _ => return None,
    };
    Some(crate::authz::Cut {
        key: env.canonical_key(),
        copy,
        kind,
        agent_keys,
        watermark,
    })
}

/// Phase A, item 2 (review P-A2b): a cut is judged without its subject's
/// uncovered earlier events. Those are, by the watermark, after the cut, so
/// a backdated event of the subject (a relying-party change, a revocation,
/// anything that would make the cut fail) can't decide it. Cuts go strictly
/// down the ranks, so two cuts never exclude each other. Returns the final
/// denial set: every config event an allowed cut denies.
fn config_denials_with_rejudged_cuts(
    envelopes: &[SessionEventEnvelope],
    trusted_founder: Option<&str>,
    trusted_workspace: Option<Uuid>,
    workspace: WorkspaceAuthz<'_>,
    first: &crate::authz::ConfigTimeline,
    bounds: &crate::lamport::Bounds,
    copies: &crate::copies::Copies,
) -> std::collections::BTreeSet<crate::copies::CopyRef> {
    let all: Vec<&SessionEventEnvelope> = envelopes.iter().collect();
    let chains = crate::watermark::Chains::of(&all);
    let mut deny = config_cut_denials(envelopes, first, copies);
    // A cut is known by its position and its copy (two signers' copies can
    // share a position, see `crate::copies`).
    let at = |c: &crate::authz::Cut| (c.key, c.copy);
    let mut accepted: std::collections::BTreeSet<((u64, Uuid), u32)> =
        first.cuts().iter().map(at).collect();
    // Candidates the positional pass refused whose subject has uncovered
    // earlier events (the only ones re-judging can change).
    let mut candidates: Vec<(
        crate::authz::Cut,
        std::collections::BTreeSet<crate::copies::CopyRef>,
    )> = envelopes
        .iter()
        .filter_map(|e| candidate_cut(e, first.current(), copies.kept(e).1))
        .filter(|c| !accepted.contains(&at(c)))
        .map(|c| {
            let x = cut_exclusion(envelopes, &chains, &c, copies);
            (c, x)
        })
        .filter(|(_, x)| !x.is_empty())
        .collect();
    candidates.sort_by_key(|(c, _)| at(c));
    for _ in 0..=candidates.len() {
        let mut changed = false;
        for (c, x) in &candidates {
            if accepted.contains(&at(c)) {
                continue;
            }
            let trial: std::collections::BTreeSet<crate::copies::CopyRef> =
                deny.union(x).copied().collect();
            let mut t = crate::authz::ConfigTimeline::default();
            fold_pass(
                envelopes,
                trusted_founder,
                trusted_workspace,
                workspace,
                Some(&mut t),
                None,
                LeftOut {
                    cut: &trial,
                    bounds,
                    copies,
                },
            );
            if t.cuts().iter().any(|k| at(k) == at(c)) {
                accepted.extend(t.cuts().iter().map(at));
                deny = trial
                    .union(&config_cut_denials(envelopes, &t, copies))
                    .copied()
                    .collect();
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    deny
}

/// What a fold pass leaves out of the judging: the events an allowed cut
/// denies, and the lamports out of bounds (`crate::lamport`).
#[derive(Clone, Copy)]
struct LeftOut<'a> {
    cut: &'a std::collections::BTreeSet<crate::copies::CopyRef>,
    bounds: &'a crate::lamport::Bounds,
    /// How copies of one id are told apart (see [`crate::copies`]).
    copies: &'a crate::copies::Copies,
}

/// Whether `payload` is a record its event id names
/// ([`crate::memory::bound_event_id`]).
fn id_bound_record(payload: &SessionEvent, event_id: Uuid) -> bool {
    matches!(payload, SessionEvent::FlowRecorded { record } if crate::memory::bound_event_id(record) == Some(event_id))
}

fn fold_pass(
    envelopes: &[SessionEventEnvelope],
    trusted_founder: Option<&str>,
    trusted_workspace: Option<Uuid>,
    workspace: WorkspaceAuthz<'_>,
    mut timeline: Option<&mut crate::authz::ConfigTimeline>,
    mut decisions: Option<&mut std::collections::BTreeMap<crate::copies::CopyRef, Verdict>>,
    left_out: LeftOut<'_>,
) -> Option<ChatSession> {
    use crate::authz::{self, Decision, HeldEvent, HoldReason};
    let LeftOut {
        cut: cut_denied,
        bounds,
        copies,
    } = left_out;
    use crate::lamport::Plausibility;

    let mut ordered: Vec<&SessionEventEnvelope> = envelopes.iter().collect();
    ordered.sort_by_key(|e| e.canonical_key());

    // Base selection, in priority order — each a deterministic function of the
    // event set (+ the fixed founder string), so every device agrees on the base:
    //   1. With a pin: the earliest self-consistent seed authored by & naming the
    //      trusted founder. A lower-lamport forgery from anyone else loses here.
    //   2. The earliest self-consistent creation seed (the no-pin B2 behavior; and
    //      the pre-sync fallback when the founder's own seed hasn't arrived yet).
    //   3. The earliest snapshot of any kind (compaction tail / legacy).
    //   A base is a plausible event (its lamport within bounds, see
    //   `crate::lamport`): a seed is lamport 1 with no head, so a forged
    //   lamport-0 seed is no candidate at all.
    let plausible = |e: &SessionEventEnvelope| bounds.of_env(e) == Plausibility::Plausible;
    let base = trusted_founder
        .and_then(|founder| {
            ordered
                .iter()
                .position(|e| plausible(e) && is_founder_seed(e, founder))
        })
        .or_else(|| {
            ordered
                .iter()
                .position(|e| plausible(e) && is_self_consistent_seed(e))
        })
        .or_else(|| {
            ordered.iter().position(|e| {
                plausible(e) && matches!(e.payload, SessionEvent::SessionSnapshot { .. })
            })
        })?;
    let mut session = match &ordered[base].payload {
        SessionEvent::SessionSnapshot { session } => (**session).clone(),
        _ => unreachable!("position matched a snapshot"),
    };
    session.updated_at = ordered[base].timestamp;
    session.authz = Default::default();
    session.attachments.clear();
    session.flow.reseat_snapshot_asks();
    // A chat founded by someone who wasn't a workspace member at its frontier
    // (a keyholder outside the roster) doesn't exist for a checked fold.
    if let WorkspaceAuthz::Timeline(t) = workspace {
        if trusted_workspace != Some(ordered[base].workspace_id) {
            let seed = ordered[base];
            let author = seed
                .actor_stamp
                .as_ref()
                .map(|s| s.actor.id.as_str())
                .unwrap_or("");
            let member_then = seed
                .actor_stamp
                .as_ref()
                .and_then(|s| s.cfg_frontier)
                .and_then(|f| t.at(f).ok())
                .is_some_and(|r| !author.is_empty() && r.members.contains_key(author));
            if !member_then {
                return None;
            }
        }
    }
    let mut tracker = authz::RosterTracker::seeded(&session);
    // The account-key rules (`crate::account_keys`) read the whole log's
    // certificates and registrations, never a position. A registration an
    // allowed cut denies (a revoked device's or a removed member's, not
    // covered by the cut's watermark) still stands as it would after the
    // cut, except one of another key for an account that has a key without
    // it: a stolen device's key would otherwise register a key of the
    // thief's, backdated before its account's own, dispute the account,
    // un-certify the device that revoked it and so undo the revocation that
    // denies it.
    let is_registration =
        |e: &SessionEventEnvelope| matches!(e.payload, SessionEvent::AccountKeyRegistered { .. });
    let cut_registrations: Vec<&SessionEventEnvelope> = ordered
        .iter()
        .copied()
        .filter(|e| is_registration(e) && cut_denied.contains(&copies.kept(e)))
        .collect();
    let dropped_registrations: std::collections::BTreeSet<crate::copies::CopyRef> =
        if cut_registrations.is_empty() {
            Default::default()
        } else {
            let others = crate::account_keys::KeyIndex::of(
                ordered
                    .iter()
                    .copied()
                    .filter(|e| !(is_registration(e) && cut_denied.contains(&copies.kept(e)))),
            )
            .registered_keys();
            cut_registrations
                .iter()
                .filter(|e| match &e.payload {
                    SessionEvent::AccountKeyRegistered {
                        account_id,
                        signing_public_key,
                    } => others
                        .get(account_id)
                        .is_some_and(|ks| !ks.contains(signing_public_key)),
                    _ => false,
                })
                .map(|e| copies.kept(e))
                .collect()
        };
    let keyed: Vec<&SessionEventEnvelope> = if dropped_registrations.is_empty() {
        ordered.clone()
    } else {
        ordered
            .iter()
            .copied()
            .filter(|e| !dropped_registrations.contains(&copies.kept(e)))
            .collect()
    };
    if keyed.iter().any(|e| {
        matches!(
            e.payload,
            SessionEvent::AccountKeyRegistered { .. } | SessionEvent::AccountKeyRotated { .. }
        )
    }) {
        tracker.set_key_index(
            std::sync::Arc::new(crate::account_keys::KeyIndex::of(keyed.iter().copied())),
            ordered[base],
        );
        // Registrations sorting before the base (backdated to the log's
        // start) count as they do at ingest: the rules read them wherever
        // they sort. Plausible ones only, as everywhere.
        for e in ordered[..base].iter().filter(|e| {
            bounds.of_env(e) == crate::lamport::Plausibility::Plausible
                && !dropped_registrations.contains(&copies.kept(e))
        }) {
            tracker.register_key_before_base(e);
        }
    }
    // Whom each device vouched for anywhere on this log: who holds a device
    // never depends on a position (see `authz::DeviceState::holders`).
    if keyed
        .iter()
        .any(|e| matches!(e.payload, SessionEvent::DeviceCertificateAdded { .. }))
    {
        tracker.set_vouched(authz::RosterTracker::vouched(&keyed));
        // Which certificates their devices accepted: read only once the log
        // names rules 3 (an unallowed rules set changes nothing it reads).
        if keyed.iter().any(|e| matches!(e.payload, SessionEvent::WorkspaceRulesSet { version, .. } if version >= authz::RULES_V3)) {
            tracker.set_accepted(authz::RosterTracker::accepted(&keyed, ordered[base].workspace_id));
        }
    }
    // Each voter's last folded vote per proposal: its lamport and whether it
    // approved (see the concurrent-vote rule below).
    let mut last_vote: std::collections::HashMap<(Uuid, String), (u64, bool)> =
        std::collections::HashMap::new();
    if let Some(t) = timeline.as_deref_mut() {
        *t = authz::ConfigTimeline::begin(tracker.state.clone());
        for e in ordered
            .iter()
            .filter(|e| bounds.of_env(e) != Plausibility::Implausible)
        {
            t.note_held(e.event_id, e.lamport);
            if let SessionEvent::WorkspaceKeyRotated { rotation } = &e.payload {
                t.note_rotation(rotation);
            }
        }
        // The seed is a position too (a log with only its seed has a head).
        t.push(ordered[base].canonical_key(), &tracker.state, false);
    }
    let checked = !matches!(workspace, WorkspaceAuthz::Unchecked);
    // Phase A, item 2: on a chat log, the events each cut covers (its
    // watermark's chains on this log).
    let cut_cover: Vec<std::collections::BTreeSet<(Option<Uuid>, Uuid)>> = match workspace {
        WorkspaceAuthz::Timeline(t) if !t.cuts().is_empty() => {
            let chains = crate::watermark::Chains::of(&ordered);
            let log = ordered[base].session_id;
            t.cuts().iter().map(|c| c.covered(log, &chains)).collect()
        }
        _ => Vec::new(),
    };
    for env in &ordered[base + 1..] {
        // A lamport its log can't account for (see `crate::lamport`): denied,
        // and not a position anything can name.
        let plausibility = bounds.of_env(env);
        let copy = copies.kept(env);
        if plausibility == Plausibility::Implausible {
            if let Some(d) = decisions.as_deref_mut() {
                d.insert(copy, Verdict::Denied);
            }
            continue;
        }
        let trusted = trusted_workspace == Some(env.workspace_id);
        let author = env
            .actor_stamp
            .as_ref()
            .map(|s| s.actor.id.as_str())
            .unwrap_or("");
        let mut allowed = false;
        let mut held = false;
        'judge: {
            if cut_denied.contains(&copy) {
                break 'judge;
            }
            // A record known by the event that made it (a new memory entry
            // or a memory proposal, `crate::memory::bound_event_id`) under an
            // id more than one signer holds: every copy is denied, as two
            // events under one id were before copies were told apart. One
            // signer can't take another's new entry or proposal (and its
            // acceptance) by signing under its id.
            if copy.1 != 0 && id_bound_record(&env.payload, env.event_id) {
                break 'judge;
            }
            // Its log head isn't here yet: held until it arrives.
            if plausibility == Plausibility::Unresolved {
                let (proposal_id, set_id) = authz::subject_of(&env.payload);
                session.authz.held.push(HeldEvent {
                    event_id: env.event_id,
                    reason: HoldReason::LogHeadAhead,
                    proposal_id,
                    set_id,
                });
                held = true;
                break 'judge;
            }
            if let SessionEvent::SessionSnapshot { session: snap } = &env.payload {
                // A non-seed snapshot is a full-state overwrite folded mid-stream (a
                // compaction checkpoint). Gate it like governance: its author must be
                // an Owner and it must not re-found the workspace or elevate anyone
                // (see authorization::nonseed_snapshot_authorized). `apply` folds a
                // non-seed snapshot as a no-op today, so this is defense-in-depth.
                if crate::authorization::nonseed_snapshot_authorized(snap, author, &session) {
                    session.updated_at = env.timestamp;
                    allowed = true;
                }
                break 'judge;
            }
            // The workspace position of a chat event that needs the roster.
            let mut at = None;
            // Every chat event of a checked fold has a position: its author
            // must be a member there, and some kinds need more (see authz).
            if checked && !trusted {
                let hold = match workspace {
                    WorkspaceAuthz::NoConfigLog => Some(HoldReason::NoConfigLog),
                    WorkspaceAuthz::Timeline(t) => {
                        // Every 0.1 author stamps the frontier; one without it
                        // can't be placed and is refused.
                        let Some(mut f) = env.actor_stamp.as_ref().and_then(|s| s.cfg_frontier)
                        else {
                            break 'judge;
                        };
                        // A cut member's or device's event its cut's
                        // watermark doesn't cover is judged as of the cut,
                        // whatever frontier it claims; a revoked device's
                        // never folds (Phase A, item 2).
                        for (cut, covered) in t.cuts().iter().zip(&cut_cover) {
                            if !cut.applies(env)
                                || covered.contains(&(env.signer_device_id, env.event_id))
                            {
                                continue;
                            }
                            if matches!(cut.kind, authz::CutKind::Revoked(_)) {
                                break 'judge;
                            }
                            if cut.frontier() > f {
                                f = cut.frontier();
                            }
                        }
                        match t.at(f) {
                            Ok(r) => {
                                at = Some(r);
                                None
                            }
                            Err(Some(h)) => Some(h),
                            // A frontier naming a held event under the wrong
                            // lamport is forged.
                            Err(None) => break 'judge,
                        }
                    }
                    WorkspaceAuthz::Unchecked => None,
                };
                if let Some(reason) = hold {
                    let (proposal_id, set_id) = authz::subject_of(&env.payload);
                    session.authz.held.push(HeldEvent {
                        event_id: env.event_id,
                        reason,
                        proposal_id,
                        set_id,
                    });
                    held = true;
                    break 'judge;
                }
            }
            let ctx = authz::Ctx {
                fold: &session,
                running: &tracker.state,
                workspace: at,
                trusted,
                checked,
            };
            if authz::authorize(env, &ctx) != Decision::Allow {
                break 'judge;
            }
            allowed = true;
            // Phase A, item 2: record a removal, demotion or revocation.
            if let Some(t) = timeline.as_deref_mut() {
                // Leaving or demoting yourself is not a cut: its watermark
                // would be the subject's own word, and an empty one would
                // retroactively deny everything they did (members they
                // added included). What they could backdate afterwards they
                // could have done before leaving.
                let author = env
                    .actor_stamp
                    .as_ref()
                    .map(|s| s.actor.id.as_str())
                    .unwrap_or("");
                let cut = match &env.payload {
                    SessionEvent::MemberRemoved { member_id, .. }
                    | SessionEvent::MemberRoleChanged {
                        change: MemberRoleChange { member_id, .. },
                        ..
                    } if member_id == author => None,
                    // Nor is a device revoking itself (its watermark would be
                    // its own word; another device of the account revoking it
                    // is a cut).
                    SessionEvent::DeviceRevoked { device_id, .. }
                        if env.signer_device_id == Some(*device_id) =>
                    {
                        None
                    }
                    SessionEvent::MemberRemoved {
                        member_id,
                        watermark,
                    } => Some((
                        authz::CutKind::Removed(member_id.clone()),
                        tracker
                            .state
                            .agent_keys
                            .iter()
                            .filter(|(_, k)| {
                                tracker
                                    .state
                                    .agents
                                    .get(&k.agent_id)
                                    .is_some_and(|a| a.owner == *member_id)
                            })
                            .map(|(id, _)| *id)
                            .collect(),
                        watermark.clone(),
                    )),
                    SessionEvent::MemberRoleChanged { change, watermark }
                        if change.new_role.rank() < session.role_of(&change.member_id).rank() =>
                    {
                        Some((
                            authz::CutKind::Demoted(change.member_id.clone()),
                            Default::default(),
                            watermark.clone(),
                        ))
                    }
                    SessionEvent::DeviceRevoked {
                        device_id,
                        watermark,
                    } => Some((
                        authz::CutKind::Revoked(*device_id),
                        Default::default(),
                        watermark.clone(),
                    )),
                    _ => None,
                };
                if let Some((kind, agent_keys, watermark)) = cut {
                    t.push_cut(authz::Cut {
                        key: env.canonical_key(),
                        copy: copy.1,
                        kind,
                        agent_keys,
                        watermark,
                    });
                }
            }
            // Checked-fold rewrites: votes carry the signer's real role, and an
            // upsert never asserts votes or status.
            let rewritten;
            let payload = match &env.payload {
                SessionEvent::ProposalUpserted { proposal } if checked && !trusted => {
                    let existing = session.proposals.iter().find(|p| p.id == proposal.id);
                    let mut p = authz::votes::normalize_upsert(existing, proposal);
                    if let WorkspaceAuthz::Timeline(t) = workspace {
                        authz::votes::hold_to_core_bar(&mut p, &t.current().zones);
                    }
                    rewritten = SessionEvent::ProposalUpserted { proposal: p };
                    &rewritten
                }
                // A lockdown is known by the event that raised it (what a
                // clear names).
                SessionEvent::ChatLockdownRaised { chat_id, lockdown } => {
                    let mut lockdown = lockdown.clone();
                    lockdown.raise_event_id = Some(env.event_id);
                    rewritten = SessionEvent::ChatLockdownRaised {
                        chat_id: *chat_id,
                        lockdown,
                    };
                    &rewritten
                }
                SessionEvent::ProposalVoteCast {
                    proposal_id,
                    approval,
                } if checked && !trusted => {
                    let mut approval = approval.clone();
                    if let Some(role) = at.and_then(|r| authz::counted_role(r, author)) {
                        approval.role = role;
                    }
                    rewritten = SessionEvent::ProposalVoteCast {
                        proposal_id: *proposal_id,
                        approval,
                    };
                    &rewritten
                }
                // A comment carries its signer's real role, as a vote does.
                SessionEvent::ProposalRefined {
                    proposal_id,
                    refinement,
                } if checked && !trusted => {
                    let mut refinement = refinement.clone();
                    if let Some(role) = at.and_then(|r| authz::counted_role(r, author)) {
                        refinement.role = role;
                    }
                    rewritten = SessionEvent::ProposalRefined {
                        proposal_id: *proposal_id,
                        refinement,
                    };
                    &rewritten
                }
                other => other,
            };
            // Who wrote each comment (see `AuthzState::refinement_authors`).
            if trusted || checked {
                if let SessionEvent::ProposalRefined {
                    proposal_id,
                    refinement,
                } = payload
                {
                    let first = session
                        .proposals
                        .iter()
                        .find(|p| p.id == *proposal_id)
                        .is_some_and(|p| !p.refinements.iter().any(|r| r.id == refinement.id));
                    if first && refinement.actor_id == author {
                        session
                            .authz
                            .refinement_authors
                            .insert(refinement.id, author.to_string());
                    }
                }
            }
            if let SessionEvent::ChatLockdownRaised { lockdown, .. } = payload {
                session
                    .authz
                    .lockdown_raisers
                    .entry(lockdown.raise_event_id.unwrap_or(lockdown.id))
                    .or_insert_with(|| author.to_string());
            }
            if checked && !trusted {
                if let SessionEvent::MessageAppended { message } = payload {
                    session
                        .authz
                        .message_authors
                        .entry(message.id)
                        .or_insert_with(|| author.to_string());
                }
            }
            // The turns a person wrote themselves (see
            // `AuthzState::person_messages`).
            if trusted || checked {
                let personal = env.actor_stamp.as_ref().is_some_and(|s| {
                    s.actor.kind == crate::identity::ActorKind::Human && !s.runtime_effect
                });
                let touched = match payload {
                    SessionEvent::MessageAppended { message } => {
                        Some((message.id, message.role == crate::chat::MessageRole::User))
                    }
                    SessionEvent::MessageChunkReceived { message_id, .. }
                    | SessionEvent::MessageCompleted { message_id, .. } => {
                        Some((*message_id, false))
                    }
                    _ => None,
                };
                if let Some((id, user_turn)) = touched {
                    let first_author = session
                        .authz
                        .message_authors
                        .get(&id)
                        .is_none_or(|a| a == author);
                    if personal
                        && user_turn
                        && first_author
                        && !session
                            .messages
                            .iter()
                            .any(|m| m.id == id && !session.authz.person_messages.contains_key(&id))
                    {
                        session.authz.person_messages.insert(id, author.to_string());
                    } else {
                        session.authz.person_messages.remove(&id);
                    }
                }
            }
            if let SessionEvent::ProposalApplyRequested { request } = payload {
                session
                    .authz
                    .apply_requesters
                    .entry(request.id)
                    .or_insert_with(|| author.to_string());
            }
            // The rules in force at this event's position: the config log's
            // own so far, or the workspace's at a chat event's frontier.
            let rules_at = at.map(|r| r.rules).unwrap_or(tracker.state.rules);
            let run_rules = if rules_at >= authz::RULES_V4 {
                crate::agent_run::RunRules::Full
            } else {
                crate::agent_run::RunRules::Mirror
            };
            // Attachments (issue #118) are folded with their signed author.
            match payload {
                SessionEvent::AttachmentShared { attachment } => {
                    let stamp = env.actor_stamp.as_ref();
                    let author_kind = at
                        .and_then(|r| r.members.get(author))
                        .map(|m| m.kind)
                        .or_else(|| stamp.map(|s| s.actor.kind))
                        .unwrap_or(crate::identity::ActorKind::Human);
                    session.attachments.entry(attachment.id).or_insert_with(|| {
                        crate::attachment::SharedAttachment {
                            attachment: attachment.clone(),
                            author: author.to_string(),
                            author_kind,
                            author_name: stamp
                                .map(|s| s.actor.display_name.clone())
                                .unwrap_or_default(),
                            author_account: stamp.and_then(|s| s.actor.account_id),
                            signer_device: env.signer_device_id,
                            event_id: env.event_id,
                            shared_at: env.timestamp,
                            deleted: false,
                        }
                    });
                }
                SessionEvent::AttachmentDeleted { attachment_id } => {
                    if let Some(a) = session.attachments.get_mut(attachment_id) {
                        a.deleted = true;
                    }
                }
                // Render-only (identity model v2, 5 and 6): last writer wins
                // per field in fold order.
                SessionEvent::ProfileUpdated { profile } => {
                    session
                        .profiles
                        .entry(profile.account_id)
                        .or_default()
                        .apply(profile, env.event_id);
                }
                // A member asked to leave (workspace model v3, 10.4): who,
                // when, and from which device. Display only under rules 3.
                // Rules 4 (G4): a removal, judged like a self-removal (never a
                // cut: the leaver's own watermark erases nothing). The record
                // stays for display.
                SessionEvent::MemberLeft {
                    member_id,
                    account_id,
                    ..
                } => {
                    if session.members.iter().any(|m| &m.id == member_id) {
                        if rules_at >= authz::RULES_V4 {
                            session.apply(&SessionEvent::MemberRemoved {
                                member_id: member_id.clone(),
                                watermark: Vec::new(),
                            });
                        }
                        session
                            .left
                            .entry(member_id.clone())
                            .or_insert(crate::leave::Left {
                                account_id: *account_id,
                                at: env.timestamp,
                                event_id: env.event_id,
                                device_id: env.signer_device_id,
                            });
                    }
                }
                // "Run here this time" (rules 4, G14): the first allowed
                // delegation of a turn is the one in force.
                SessionEvent::TurnDelegated {
                    trigger_id,
                    agent_id,
                    device_id,
                } if rules_at >= authz::RULES_V4 => {
                    session
                        .authz
                        .delegations
                        .entry(*trigger_id)
                        .or_insert(authz::Delegation {
                            agent_id: *agent_id,
                            device_id: *device_id,
                            event_id: env.event_id,
                        });
                }
                SessionEvent::DeviceLabelSet { label } => {
                    session.device_label_set.insert(
                        (label.device_id, label.account_id),
                        crate::profile::LabelSet {
                            at: env.timestamp,
                            by: env.signer_device_id,
                        },
                    );
                    let per = session.device_labels.entry(label.device_id).or_default();
                    if label.label.is_empty() {
                        per.remove(&label.account_id);
                    } else {
                        per.insert(label.account_id, label.label.clone());
                    }
                    if per.is_empty() {
                        session.device_labels.remove(&label.device_id);
                    }
                }
                _ => {}
            }
            // Where content was filed (see `AuthzState::content_frontier`).
            if checked && !trusted {
                if let Some(f) = env.actor_stamp.as_ref().and_then(|s| s.cfg_frontier) {
                    match payload {
                        SessionEvent::ProposalUpserted { proposal } => {
                            let changed = session
                                .proposals
                                .iter()
                                .find(|p| p.id == proposal.id)
                                .is_none_or(|old| {
                                    authz::votes::diff_digest(old)
                                        != authz::votes::diff_digest(proposal)
                                });
                            if changed {
                                session.authz.content_frontier.insert(proposal.id, f);
                            }
                        }
                        SessionEvent::ProposalSetOpened { set } => {
                            session.authz.set_frontier.entry(set.id).or_insert(f);
                        }
                        _ => {}
                    }
                }
            }
            // Concurrent votes of one voter on one proposal (one lamport: two
            // of their devices, neither holding the other's vote) are ordered
            // by event id, which whoever drafts a vote picks (a box drafting
            // its phone's). So between them a rejection wins, whatever the
            // ids: an approval at the lamport of the voter's folded rejection
            // doesn't supersede it. A later vote (a higher lamport, which its
            // author drafted after holding the earlier one) still does.
            let superseded = match payload {
                SessionEvent::ProposalVoteCast {
                    proposal_id,
                    approval,
                } => {
                    let key = (*proposal_id, approval.actor_id.clone());
                    let tie = last_vote.get(&key).is_some_and(|(l, approved)| {
                        *l == env.lamport && !approved && approval.approved
                    });
                    if !tie {
                        last_vote.insert(key, (env.lamport, approval.approved));
                    }
                    tie
                }
                _ => false,
            };
            // Guard folds that need the signed author (dearth-mode joins, verified
            // votes). Deterministic over the canonical fold like everything above.
            // Memory and task state fold with their envelope's provenance.
            let enveloped = match payload {
                SessionEvent::FlowRecorded { record } => {
                    // Asks and answers fold with who signed them
                    // (`flow::asks`), judged at the event's position.
                    let roster = at.unwrap_or(&tracker.state);
                    match crate::flow::asks::AskProvenance::of(
                        record, env, &session, roster, trusted,
                    ) {
                        Some(mut p) => {
                            // Rules 4 (G10): eviction by canonical position.
                            if rules_at >= authz::RULES_V4 {
                                p.position = Some(env.canonical_key());
                            }
                            session.flow.apply_ask(record, &p);
                            true
                        }
                        None => crate::memory::apply_enveloped(
                            &mut session.flow,
                            record,
                            &crate::memory::RevCtx::of(env),
                        ),
                    }
                }
                _ => false,
            };
            // Settled and archived times (`crate::proposal_archive`): the
            // event's own recorded time, and who from its signed stamp.
            let archive_before = crate::proposal_archive::touches_proposals(payload)
                .then(|| crate::proposal_archive::settled_states(&session));
            // Rules 4: a box admission an Admin issues for an account no
            // member holds can let that account's member back in
            // (`authorization::self_enroll_allowance`).
            if rules_at >= authz::RULES_V4 && !superseded && !enveloped {
                if let Some(id) = crate::admission::readmission(payload, &session) {
                    session.guards.readmissions.insert(id);
                }
            }
            if !superseded
                && !enveloped
                && !crate::guard::fold_authored(&mut session, payload, author)
            {
                let ms = crate::admission::envelope_ms(env);
                if let SessionEvent::TurnClaimed {
                    trigger_id,
                    device_id,
                    epoch,
                    supersedes,
                    repo_id,
                } = payload
                {
                    // The dispatcher's fold (`crate::dispatch`) with the
                    // claim's signed time and whether the holder it would
                    // displace is gone at its position.
                    let holder_gone = session
                        .turn_claims
                        .get(trigger_id)
                        .is_some_and(|h| at.is_some_and(|r| crate::dispatch::holder_gone(r, *h)));
                    let claim = crate::dispatch::Claim {
                        device: *device_id,
                        epoch: *epoch,
                        supersedes: *supersedes,
                        repo_id: *repo_id,
                    };
                    crate::dispatch::fold_claim_at(
                        &mut session,
                        *trigger_id,
                        claim,
                        crate::dispatch::ClaimAt {
                            ms: Some(ms),
                            holder_gone,
                        },
                    );
                } else if let SessionEvent::MessageCompleted {
                    message_id,
                    body,
                    outcome,
                } = payload
                {
                    // A streamed reply is posted when it completes: its
                    // placeholder was appended at the turn's start
                    // (`ChatMessage::posted_at`), and its outcome folds with
                    // who signed it (E7). Display state only.
                    if session.fold_completion(
                        *message_id,
                        body,
                        outcome.as_ref(),
                        Some(env.signer_device_id),
                    ) {
                        if let Some(idx) = session.message_index(*message_id) {
                            session.messages[idx].completed_at = Some(env.timestamp);
                        }
                    }
                } else {
                    session.apply_at(payload, run_rules);
                    // The reader view of hosts: each host's latest record
                    // signed by its own device (workspace model v3, 5.1, H11).
                    crate::workspace_host::fold_signers(
                        &mut session.authz.host_signers,
                        payload,
                        env.signer_device_id,
                    );
                }
                // The first append's signed time (`ChatMessage::appended_at`)
                // and signer (`ChatMessage::appended_by`).
                if let SessionEvent::MessageAppended { message } = payload {
                    if let Some(idx) = session.message_index(message.id) {
                        // Not for a received envelope that carried no time
                        // (a legacy one decodes it as "now"): `created_at`.
                        if env.raw.as_ref().is_none_or(|r| r.timestamp().is_some()) {
                            session.messages[idx]
                                .appended_at
                                .get_or_insert(env.timestamp);
                        }
                        if session.messages[idx].appended_by.is_none() {
                            session.messages[idx].appended_by = env.signer_device_id;
                        }
                    }
                }
                // The dispatcher's commit (`crate::dispatch`): an answer whose
                // origin device is the signer (or certified the signing agent
                // key, as the workspace roster at its position holds it)
                // commits its turn or is marked superseded.
                if let SessionEvent::MessageAppended { message } = payload {
                    let delegations = &session.authz.delegations;
                    let agent_host = |k: Uuid| {
                        at.and_then(|r| r.valid_agent_key(k))
                            .or_else(|| tracker.state.valid_agent_key(k))
                            // Rules 4: a key of the host one turn was
                            // delegated to (the fold allowed its answer).
                            .or_else(|| {
                                at.filter(|r| r.rules >= authz::RULES_V4)
                                    .and_then(|r| r.agent_keys.get(&k))
                                    .filter(|key| {
                                        delegations.values().any(|d| {
                                            d.agent_id == key.agent_id
                                                && d.device_id == key.host_device_id
                                        })
                                    })
                            })
                            .map(|key| key.host_device_id)
                    };
                    let origin = message.origin_device_id.filter(|o| {
                        env.signer_device_id == Some(*o)
                            || env.signer_device_id.and_then(agent_host) == Some(*o)
                    });
                    if let Some(o) = origin {
                        crate::dispatch::note_answer_at(&mut session, message.id, o, Some(ms));
                    }
                }
            }
            if let Some(before) = archive_before {
                let account = env
                    .actor_stamp
                    .as_ref()
                    .filter(|s| s.actor.kind != crate::identity::ActorKind::Agent)
                    .and_then(|s| s.actor.account_id);
                // Archiving is a Contributor's (the content floor): below
                // that the event still folds as on every build, but the
                // inbox ignores it (`ActionProposal::archive_mark`).
                let may_archive = !checked
                    || trusted
                    || at.and_then(|r| r.role_of(author)).is_some_and(|r| {
                        r.rank() >= crate::identity::WorkspaceRole::Contributor.rank()
                    });
                crate::proposal_archive::note_event(
                    &mut session,
                    &before,
                    payload,
                    env.timestamp,
                    account,
                    may_archive,
                );
            }
            session.updated_at = env.timestamp;
        }
        if let Some(d) = decisions.as_deref_mut() {
            let v = if allowed {
                Verdict::Allowed
            } else if held {
                Verdict::Held
            } else {
                Verdict::Denied
            };
            d.insert(copy, v);
        }
        // A registration left out of the account-key rules (see `keyed`
        // above) doesn't count here either; every other one is judged by
        // them wherever it sorts, whatever its verdict.
        let changed =
            !dropped_registrations.contains(&copy) && tracker.observe(env, allowed, &session);
        if let Some(t) = timeline.as_deref_mut() {
            t.push(env.canonical_key(), &tracker.state, changed);
        }
    }
    if let Some(t) = timeline.as_deref_mut() {
        t.set_anchors(tracker.key_anchors());
    }
    session.authz.rules = match workspace {
        WorkspaceAuthz::Timeline(t) => t.current().rules,
        _ => tracker.state.rules,
    };
    // Rules 3: a host whose owner isn't a member any more is inert (agents
    // bound to it become unbound everywhere at once, for older readers).
    // A placement-aware reader sees the agent as `host_gone`: it keeps
    // naming the host and runs nowhere (workspace model v3, 5.3).
    // Rules 4 (G3, G13): so is a host whose device is revoked (a box that
    // left is a former member's), and one whose latest record its own
    // device didn't sign.
    if session.authz.rules >= authz::RULES_V3
        && session.id == crate::channel::workspace_config_session_id(session.workspace_id)
    {
        let members: std::collections::BTreeSet<&str> =
            session.members.iter().map(|m| m.id.as_str()).collect();
        let rules4 = session.authz.rules >= authz::RULES_V4;
        let gone: Vec<String> = session
            .workspace_hosts
            .iter()
            .filter(|h| {
                (!h.owner_actor_id.is_empty() && !members.contains(h.owner_actor_id.as_str()))
                    || (rules4
                        && authz::rules4::host_inert(
                            h,
                            &session.guards.revoked_devices,
                            &session.authz.host_signers,
                        ))
            })
            .map(|h| h.id.clone())
            .collect();
        if !gone.is_empty() {
            session.workspace_hosts.retain(|h| !gone.contains(&h.id));
            for a in session.workspace_agents.iter_mut() {
                if gone.contains(&a.host_id) {
                    a.placement = Some(crate::agent_run::Placement::Host {
                        host_id: std::mem::take(&mut a.host_id),
                    });
                    a.host_gone = true;
                }
            }
        }
    }
    // A placement naming a host the legacy field no longer does (a seed
    // taken after the pass above) is gone too.
    for a in session.workspace_agents.iter_mut() {
        a.host_gone = a.is_host_gone();
    }
    Some(session)
}

/// Whether `env` is a **self-consistent creation seed** — the only shape trusted
/// as a projection base without an out-of-band founder pin (security residual B2;
/// see [`project`]). True iff the envelope is a `SessionSnapshot` that:
///   * carries an `actor_stamp` (unstamped/legacy seeds take the fallback path —
///     they cannot be wire-injected, as the envelope verifier rejects unsigned
///     events), AND
///   * is authored by the very actor it names as `creator_actor_id` (non-empty) —
///     you may only found a workspace *as yourself*; a snapshot claiming
///     `creator = X` but signed by `Y` is rejected, AND
///   * grants Owner to that creator and to **no other** member — a seed may not
///     silently hand Owner to a different actor (a forged takeover that preserves
///     the victim's roster while elevating the attacker, or vice-versa).
///
/// A genuine creation seed (`create_chat` / `ensure_workspace_config`) always
/// satisfies this: it is stamped by the creator, names them as `creator_actor_id`,
/// and seeds them as the lone Owner. A legitimate *compaction* snapshot does not
/// (author ≠ creator, multi-owner roster) — which is why it is never chosen over
/// the real seed on a full-history device, and only used as base via the fallback
/// when it is all a joiner holds.
fn is_self_consistent_seed(env: &SessionEventEnvelope) -> bool {
    let SessionEvent::SessionSnapshot { session } = &env.payload else {
        return false;
    };
    let Some(stamp) = env.actor_stamp.as_ref() else {
        return false;
    };
    let author = stamp.actor.id.as_str();
    let creator = session.creator_actor_id.as_str();
    if author.is_empty() || creator.is_empty() || author != creator {
        return false;
    }
    let creator_is_owner = session
        .members
        .iter()
        .any(|m| m.id == creator && m.role == WorkspaceRole::Owner);
    let has_other_owner = session
        .members
        .iter()
        .any(|m| m.id != creator && m.role == WorkspaceRole::Owner);
    creator_is_owner && !has_other_owner
}

/// Whether `env` is a self-consistent creation seed founded by `founder` — the
/// base a projection accepts when the true founder is pinned out of band (B2
/// residual; see [`project_with_founder`]). It is exactly [`is_self_consistent_seed`]
/// plus `creator_actor_id == founder`; because self-consistency already requires
/// `author == creator`, this also means the seed was *authored by* the founder, so
/// no one but the founder can supply a base once the pin is set.
fn is_founder_seed(env: &SessionEventEnvelope, founder: &str) -> bool {
    if founder.is_empty() || !is_self_consistent_seed(env) {
        return false;
    }
    match &env.payload {
        SessionEvent::SessionSnapshot { session } => session.creator_actor_id == founder,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chat::{ChatMessage, MessageRole};
    use crate::identity::{ActorIdentity, ActorKind};

    // These fixtures are written with intended lamports; the fold judges
    // them as the honest history they describe (see `crate::lamport`).
    fn project(envelopes: &[SessionEventEnvelope]) -> Option<ChatSession> {
        super::project(&crate::testkit::honest_chain(envelopes))
    }
    fn project_with_founder(
        envelopes: &[SessionEventEnvelope],
        founder: Option<&str>,
    ) -> Option<ChatSession> {
        super::project_with_founder(&crate::testkit::honest_chain(envelopes), founder)
    }

    fn snapshot_env(session: ChatSession, seq: i64) -> SessionEventEnvelope {
        let wid = session.workspace_id;
        let sid = session.id;
        SessionEventEnvelope::new(
            sid,
            wid,
            seq,
            SessionEvent::SessionSnapshot {
                session: Box::new(session),
            },
        )
    }

    fn base_session() -> ChatSession {
        ChatSession::new("Demo", Uuid::nil(), "anthropic")
    }

    /// A streamed reply is posted when it completes (the signed time of its
    /// `MessageCompleted`), not when its placeholder was appended at the
    /// turn's start; an author can't claim a completion time.
    #[test]
    fn a_streamed_reply_is_posted_at_its_completion() {
        let base = base_session();
        let (sid, wid) = (base.id, base.workspace_id);
        let start = Timestamp::from_unix_seconds(1_800_000_000);
        let mut placeholder = ChatMessage::new(MessageRole::Assistant, "ligus", "");
        placeholder.is_streaming = true;
        placeholder.created_at = start;
        placeholder.completed_at = Some(Timestamp::from_unix_seconds(1_900_000_000));
        let mid = placeholder.id;
        let mut done = SessionEventEnvelope::new(
            sid,
            wid,
            3,
            SessionEvent::MessageCompleted {
                message_id: mid,
                body: "You said yes.".into(),
                outcome: None,
            },
        );
        done.timestamp = Timestamp::from_unix_seconds(1_800_000_120);
        let streaming = project(&[
            snapshot_env(base.clone(), 1),
            SessionEventEnvelope::new(
                sid,
                wid,
                2,
                SessionEvent::MessageAppended {
                    message: placeholder.clone(),
                },
            ),
        ])
        .unwrap();
        assert_eq!(
            streaming.messages[0].completed_at, None,
            "an author's completedAt is not folded"
        );
        assert_eq!(streaming.messages[0].posted_at(), start);
        let envs = vec![
            snapshot_env(base, 1),
            SessionEventEnvelope::new(
                sid,
                wid,
                2,
                SessionEvent::MessageAppended {
                    message: placeholder,
                },
            ),
            done,
        ];
        let s = project(&envs).unwrap();
        assert_eq!(
            s.messages[0].created_at, start,
            "created_at stays the turn's start"
        );
        assert_eq!(
            s.messages[0].posted_at(),
            Timestamp::from_unix_seconds(1_800_000_120)
        );
    }

    fn outcome(status: crate::outcome::ReplyStatus) -> Option<crate::outcome::ReplyOutcome> {
        Some(crate::outcome::ReplyOutcome {
            model: "opus".into(),
            harness: "claudeCode".into(),
            ..crate::outcome::ReplyOutcome::status(status)
        })
    }

    fn signed(mut e: SessionEventEnvelope, by: Uuid) -> SessionEventEnvelope {
        e.signer_device_id = Some(by);
        e
    }

    /// A streamed reply, its trigger and the envelopes of its placeholder
    /// (signed by `agent_key`): (base, trigger env, placeholder env, ids).
    fn reply_setup(agent_key: Uuid) -> (ChatSession, Vec<SessionEventEnvelope>, Uuid, Uuid) {
        let base = base_session();
        let (sid, wid) = (base.id, base.workspace_id);
        let trigger = ChatMessage::new(MessageRole::User, "Ana", "@ligus hi");
        let tid = trigger.id;
        let mut placeholder = ChatMessage::new(MessageRole::Assistant, "ligus", "");
        placeholder.is_streaming = true;
        placeholder.reply_to_message_id = Some(tid);
        let mid = placeholder.id;
        let envs = vec![
            snapshot_env(base.clone(), 1),
            SessionEventEnvelope::new(
                sid,
                wid,
                2,
                SessionEvent::MessageAppended { message: trigger },
            ),
            signed(
                SessionEventEnvelope::new(
                    sid,
                    wid,
                    3,
                    SessionEvent::MessageAppended {
                        message: placeholder,
                    },
                ),
                agent_key,
            ),
        ];
        (base, envs, tid, mid)
    }

    /// E2: a completion's outcome folds onto the reply (the Turn view's
    /// Posted, Failed and Canceled are in `tests/turn_view_props.rs`); a
    /// completion from an older writer (no outcome) is posted.
    #[test]
    fn a_completion_carries_its_outcome() {
        use crate::outcome::ReplyStatus;
        let key = Uuid::new_v4();
        for status in [
            Some(ReplyStatus::Ok),
            Some(ReplyStatus::Failed),
            Some(ReplyStatus::Canceled),
            None,
        ] {
            let (base, mut envs, _tid, mid) = reply_setup(key);
            let (sid, wid) = (base.id, base.workspace_id);
            envs.push(signed(
                SessionEventEnvelope::new(
                    sid,
                    wid,
                    5,
                    SessionEvent::MessageCompleted {
                        message_id: mid,
                        body: "done".into(),
                        outcome: status.and_then(outcome),
                    },
                ),
                key,
            ));
            let s = project(&envs).unwrap();
            let m = s.messages.iter().find(|m| m.id == mid).unwrap();
            assert!(!m.is_streaming);
            assert_eq!(
                m.outcome.as_ref().map(|o| o.status),
                Some(status.unwrap_or(ReplyStatus::Ok))
            );
            if status.is_some() {
                assert_eq!(
                    m.outcome.as_ref().unwrap().model,
                    "opus",
                    "which model answered"
                );
            }
        }
    }

    /// E7: a `canceled` written by the stale sweep (another device's key) is
    /// overridden by a later completion from the placeholder's own signer,
    /// whatever their order; a completion from anyone else doesn't lift it,
    /// and a sweep never downgrades a reply that already finished.
    #[test]
    fn a_swept_cancel_is_overridden_by_the_placeholders_own_signer() {
        use crate::outcome::ReplyStatus;
        let (agent, sweeper, other) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let (base, envs, _tid, mid) = reply_setup(agent);
        let (sid, wid) = (base.id, base.workspace_id);
        let cancel = |seq| {
            signed(
                SessionEventEnvelope::new(
                    sid,
                    wid,
                    seq,
                    SessionEvent::MessageCompleted {
                        message_id: mid,
                        body: "partial".into(),
                        outcome: outcome(ReplyStatus::Canceled),
                    },
                ),
                sweeper,
            )
        };
        let done = |seq, by| {
            signed(
                SessionEventEnvelope::new(
                    sid,
                    wid,
                    seq,
                    SessionEvent::MessageCompleted {
                        message_id: mid,
                        body: "whole".into(),
                        outcome: outcome(ReplyStatus::Ok),
                    },
                ),
                by,
            )
        };
        let fold = |extra: Vec<SessionEventEnvelope>| {
            let mut all = envs.clone();
            all.extend(extra);
            let s = project(&all).unwrap();
            let m = s.messages.iter().find(|m| m.id == mid).unwrap().clone();
            (m.outcome.unwrap().status, m.body)
        };
        // Swept, then the streaming device finishes: posted.
        assert_eq!(
            fold(vec![cancel(4), done(5, agent)]),
            (ReplyStatus::Ok, "whole".into())
        );
        // The sweep lands after the real completion: still posted.
        assert_eq!(
            fold(vec![done(4, agent), cancel(5)]),
            (ReplyStatus::Ok, "whole".into())
        );
        // Someone else's completion doesn't lift a cancel.
        assert_eq!(
            fold(vec![cancel(4), done(5, other)]),
            (ReplyStatus::Canceled, "partial".into())
        );
        // A cancel alone stands.
        assert_eq!(
            fold(vec![cancel(4)]),
            (ReplyStatus::Canceled, "partial".into())
        );
    }

    /// E1 and D7: a reply is shown at its completion's time, never earlier
    /// than its trigger, and the transcript draws it where it finished: after
    /// a message posted while it streamed. A reply still streaming is a live
    /// row at the end.
    #[test]
    fn a_reply_is_shown_where_and_when_it_finished() {
        let key = Uuid::new_v4();
        let (base, mut envs, tid, mid) = reply_setup(key);
        let (sid, wid) = (base.id, base.workspace_id);
        // The trigger's own time is later than the completion's (a skewed
        // clock): the reply is shown no earlier than the trigger.
        envs[1].timestamp = Timestamp::from_unix_seconds(1_900_000_000);
        let aside = ChatMessage::new(MessageRole::User, "Ben", "meanwhile");
        let aside_id = aside.id;
        envs.push(SessionEventEnvelope::new(
            sid,
            wid,
            4,
            SessionEvent::MessageAppended { message: aside },
        ));
        let streaming = project(&envs).unwrap();
        let order: Vec<Uuid> = streaming.transcript().iter().map(|m| m.id).collect();
        assert_eq!(
            order.last(),
            Some(&mid),
            "a streaming reply is the live row at the end"
        );
        let mut done = signed(
            SessionEventEnvelope::new(
                sid,
                wid,
                5,
                SessionEvent::MessageCompleted {
                    message_id: mid,
                    body: "ok".into(),
                    outcome: None,
                },
            ),
            key,
        );
        done.timestamp = Timestamp::from_unix_seconds(1_800_000_000);
        envs.push(done);
        let s = project(&envs).unwrap();
        let order: Vec<Uuid> = s.transcript().iter().map(|m| m.id).collect();
        let at = |id| order.iter().position(|x| *x == id).unwrap();
        assert!(
            at(tid) < at(aside_id) && at(aside_id) < at(mid),
            "drawn where it finished: {order:?}"
        );
        let reply = s.messages.iter().find(|m| m.id == mid).unwrap();
        let trigger = s.messages.iter().find(|m| m.id == tid).unwrap();
        assert!(
            s.display_at(reply) >= trigger.posted_at(),
            "never earlier than its trigger"
        );
        // The fold's own order is unchanged.
        assert_eq!(s.messages.iter().position(|m| m.id == mid), Some(1));
    }

    /// A message's append time is its envelope's signed time, from the first
    /// append in fold order; a re-append under the same id keeps it, and
    /// an author's own `created_at` never stands in for it.
    #[test]
    fn a_messages_append_time_is_its_first_envelopes_time() {
        let base = base_session();
        let (sid, wid) = (base.id, base.workspace_id);
        let mut msg = ChatMessage::new(MessageRole::User, "Mara", "hi");
        msg.created_at = Timestamp::from_unix_seconds(1_900_000_000);
        let mut first = SessionEventEnvelope::new(
            sid,
            wid,
            2,
            SessionEvent::MessageAppended {
                message: msg.clone(),
            },
        );
        first.timestamp = Timestamp::from_unix_seconds(1_800_000_000);
        let mut edited = msg.clone();
        edited.body = "hi again".into();
        let mut again = SessionEventEnvelope::new(
            sid,
            wid,
            3,
            SessionEvent::MessageAppended { message: edited },
        );
        again.timestamp = Timestamp::from_unix_seconds(1_800_000_500);
        let s = project(&[snapshot_env(base.clone(), 1), first.clone()]).unwrap();
        assert_eq!(
            s.messages[0].appended_at(),
            Timestamp::from_unix_seconds(1_800_000_000)
        );
        let s = project(&[snapshot_env(base.clone(), 1), first, again]).unwrap();
        assert_eq!(s.messages[0].body, "hi again");
        assert_eq!(
            s.messages[0].appended_at(),
            Timestamp::from_unix_seconds(1_800_000_000),
            "a re-append keeps the first time"
        );
        // Seeded from a snapshot (no envelope of its own): its created_at.
        let mut seeded = base;
        seeded.messages.push(msg);
        let s = project(&[snapshot_env(seeded, 1)]).unwrap();
        assert_eq!(
            s.messages[0].appended_at(),
            Timestamp::from_unix_seconds(1_900_000_000)
        );
    }

    #[test]
    fn projects_snapshot_then_appends_message() {
        let base = base_session();
        let sid = base.id;
        let wid = base.workspace_id;
        let msg = ChatMessage::new(MessageRole::User, "Mara", "hi");
        let msg_id = msg.id;

        let envs = vec![
            snapshot_env(base, 1),
            SessionEventEnvelope::new(sid, wid, 2, SessionEvent::MessageAppended { message: msg }),
        ];
        let projected = project(&envs).expect("session");
        assert_eq!(projected.messages.len(), 1);
        assert_eq!(projected.messages[0].id, msg_id);
        assert_eq!(projected.messages[0].body, "hi");
    }

    #[test]
    fn streaming_chunks_then_complete() {
        let base = base_session();
        let sid = base.id;
        let wid = base.workspace_id;
        let mut placeholder = ChatMessage::new(MessageRole::Assistant, "Ligus", "");
        placeholder.is_streaming = true;
        let mid = placeholder.id;

        let envs = vec![
            snapshot_env(base, 1),
            SessionEventEnvelope::new(
                sid,
                wid,
                2,
                SessionEvent::MessageAppended {
                    message: placeholder,
                },
            ),
            SessionEventEnvelope::new(
                sid,
                wid,
                3,
                SessionEvent::MessageChunkReceived {
                    message_id: mid,
                    chunk: "Hel".into(),
                },
            ),
            SessionEventEnvelope::new(
                sid,
                wid,
                4,
                SessionEvent::MessageChunkReceived {
                    message_id: mid,
                    chunk: "lo".into(),
                },
            ),
            SessionEventEnvelope::new(
                sid,
                wid,
                5,
                SessionEvent::MessageCompleted {
                    message_id: mid,
                    body: "Hello".into(),
                    outcome: None,
                },
            ),
        ];
        let s = project(&envs).unwrap();
        assert_eq!(s.messages[0].body, "Hello");
        assert!(!s.messages[0].is_streaming);
    }

    fn owner_and_viewer_base() -> ChatSession {
        let mut b = base_session();
        b.members
            .push(member("owner", "owner", WorkspaceRole::Owner));
        b.members
            .push(member("mallory", "mallory", WorkspaceRole::Viewer));
        b
    }

    #[test]
    fn flow_records_fold_and_config_records_are_authorized_on_ingest() {
        use crate::flow::{FlowRecord, PathZone, ZoneKind};
        let base = owner_and_viewer_base();
        let (sid, wid) = (base.id, base.workspace_id);
        let zone = |pattern: &str| PathZone {
            id: Uuid::new_v4(),
            pattern: pattern.into(),
            kind: ZoneKind::Core,
            approval_floor: None,
            required_approvals: None,
            note: String::new(),
            at_ms: 0,
        };
        let rec = |r: FlowRecord| SessionEvent::FlowRecorded { record: r };
        let envs = vec![
            snapshot_env(base, 1),
            // A Viewer can't set the review bar (governance flow record).
            by(
                "mallory",
                env(sid, wid, 2, rec(FlowRecord::Zone(zone("evil/")))),
            ),
            by(
                "owner",
                env(sid, wid, 3, rec(FlowRecord::Zone(zone("crates/core/")))),
            ),
        ];
        let s = project(&envs).unwrap();
        assert_eq!(s.flow.zones.len(), 1);
        assert_eq!(s.flow.zones[0].pattern, "crates/core/");
        assert_eq!(
            rec(FlowRecord::Zone(zone("x"))).scope(),
            EventScope::Workspace
        );
        assert_eq!(rec(FlowRecord::Unknown).kind_str(), "flowRecorded");
        // An unknown flow record type from a newer build decodes and is inert.
        let json = r#"{"kind":"flowRecorded","record":{"type":"futureThing","x":1}}"#;
        let ev: SessionEvent = serde_json::from_str(json).unwrap();
        assert_eq!(ev, rec(FlowRecord::Unknown));
        assert_eq!(
            crate::authorization::min_role_for(&ev),
            WorkspaceRole::Admin
        );
    }

    #[test]
    fn ingest_authz_rejects_forged_governance_from_a_viewer() {
        // The B1 takeover attack: a malicious member (Viewer) signs governance
        // events AS THEMSELVES (so they pass the envelope verifier) and syncs
        // them. Projection must drop them — the author lacked the role.
        let base = owner_and_viewer_base();
        let (sid, wid) = (base.id, base.workspace_id);
        let forged = vec![
            snapshot_env(base, 1),
            // Self-promotion Viewer → Owner (validly signed by mallory).
            by(
                "mallory",
                env(
                    sid,
                    wid,
                    2,
                    SessionEvent::MemberRoleChanged {
                        change: MemberRoleChange {
                            member_id: "mallory".into(),
                            old_role: WorkspaceRole::Viewer,
                            new_role: WorkspaceRole::Owner,
                        },
                        watermark: Vec::new(),
                    },
                ),
            ),
            // Eviction of the real owner (forged MemberRemoved → also a trust DoS).
            by(
                "mallory",
                env(
                    sid,
                    wid,
                    3,
                    SessionEvent::MemberRemoved {
                        member_id: "owner".into(),
                        watermark: Vec::new(),
                    },
                ),
            ),
        ];
        let s = project(&forged).unwrap();
        assert_eq!(
            s.role_of("mallory"),
            WorkspaceRole::Viewer,
            "forged self-promotion must be dropped"
        );
        assert!(
            s.members.iter().any(|m| m.id == "owner"),
            "forged owner-removal must be dropped"
        );

        // Control: the SAME role change, authored by the owner, IS applied.
        let legit_base = owner_and_viewer_base();
        let (sid2, wid2) = (legit_base.id, legit_base.workspace_id);
        let legit = vec![
            snapshot_env(legit_base, 1),
            by(
                "owner",
                env(
                    sid2,
                    wid2,
                    2,
                    SessionEvent::MemberRoleChanged {
                        change: MemberRoleChange {
                            member_id: "mallory".into(),
                            old_role: WorkspaceRole::Viewer,
                            new_role: WorkspaceRole::Contributor,
                        },
                        watermark: Vec::new(),
                    },
                ),
            ),
        ];
        assert_eq!(
            project(&legit).unwrap().role_of("mallory"),
            WorkspaceRole::Contributor,
            "an owner-authored role change is still applied"
        );
    }

    #[test]
    fn member_add_remove_and_role_change() {
        let mut base = base_session();
        base.members
            .push(member("owner", "owner", WorkspaceRole::Owner));
        let sid = base.id;
        let wid = base.workspace_id;
        let member = WorkspaceMember {
            id: "m1".into(),
            actor: ActorIdentity::new("u1", "Mara", ActorKind::Human),
            role: WorkspaceRole::Contributor,
            title: String::new(),
            index: 0,
            joined_at: Timestamp::epoch(),
        };
        // Governance events must be authored by a privileged member (the owner)
        // to pass the ingest-time authorization gate in `project`.
        let envs = vec![
            snapshot_env(base, 1),
            by(
                "owner",
                SessionEventEnvelope::new(
                    sid,
                    wid,
                    2,
                    SessionEvent::MemberAdded {
                        invite: None,
                        proof: None,
                        member: member.clone(),
                    },
                ),
            ),
            by(
                "owner",
                SessionEventEnvelope::new(
                    sid,
                    wid,
                    3,
                    SessionEvent::MemberRoleChanged {
                        change: MemberRoleChange {
                            member_id: "m1".into(),
                            old_role: WorkspaceRole::Contributor,
                            new_role: WorkspaceRole::Admin,
                        },
                        watermark: Vec::new(),
                    },
                ),
            ),
        ];
        let s = project(&envs).unwrap();
        // owner (seeded) + m1; m1 was promoted to Admin.
        assert_eq!(s.members.len(), 2);
        assert_eq!(s.role_of("m1"), WorkspaceRole::Admin);

        // membership events are workspace-scoped
        assert_eq!(
            SessionEvent::MemberRemoved {
                member_id: "m1".into(),
                watermark: Vec::new()
            }
            .scope(),
            EventScope::Workspace
        );
    }

    #[test]
    fn reactions_are_idempotent_per_actor_emoji() {
        let base = base_session();
        let sid = base.id;
        let wid = base.workspace_id;
        let msg = ChatMessage::new(MessageRole::User, "Mara", "vote?");
        let mid = msg.id;
        let reaction = MessageReaction {
            emoji: "👍".into(),
            actor_id: "u1".into(),
            actor_display_name: "Mara".into(),
            actor_kind: ActorKind::Human,
            created_at: Timestamp::epoch(),
        };
        let envs = vec![
            snapshot_env(base, 1),
            SessionEventEnvelope::new(sid, wid, 2, SessionEvent::MessageAppended { message: msg }),
            SessionEventEnvelope::new(
                sid,
                wid,
                3,
                SessionEvent::MessageReactionAdded {
                    message_id: mid,
                    reaction: reaction.clone(),
                },
            ),
            SessionEventEnvelope::new(
                sid,
                wid,
                4,
                SessionEvent::MessageReactionAdded {
                    message_id: mid,
                    reaction,
                },
            ),
        ];
        let s = project(&envs).unwrap();
        assert_eq!(s.messages[0].reactions.len(), 1);

        // removing it clears the vote
        let mut s2 = s.clone();
        s2.apply(&SessionEvent::MessageReactionRemoved {
            message_id: mid,
            actor_id: "u1".into(),
            emoji: "👍".into(),
        });
        assert!(s2.messages[0].reactions.is_empty());
    }

    fn env(sid: Uuid, wid: Uuid, lamport: i64, payload: SessionEvent) -> SessionEventEnvelope {
        // `new` sets lamport = the sequence argument, so passing distinct values
        // gives each event a distinct canonical key.
        SessionEventEnvelope::new(sid, wid, lamport, payload)
    }

    /// Attribute an envelope to `author` (as `append_signed` does in production),
    /// so ingest-time authorization can evaluate the author's role. Governance/
    /// config events need this to pass the projection gate.
    fn by(author: &str, mut e: SessionEventEnvelope) -> SessionEventEnvelope {
        e.actor_stamp = Some(ActorStamp {
            actor: ActorIdentity::new(author, author, ActorKind::Human),
            recorded_at: Timestamp::epoch(),
            cfg_frontier: None,
            presence: None,
            runtime_effect: false,
            prev: None,
            sig_alg: Default::default(),
            log_head: None,
        });
        e
    }

    /// A base session that already has an Owner (`owner`) — the realistic starting
    /// point for a workspace, so governance events authored by the owner are
    /// authorized during projection.
    fn owned_base() -> ChatSession {
        let mut s = base_session();
        s.members
            .push(member("owner", "owner", WorkspaceRole::Owner));
        s
    }

    fn member(id: &str, actor: &str, role: WorkspaceRole) -> WorkspaceMember {
        WorkspaceMember {
            id: id.into(),
            actor: ActorIdentity::new(actor, actor, ActorKind::Human),
            role,
            title: String::new(),
            index: 0,
            joined_at: Timestamp::epoch(),
        }
    }

    fn reaction(actor: &str, emoji: &str) -> MessageReaction {
        MessageReaction {
            emoji: emoji.into(),
            actor_id: actor.into(),
            actor_display_name: actor.into(),
            actor_kind: ActorKind::Human,
            created_at: Timestamp::epoch(),
        }
    }

    /// Deterministic in-place Fisher–Yates shuffle (seeded xorshift64) — lets us
    /// exercise many permutations without a proptest dependency.
    fn shuffled(mut v: Vec<SessionEventEnvelope>, seed: u64) -> Vec<SessionEventEnvelope> {
        let mut s = seed | 1;
        let mut next = || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        for i in (1..v.len()).rev() {
            let j = (next() % (i as u64 + 1)) as usize;
            v.swap(i, j);
        }
        v
    }

    /// The north-star invariant: given the same valid event set, projection is
    /// identical under EVERY delivery order — and resolves conflicts correctly.
    /// The set deliberately contains each formerly-divergent case: two title
    /// writes (register LWW), a role change, an add/remove pair (member set),
    /// and a reaction add→remove→add (the resurrection bug).
    #[test]
    fn projection_converges_across_all_permutations() {
        let mut base = base_session();
        base.members
            .push(member("owner", "owner", WorkspaceRole::Owner));
        let (sid, wid) = (base.id, base.workspace_id);
        let msg = ChatMessage::new(MessageRole::Assistant, "Ligus", "draft");
        let mid = msg.id;

        // Governance events are authored by the owner (stamped), as in production;
        // content events don't need attribution.
        let events = vec![
            env(
                sid,
                wid,
                1,
                SessionEvent::SessionSnapshot {
                    session: Box::new(base),
                },
            ),
            env(sid, wid, 2, SessionEvent::MessageAppended { message: msg }),
            by(
                "owner",
                env(
                    sid,
                    wid,
                    3,
                    SessionEvent::MemberAdded {
                        invite: None,
                        proof: None,
                        member: member("m1", "u1", WorkspaceRole::Contributor),
                    },
                ),
            ),
            by(
                "owner",
                env(
                    sid,
                    wid,
                    4,
                    SessionEvent::MemberAdded {
                        invite: None,
                        proof: None,
                        member: member("m2", "u2", WorkspaceRole::Contributor),
                    },
                ),
            ),
            env(
                sid,
                wid,
                5,
                SessionEvent::SessionTitleChanged {
                    title: "Foo".into(),
                },
            ),
            env(
                sid,
                wid,
                6,
                SessionEvent::MessageReactionAdded {
                    message_id: mid,
                    reaction: reaction("u1", "👍"),
                },
            ),
            by(
                "owner",
                env(
                    sid,
                    wid,
                    7,
                    SessionEvent::MemberRoleChanged {
                        change: MemberRoleChange {
                            member_id: "m1".into(),
                            old_role: WorkspaceRole::Contributor,
                            new_role: WorkspaceRole::Admin,
                        },
                        watermark: Vec::new(),
                    },
                ),
            ),
            by(
                "owner",
                env(
                    sid,
                    wid,
                    8,
                    SessionEvent::MemberRemoved {
                        member_id: "m2".into(),
                        watermark: Vec::new(),
                    },
                ),
            ),
            env(
                sid,
                wid,
                9,
                SessionEvent::SessionTitleChanged {
                    title: "Bar".into(),
                },
            ),
            env(
                sid,
                wid,
                10,
                SessionEvent::MessageReactionRemoved {
                    message_id: mid,
                    actor_id: "u1".into(),
                    emoji: "👍".into(),
                },
            ),
            env(
                sid,
                wid,
                11,
                SessionEvent::MessageReactionAdded {
                    message_id: mid,
                    reaction: reaction("u2", "🎉"),
                },
            ),
            env(
                sid,
                wid,
                12,
                SessionEvent::MessageCompleted {
                    message_id: mid,
                    body: "final".into(),
                    outcome: None,
                },
            ),
        ];

        let expected = project(&events).expect("session");
        // Correct deterministic resolution (not just self-consistency):
        assert_eq!(
            expected.title, "Bar",
            "latest title wins by canonical order"
        );
        // owner (seeded) + m1; m2 was added then removed.
        assert_eq!(expected.members.len(), 2, "m2 removed, owner + m1 remain");
        assert!(expected.members.iter().any(|m| m.id == "owner"));
        assert!(!expected.members.iter().any(|m| m.id == "m2"), "m2 removed");
        assert_eq!(
            expected.role_of("m1"),
            WorkspaceRole::Admin,
            "role change applied"
        );
        assert_eq!(expected.messages[0].body, "final");
        assert_eq!(
            expected.messages[0].reactions.len(),
            1,
            "no resurrection: 👍 stays removed"
        );
        assert_eq!(expected.messages[0].reactions[0].actor_id, "u2");

        // Property: every permutation projects to identical state.
        for seed in 0..500u64 {
            let permuted = shuffled(events.clone(), seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
            assert_eq!(
                project(&permuted).expect("session"),
                expected,
                "divergence at seed {seed}"
            );
        }
    }

    /// Compaction safety: a later snapshot that didn't incorporate a peer's
    /// concurrent delta must not cause that delta to be dropped. Seeding from the
    /// earliest snapshot replays every delta, so nothing is lost.
    #[test]
    fn compaction_never_drops_a_concurrent_delta() {
        let mut base = base_session();
        base.members
            .push(member("owner", "owner", WorkspaceRole::Owner));
        let (sid, wid) = (base.id, base.workspace_id);

        // A device compacted after seeing m1 but BEFORE a concurrent m2 from a peer.
        let mut compacted = base_session();
        compacted
            .members
            .push(member("owner", "owner", WorkspaceRole::Owner));
        compacted
            .members
            .push(member("m1", "u1", WorkspaceRole::Contributor));

        let events = vec![
            env(
                sid,
                wid,
                1,
                SessionEvent::SessionSnapshot {
                    session: Box::new(base),
                },
            ),
            by(
                "owner",
                env(
                    sid,
                    wid,
                    2,
                    SessionEvent::MemberAdded {
                        invite: None,
                        proof: None,
                        member: member("m1", "u1", WorkspaceRole::Contributor),
                    },
                ),
            ),
            // Concurrent — authored by a peer, canonically before the snapshot below.
            by(
                "owner",
                env(
                    sid,
                    wid,
                    3,
                    SessionEvent::MemberAdded {
                        invite: None,
                        proof: None,
                        member: member("m2", "u2", WorkspaceRole::Contributor),
                    },
                ),
            ),
            // A later snapshot whose captured state is missing m2.
            env(
                sid,
                wid,
                5,
                SessionEvent::SessionSnapshot {
                    session: Box::new(compacted),
                },
            ),
        ];

        let s = project(&events).expect("session");
        let ids: Vec<_> = s.members.iter().map(|m| m.id.as_str()).collect();
        assert!(ids.contains(&"m1"), "m1 present");
        assert!(
            ids.contains(&"m2"),
            "concurrent m2 must NOT be dropped by the later snapshot"
        );

        // And it still converges under every delivery order.
        for seed in 0..200u64 {
            assert_eq!(
                project(&shuffled(events.clone(), seed | 1)).expect("session"),
                s,
                "divergence at seed {seed}"
            );
        }
    }

    /// The fold applies envelopes in canonical `(lamport, event_id)` order, so
    /// the first `TurnClaimed` per trigger wins on every device (later claims are
    /// ignored). This is what stops an account's two devices double-answering.
    #[test]
    fn turn_claim_first_in_fold_order_wins_and_is_idempotent() {
        let mut s = base_session();
        let trigger = Uuid::new_v4();
        let device_a = Uuid::new_v4();
        let device_b = Uuid::new_v4();
        s.apply(&SessionEvent::TurnClaimed {
            trigger_id: trigger,
            device_id: device_a,
            epoch: 0,
            supersedes: None,
            repo_id: None,
        });
        s.apply(&SessionEvent::TurnClaimed {
            trigger_id: trigger,
            device_id: device_b,
            epoch: 0,
            supersedes: None,
            repo_id: None,
        });
        assert_eq!(
            s.turn_claims.get(&trigger),
            Some(&device_a),
            "first claim wins"
        );
        // A different trigger claims independently.
        let t2 = Uuid::new_v4();
        s.apply(&SessionEvent::TurnClaimed {
            trigger_id: t2,
            device_id: device_b,
            epoch: 0,
            supersedes: None,
            repo_id: None,
        });
        assert_eq!(s.turn_claims.get(&t2), Some(&device_b));
    }

    /// A plain rename (`purpose: None`) must leave an existing purpose intact;
    /// `Some(text)` overwrites and `Some("")` is an explicit clear.
    #[test]
    fn channel_rename_preserves_existing_purpose() {
        let mut s = base_session();
        let mut ch = Channel::new("c1", "auth");
        ch.purpose = Some("login flows".into());
        s.channels.push(ch);

        // Rename only — purpose must survive.
        s.apply(&SessionEvent::ChannelRenamed {
            channel_id: "c1".into(),
            name: "authentication".into(),
            purpose: None,
        });
        assert_eq!(s.channels[0].name, "authentication");
        assert_eq!(
            s.channels[0].purpose.as_deref(),
            Some("login flows"),
            "purpose preserved across a plain rename"
        );

        // Some(text) overwrites.
        s.apply(&SessionEvent::ChannelRenamed {
            channel_id: "c1".into(),
            name: "authn".into(),
            purpose: Some("SSO + OAuth".into()),
        });
        assert_eq!(s.channels[0].purpose.as_deref(), Some("SSO + OAuth"));

        // Some("") is an explicit clear.
        s.apply(&SessionEvent::ChannelRenamed {
            channel_id: "c1".into(),
            name: "authn".into(),
            purpose: Some(String::new()),
        });
        assert_eq!(
            s.channels[0].purpose, None,
            "empty string clears the purpose"
        );
    }

    /// A concurrent purpose-set and rename on the same channel must not clobber
    /// each other: the rename (purpose `None`) preserves the set purpose, and the
    /// result converges under every delivery order.
    #[test]
    fn concurrent_channel_rename_and_purpose_set_converge() {
        let base = owned_base();
        let (sid, wid) = (base.id, base.workspace_id);
        let events = vec![
            env(
                sid,
                wid,
                1,
                SessionEvent::SessionSnapshot {
                    session: Box::new(base),
                },
            ),
            by(
                "owner",
                env(
                    sid,
                    wid,
                    2,
                    SessionEvent::ChannelCreated {
                        channel: Channel::new("c1", "auth"),
                    },
                ),
            ),
            // Set the purpose (carries the current name).
            by(
                "owner",
                env(
                    sid,
                    wid,
                    3,
                    SessionEvent::ChannelRenamed {
                        channel_id: "c1".into(),
                        name: "auth".into(),
                        purpose: Some("login flows".into()),
                    },
                ),
            ),
            // A concurrent rename that only changes the name (purpose None).
            by(
                "owner",
                env(
                    sid,
                    wid,
                    4,
                    SessionEvent::ChannelRenamed {
                        channel_id: "c1".into(),
                        name: "authentication".into(),
                        purpose: None,
                    },
                ),
            ),
        ];

        let expected = project(&events).expect("session");
        let ch = expected.channels.iter().find(|c| c.id == "c1").unwrap();
        assert_eq!(
            ch.name, "authentication",
            "latest name wins by canonical order"
        );
        assert_eq!(
            ch.purpose.as_deref(),
            Some("login flows"),
            "rename did not clobber the concurrently-set purpose"
        );

        for seed in 0..300u64 {
            let permuted = shuffled(events.clone(), seed | 1);
            assert_eq!(
                project(&permuted).expect("session"),
                expected,
                "divergence at seed {seed}"
            );
        }
    }

    /// Concurrent votes from different actors must all survive (the old
    /// whole-proposal upsert dropped one of two), and the outcome must converge.
    #[test]
    fn concurrent_proposal_votes_all_survive_and_converge() {
        use crate::proposals::{ActionProposal, ProposalApproval, ProposalKind, ProposalStatus};

        let base = base_session();
        let (sid, wid) = (base.id, base.workspace_id);
        let mut proposal = ActionProposal::new("Ship it", ProposalKind::Decision, "");
        proposal.required_approvals = 2;
        let pid = proposal.id;
        let vote = |actor: &str, approved: bool| ProposalApproval {
            actor_id: actor.into(),
            role: WorkspaceRole::Contributor,
            approved,
            created_at: Timestamp::epoch(),
            diff_digest: None,
        };

        let events = vec![
            env(
                sid,
                wid,
                1,
                SessionEvent::SessionSnapshot {
                    session: Box::new(base),
                },
            ),
            env(sid, wid, 2, SessionEvent::ProposalUpserted { proposal }),
            env(
                sid,
                wid,
                3,
                SessionEvent::ProposalVoteCast {
                    proposal_id: pid,
                    approval: vote("u1", true),
                },
            ),
            env(
                sid,
                wid,
                4,
                SessionEvent::ProposalVoteCast {
                    proposal_id: pid,
                    approval: vote("u2", true),
                },
            ),
            env(
                sid,
                wid,
                5,
                SessionEvent::ProposalVoteCast {
                    proposal_id: pid,
                    approval: vote("u1", false),
                },
            ),
        ];

        let expected = project(&events).expect("session");
        let p = &expected.proposals[0];
        assert_eq!(
            p.approvals.len(),
            2,
            "both actors' votes preserved (no clobber)"
        );
        assert_eq!(
            p.status,
            ProposalStatus::Rejected,
            "u1's later reject wins per-actor"
        );

        for seed in 0..300u64 {
            let permuted = shuffled(events.clone(), seed | 1);
            assert_eq!(
                project(&permuted).expect("session"),
                expected,
                "vote divergence at seed {seed}"
            );
        }
    }

    /// Dismiss hides a proposal without destroying it, and — being a delta
    /// rather than a whole-proposal upsert — must not clobber a vote that landed
    /// concurrently on another device, in either arrival order.
    #[test]
    fn dismiss_hides_the_proposal_without_losing_it_or_clobbering_votes() {
        use crate::proposals::{ActionProposal, ProposalApproval, ProposalKind, ProposalStatus};

        let base = base_session();
        let (sid, wid) = (base.id, base.workspace_id);
        let mut proposal = ActionProposal::new("Ship it", ProposalKind::Decision, "");
        proposal.required_approvals = 1;
        let pid = proposal.id;

        let events = vec![
            env(
                sid,
                wid,
                1,
                SessionEvent::SessionSnapshot {
                    session: Box::new(base),
                },
            ),
            env(sid, wid, 2, SessionEvent::ProposalUpserted { proposal }),
            env(
                sid,
                wid,
                3,
                SessionEvent::ProposalVoteCast {
                    proposal_id: pid,
                    approval: ProposalApproval {
                        actor_id: "u1".into(),
                        role: WorkspaceRole::Contributor,
                        approved: true,
                        created_at: Timestamp::epoch(),
                        diff_digest: None,
                    },
                },
            ),
            env(
                sid,
                wid,
                4,
                SessionEvent::ProposalDismissed {
                    proposal_id: pid,
                    dismissed: true,
                },
            ),
        ];

        let expected = project(&events).expect("session");
        let p = &expected.proposals[0];
        assert!(p.dismissed, "dismissed");
        assert_eq!(
            expected.proposals.len(),
            1,
            "hidden, not deleted — the record survives a re-fold"
        );
        assert_eq!(
            p.status,
            ProposalStatus::Approved,
            "the concurrent vote still counts"
        );

        for seed in 0..300u64 {
            let permuted = shuffled(events.clone(), seed | 1);
            assert_eq!(
                project(&permuted).expect("session"),
                expected,
                "divergence at seed {seed}"
            );
        }
    }

    /// Restoring is the same event with `dismissed: false`, so a mistaken
    /// "Clear settled" is recoverable rather than a one-way door.
    #[test]
    fn dismiss_is_reversible() {
        use crate::proposals::{ActionProposal, ProposalKind};

        let base = base_session();
        let (sid, wid) = (base.id, base.workspace_id);
        let proposal = ActionProposal::new("Ship it", ProposalKind::Decision, "");
        let pid = proposal.id;

        let session = project(&[
            env(
                sid,
                wid,
                1,
                SessionEvent::SessionSnapshot {
                    session: Box::new(base),
                },
            ),
            env(sid, wid, 2, SessionEvent::ProposalUpserted { proposal }),
            env(
                sid,
                wid,
                3,
                SessionEvent::ProposalDismissed {
                    proposal_id: pid,
                    dismissed: true,
                },
            ),
            env(
                sid,
                wid,
                4,
                SessionEvent::ProposalDismissed {
                    proposal_id: pid,
                    dismissed: false,
                },
            ),
        ])
        .expect("session");

        assert!(!session.proposals[0].dismissed, "restored to the inbox");
    }

    #[test]
    fn unknown_event_kind_is_inert_not_fatal() {
        // A newer client emits an event kind this build doesn't recognize. It
        // must deserialize to `Unknown` (not error) and project as a no-op,
        // leaving surrounding known events intact.
        let base = base_session();
        let (sid, wid) = (base.id, base.workspace_id);
        let msg = ChatMessage::new(MessageRole::User, "Mara", "hi");
        let known =
            SessionEventEnvelope::new(sid, wid, 3, SessionEvent::MessageAppended { message: msg });

        // Hand-craft an envelope carrying a future "kind".
        let mut future = serde_json::to_value(&known).unwrap();
        future["sequence"] = serde_json::json!(2);
        // (the wire name is `eventId`: two kinds under one id would be an
        // equivocation, and both would be denied)
        future["eventId"] = serde_json::json!(Uuid::new_v4());
        future["payload"] = serde_json::json!({ "kind": "somethingFromTheFuture", "extra": 42 });
        let future: SessionEventEnvelope = serde_json::from_value(future).unwrap();
        assert!(matches!(future.payload, SessionEvent::Unknown));

        let s = project(&[snapshot_env(base, 1), future, known]).unwrap();
        assert_eq!(
            s.messages.len(),
            1,
            "known append survived; unknown was inert"
        );
    }

    #[test]
    fn envelope_json_uses_kind_tag() {
        let env = SessionEventEnvelope::new(
            Uuid::nil(),
            Uuid::nil(),
            1,
            SessionEvent::MessageAppended {
                message: ChatMessage::new(MessageRole::User, "u", "hi"),
            },
        );
        let json = serde_json::to_value(&env).unwrap();
        assert_eq!(json["payload"]["kind"], "messageAppended");
        assert_eq!(json["scope"], "session");
    }

    // ── Per-item config deltas: concurrent-add convergence ─────────────────
    //
    // The data-loss bug these close: with the whole-list `*Updated` events, two
    // admins each editing from their own base emitted the FULL roster. The
    // canonically-later event's list REPLACED the other's, so one admin's added
    // agent/host/runtime silently vanished (convergent but lossy). The per-item
    // `*Upserted` deltas below are additive by id, so both survive in every
    // permutation.

    fn admin_base() -> ChatSession {
        let mut b = base_session();
        b.members
            .push(member("owner", "owner", WorkspaceRole::Owner));
        b.members
            .push(member("admin1", "admin1", WorkspaceRole::Admin));
        b.members
            .push(member("admin2", "admin2", WorkspaceRole::Admin));
        b
    }

    #[test]
    fn concurrent_agent_upserts_both_survive_and_converge() {
        let base = admin_base();
        let (sid, wid) = (base.id, base.workspace_id);
        let a1 = WorkspaceAgent::new("reviewer", "ws-claude");
        let a2 = WorkspaceAgent::new("planner", "ws-claude");
        let (id1, id2) = (a1.id, a2.id);

        // Same lamport (2) → genuinely concurrent, tie-broken by event_id. Two
        // different authors, each adding a different agent from their own base.
        let events = vec![
            env(
                sid,
                wid,
                1,
                SessionEvent::SessionSnapshot {
                    session: Box::new(base),
                },
            ),
            by(
                "admin1",
                env(sid, wid, 2, SessionEvent::AgentUpserted { agent: a1 }),
            ),
            by(
                "admin2",
                env(sid, wid, 2, SessionEvent::AgentUpserted { agent: a2 }),
            ),
        ];
        let expected = project(&events).expect("session");
        assert_eq!(
            expected.workspace_agents.len(),
            2,
            "both concurrent agent adds survive"
        );
        assert!(expected.workspace_agents.iter().any(|a| a.id == id1));
        assert!(expected.workspace_agents.iter().any(|a| a.id == id2));

        for seed in 0..300u64 {
            assert_eq!(
                project(&shuffled(events.clone(), seed | 1)).expect("s"),
                expected,
                "agent divergence at seed {seed}"
            );
        }
    }

    #[test]
    fn concurrent_host_upserts_both_survive_and_converge() {
        use crate::workspace_host::{HostKind, WorkspaceHost};
        let base = admin_base();
        let (sid, wid) = (base.id, base.workspace_id);
        let mut h1 = WorkspaceHost::new("box1", HostKind::Worker, "one");
        h1.owner_actor_id = "admin1".into();
        let mut h2 = WorkspaceHost::new("box2", HostKind::Worker, "two");
        h2.owner_actor_id = "admin2".into();

        let events = vec![
            env(
                sid,
                wid,
                1,
                SessionEvent::SessionSnapshot {
                    session: Box::new(base),
                },
            ),
            by(
                "admin1",
                env(
                    sid,
                    wid,
                    2,
                    SessionEvent::WorkspaceHostUpserted { host: h1 },
                ),
            ),
            by(
                "admin2",
                env(
                    sid,
                    wid,
                    2,
                    SessionEvent::WorkspaceHostUpserted { host: h2 },
                ),
            ),
        ];
        let expected = project(&events).expect("session");
        assert_eq!(
            expected.workspace_hosts.len(),
            2,
            "both concurrent host adds survive"
        );

        for seed in 0..300u64 {
            assert_eq!(
                project(&shuffled(events.clone(), seed | 1)).expect("s"),
                expected,
                "host divergence at seed {seed}"
            );
        }
    }

    #[test]
    fn concurrent_runtime_upserts_both_survive_and_converge() {
        use crate::runtime::ModelProviderKind;
        use crate::workspace_runtime::WorkspaceRuntime;
        let base = admin_base();
        let (sid, wid) = (base.id, base.workspace_id);
        let r1 = WorkspaceRuntime::new("rt1", "One", ModelProviderKind::Anthropic, "m");
        let r2 = WorkspaceRuntime::new("rt2", "Two", ModelProviderKind::Anthropic, "m");

        let events = vec![
            env(
                sid,
                wid,
                1,
                SessionEvent::SessionSnapshot {
                    session: Box::new(base),
                },
            ),
            by(
                "admin1",
                env(
                    sid,
                    wid,
                    2,
                    SessionEvent::WorkspaceRuntimeUpserted { runtime: r1 },
                ),
            ),
            by(
                "admin2",
                env(
                    sid,
                    wid,
                    2,
                    SessionEvent::WorkspaceRuntimeUpserted { runtime: r2 },
                ),
            ),
        ];
        let expected = project(&events).expect("session");
        assert_eq!(
            expected.workspace_runtimes.len(),
            2,
            "both concurrent runtime adds survive"
        );

        for seed in 0..300u64 {
            assert_eq!(
                project(&shuffled(events.clone(), seed | 1)).expect("s"),
                expected,
                "runtime divergence at seed {seed}"
            );
        }
    }

    #[test]
    fn config_delta_upsert_in_place_and_remove_by_id() {
        let base = admin_base();
        let (sid, wid) = (base.id, base.workspace_id);
        let mut a1 = WorkspaceAgent::new("reviewer", "ws-claude");
        let id1 = a1.id;
        let a2 = WorkspaceAgent::new("planner", "ws-claude");
        let id2 = a2.id;
        // A second upsert of the SAME id (renamed) updates in place — no dup.
        let mut a1_renamed = a1.clone();
        a1_renamed.name = "critic".into();
        a1.name = "reviewer".into();

        let events = vec![
            env(
                sid,
                wid,
                1,
                SessionEvent::SessionSnapshot {
                    session: Box::new(base),
                },
            ),
            by(
                "admin1",
                env(sid, wid, 2, SessionEvent::AgentUpserted { agent: a1 }),
            ),
            by(
                "admin1",
                env(sid, wid, 3, SessionEvent::AgentUpserted { agent: a2 }),
            ),
            by(
                "admin1",
                env(
                    sid,
                    wid,
                    4,
                    SessionEvent::AgentUpserted { agent: a1_renamed },
                ),
            ),
            by(
                "admin1",
                env(sid, wid, 5, SessionEvent::AgentRemoved { agent_id: id2 }),
            ),
        ];
        let s = project(&events).expect("session");
        assert_eq!(
            s.workspace_agents.len(),
            1,
            "renamed upsert is in place; id2 removed"
        );
        assert_eq!(s.workspace_agents[0].id, id1);
        assert_eq!(
            s.workspace_agents[0].name, "critic",
            "later upsert wins by canonical order"
        );
    }

    #[test]
    fn legacy_whole_list_config_events_still_project() {
        // Backward-compat: events written by an OLD client used the whole-list
        // `*Updated` variants. They must still fold (canonical order handles
        // mixing old whole-list and new per-item events on every device).
        use crate::runtime::ModelProviderKind;
        use crate::workspace_host::{HostKind, WorkspaceHost};
        use crate::workspace_runtime::WorkspaceRuntime;
        let base = admin_base();
        let (sid, wid) = (base.id, base.workspace_id);
        let agents = vec![
            WorkspaceAgent::new("a", "ws-claude"),
            WorkspaceAgent::new("b", "ws-claude"),
        ];
        let hosts = vec![WorkspaceHost::new("box1", HostKind::Worker, "one")];
        let runtimes = vec![WorkspaceRuntime::new(
            "rt1",
            "One",
            ModelProviderKind::Anthropic,
            "m",
        )];

        let events = vec![
            env(
                sid,
                wid,
                1,
                SessionEvent::SessionSnapshot {
                    session: Box::new(base),
                },
            ),
            by(
                "admin1",
                env(sid, wid, 2, SessionEvent::AgentRosterUpdated { agents }),
            ),
            by(
                "admin1",
                env(sid, wid, 3, SessionEvent::WorkspaceHostsUpdated { hosts }),
            ),
            by(
                "admin1",
                env(
                    sid,
                    wid,
                    4,
                    SessionEvent::WorkspaceRuntimesUpdated { runtimes },
                ),
            ),
        ];
        let s = project(&events).expect("session");
        assert_eq!(s.workspace_agents.len(), 2, "legacy agent roster projects");
        assert_eq!(s.workspace_hosts.len(), 1, "legacy host list projects");
        assert_eq!(
            s.workspace_runtimes.len(),
            1,
            "legacy runtime list projects"
        );
    }

    #[test]
    fn forged_agent_upsert_from_a_viewer_is_dropped_owners_is_applied() {
        // The projection gate: `AgentUpserted` is governance/config (Contributor
        // floor). A Viewer's forged one is dropped during the fold; an owner's is
        // applied — mirroring the whole-list `AgentRosterUpdated` behavior.
        let base = owner_and_viewer_base();
        let (sid, wid) = (base.id, base.workspace_id);
        let forged = WorkspaceAgent::new("evil", "ws-claude");
        let events = vec![
            snapshot_env(base, 1),
            by(
                "mallory",
                env(sid, wid, 2, SessionEvent::AgentUpserted { agent: forged }),
            ),
        ];
        assert!(
            project(&events).unwrap().workspace_agents.is_empty(),
            "Viewer's forged upsert dropped"
        );

        let legit_base = owner_and_viewer_base();
        let (sid2, wid2) = (legit_base.id, legit_base.workspace_id);
        let good = WorkspaceAgent::new("reviewer", "ws-claude");
        let legit = vec![
            snapshot_env(legit_base, 1),
            by(
                "owner",
                env(sid2, wid2, 2, SessionEvent::AgentUpserted { agent: good }),
            ),
        ];
        assert_eq!(
            project(&legit).unwrap().workspace_agents.len(),
            1,
            "owner's upsert applied"
        );
    }

    #[test]
    fn projects_workflow_definitions_and_run_upserts() {
        use crate::workflow::{self, WorkflowRunStatus};

        let base = base_session();
        let (sid, wid) = (base.id, base.workspace_id);
        let def = workflow::preset_review_gate();
        let mut run = workflow::new_run(&def, "build it", "u1");
        let run_id = run.id;

        let mut envs = vec![
            snapshot_env(base, 1),
            SessionEventEnvelope::new(
                sid,
                wid,
                2,
                SessionEvent::WorkflowDefinitionsUpdated {
                    definitions: vec![def.clone()],
                },
            ),
            SessionEventEnvelope::new(
                sid,
                wid,
                3,
                SessionEvent::WorkflowRunUpserted {
                    run: Box::new(run.clone()),
                },
            ),
        ];
        // Same run id again with a new status → updated in place, not duplicated.
        run.status = WorkflowRunStatus::Completed;
        envs.push(SessionEventEnvelope::new(
            sid,
            wid,
            4,
            SessionEvent::WorkflowRunUpserted { run: Box::new(run) },
        ));

        // S4: a write without a lease epoch is accepted from the run's creator
        // (here, a run without a creator device: its stamped initiator).
        let unstamped = project(&envs).unwrap();
        assert!(
            unstamped.workflow_runs.is_empty(),
            "an unattributed run write is refused"
        );
        for e in &mut envs[2..] {
            e.actor_stamp = Some(ActorStamp {
                actor: ActorIdentity::new("u1", "U", ActorKind::Human),
                recorded_at: Timestamp::epoch(),
                cfg_frontier: None,
                presence: None,
                runtime_effect: false,
                prev: None,
                sig_alg: Default::default(),
                log_head: None,
            });
        }
        let s = project(&envs).unwrap();
        assert_eq!(s.workflow_definitions.len(), 1);
        assert_eq!(s.workflow_definitions[0].name, "Review gate");
        assert_eq!(s.workflow_runs.len(), 1);
        assert_eq!(s.workflow_runs[0].id, run_id);
        assert_eq!(s.workflow_runs[0].status, WorkflowRunStatus::Completed);

        // Run events ride the reserved Run scope; definitions stay session-scoped.
        assert_eq!(envs[3].scope, EventScope::Run);
        assert_eq!(envs[1].scope, EventScope::Session);
    }

    // ── B2: forged-seed takeover ────────────────────────────────────────────
    //
    // A `SessionSnapshot` is a full-state overwrite, and `lamport` is an
    // attacker-settable envelope field. A malicious keyholder can craft a
    // `lamport: 0` snapshot that sorts before the genuine creation seed and
    // rewrites the roster for every peer. The base is now the earliest
    // *self-consistent creation seed*, so these forgeries lose to the real seed.

    /// A self-consistent creation seed: `creator` is the sole Owner, on the given
    /// session/workspace ids (so several seeds can be placed in one log).
    fn seed_session(creator: &str, sid: Uuid, wid: Uuid) -> ChatSession {
        let mut s = base_session();
        s.id = sid;
        s.workspace_id = wid;
        s.creator_actor_id = creator.into();
        s.members
            .push(member(creator, creator, WorkspaceRole::Owner));
        s
    }

    #[test]
    fn forged_low_lamport_seed_cannot_take_over() {
        let sid = Uuid::new_v4();
        let wid = Uuid::nil();
        // Legit creation seed: Alice founds as herself (sole Owner), lamport 5.
        let alice = seed_session("alice", sid, wid);
        // Forged takeover: Mallory keeps Alice's Owner roster but adds herself as a
        // SECOND Owner and names herself creator, at lamport 0 so it sorts FIRST.
        let mut forged = base_session();
        forged.id = sid;
        forged.workspace_id = wid;
        forged.creator_actor_id = "mallory".into();
        forged
            .members
            .push(member("alice", "alice", WorkspaceRole::Owner));
        forged
            .members
            .push(member("mallory", "mallory", WorkspaceRole::Owner));

        let events = vec![
            by(
                "mallory",
                env(
                    sid,
                    wid,
                    0,
                    SessionEvent::SessionSnapshot {
                        session: Box::new(forged),
                    },
                ),
            ),
            by(
                "alice",
                env(
                    sid,
                    wid,
                    5,
                    SessionEvent::SessionSnapshot {
                        session: Box::new(alice),
                    },
                ),
            ),
        ];
        let s = project(&events).expect("session");
        assert_eq!(
            s.creator_actor_id, "alice",
            "forged seed must not rewrite the creator"
        );
        assert_eq!(
            s.role_of("alice"),
            WorkspaceRole::Owner,
            "legit creator remains Owner"
        );
        assert_ne!(
            s.role_of("mallory"),
            WorkspaceRole::Owner,
            "forged seed did not make Mallory Owner"
        );
        assert!(
            !s.members.iter().any(|m| m.id == "mallory"),
            "Mallory not injected into the roster"
        );
    }

    #[test]
    fn forged_seed_claiming_a_foreign_creator_is_rejected_as_base() {
        let sid = Uuid::new_v4();
        let wid = Uuid::nil();
        let alice = seed_session("alice", sid, wid);
        // Mallory forges a seed that NAMES Alice as creator (to mimic the real
        // seed) but signs it herself, at lamport 0.
        let mut forged = base_session();
        forged.id = sid;
        forged.workspace_id = wid;
        forged.creator_actor_id = "alice".into();
        forged
            .members
            .push(member("mallory", "mallory", WorkspaceRole::Owner));
        let events = vec![
            by(
                "mallory",
                env(
                    sid,
                    wid,
                    0,
                    SessionEvent::SessionSnapshot {
                        session: Box::new(forged),
                    },
                ),
            ),
            by(
                "alice",
                env(
                    sid,
                    wid,
                    5,
                    SessionEvent::SessionSnapshot {
                        session: Box::new(alice),
                    },
                ),
            ),
        ];
        let s = project(&events).expect("session");
        assert_eq!(
            s.role_of("alice"),
            WorkspaceRole::Owner,
            "author≠creator seed rejected → Alice wins"
        );
        assert_ne!(s.role_of("mallory"), WorkspaceRole::Owner);
    }

    #[test]
    fn legit_single_creator_seed_projects() {
        // The self-consistency invariant holds for a genuine `create_chat` seed.
        let sid = Uuid::new_v4();
        let wid = Uuid::nil();
        let alice = seed_session("alice", sid, wid);
        let events = vec![by(
            "alice",
            env(
                sid,
                wid,
                1,
                SessionEvent::SessionSnapshot {
                    session: Box::new(alice),
                },
            ),
        )];
        let s = project(&events).expect("session");
        assert_eq!(s.role_of("alice"), WorkspaceRole::Owner);
        assert_eq!(s.creator_actor_id, "alice");
    }

    #[test]
    fn legit_compaction_snapshot_still_projects_as_a_joiner_tail() {
        // A compaction checkpoint authored by an Admin (not the creator), with a
        // multi-member roster where the original creator is still Owner — what a
        // joiner is handed as its earliest event. Not a self-consistent creation
        // seed, so it becomes base via the fallback and MUST still project.
        let sid = Uuid::new_v4();
        let wid = Uuid::nil();
        let mut compacted = base_session();
        compacted.id = sid;
        compacted.workspace_id = wid;
        compacted.creator_actor_id = "alice".into();
        compacted
            .members
            .push(member("alice", "alice", WorkspaceRole::Owner));
        compacted
            .members
            .push(member("bob", "bob", WorkspaceRole::Admin));
        let events = vec![by(
            "bob",
            env(
                sid,
                wid,
                9,
                SessionEvent::SessionSnapshot {
                    session: Box::new(compacted),
                },
            ),
        )];
        let s = project(&events).expect("compaction snapshot must still project");
        assert_eq!(s.role_of("alice"), WorkspaceRole::Owner);
        assert_eq!(s.role_of("bob"), WorkspaceRole::Admin);
    }

    #[test]
    fn full_history_prefers_creation_seed_over_later_compaction() {
        // Creation seed + a later compaction snapshot: the self-consistent seed is
        // the base; the compaction snapshot folds inert; the roster is preserved.
        let sid = Uuid::new_v4();
        let wid = Uuid::nil();
        let alice = seed_session("alice", sid, wid);
        let bob = member("bob", "bob", WorkspaceRole::Admin);
        let mut compacted = seed_session("alice", sid, wid);
        compacted.members.push(bob.clone());
        let events = vec![
            by(
                "alice",
                env(
                    sid,
                    wid,
                    1,
                    SessionEvent::SessionSnapshot {
                        session: Box::new(alice),
                    },
                ),
            ),
            by(
                "alice",
                env(
                    sid,
                    wid,
                    2,
                    SessionEvent::MemberAdded {
                        invite: None,
                        proof: None,
                        member: bob,
                    },
                ),
            ),
            by(
                "bob",
                env(
                    sid,
                    wid,
                    3,
                    SessionEvent::SessionSnapshot {
                        session: Box::new(compacted),
                    },
                ),
            ),
        ];
        let s = project(&events).expect("session");
        assert_eq!(s.creator_actor_id, "alice");
        assert_eq!(s.role_of("alice"), WorkspaceRole::Owner);
        assert_eq!(
            s.role_of("bob"),
            WorkspaceRole::Admin,
            "bob added by alice survives"
        );
    }

    #[test]
    fn seed_selection_converges_across_permutations() {
        // The seed-trust check is a deterministic function of each envelope, so the
        // forged-seed defense is order-independent — every delivery order agrees.
        let sid = Uuid::new_v4();
        let wid = Uuid::nil();
        let alice = seed_session("alice", sid, wid);
        let mut forged = base_session();
        forged.id = sid;
        forged.workspace_id = wid;
        forged.creator_actor_id = "mallory".into();
        forged
            .members
            .push(member("alice", "alice", WorkspaceRole::Owner));
        forged
            .members
            .push(member("mallory", "mallory", WorkspaceRole::Owner));
        let msg = ChatMessage::new(MessageRole::User, "alice", "hi");
        let events = vec![
            by(
                "mallory",
                env(
                    sid,
                    wid,
                    0,
                    SessionEvent::SessionSnapshot {
                        session: Box::new(forged),
                    },
                ),
            ),
            by(
                "alice",
                env(
                    sid,
                    wid,
                    5,
                    SessionEvent::SessionSnapshot {
                        session: Box::new(alice),
                    },
                ),
            ),
            env(sid, wid, 6, SessionEvent::MessageAppended { message: msg }),
        ];
        let expected = project(&events).expect("session");
        assert_eq!(expected.role_of("alice"), WorkspaceRole::Owner);
        assert_ne!(expected.role_of("mallory"), WorkspaceRole::Owner);
        for seed in 0..500u64 {
            let permuted = shuffled(events.clone(), seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
            assert_eq!(
                project(&permuted).expect("session"),
                expected,
                "divergence at seed {seed}"
            );
        }
    }

    // ── B2 residual closed: the out-of-band founder pin ─────────────────────
    //
    // A keyholder can mint a *fully self-consistent* seed AS THEMSELVES (sole
    // Owner, creator = self, lamport 0), which passes `is_self_consistent_seed`
    // and would otherwise displace the real founding seed as base once synced.
    // `project_with_founder` closes it by pinning the true founder out of band
    // (the invite's identity) and accepting only that founder's seed as base.

    #[test]
    fn founder_pin_defeats_self_consistent_forged_seed() {
        let sid = Uuid::new_v4();
        let wid = Uuid::nil();
        // Alice's genuine founding seed, lamport 5.
        let alice = seed_session("alice", sid, wid);
        // Mallory mints a FULLY self-consistent seed as herself (sole Owner,
        // creator = mallory) at lamport 0 so it sorts first — the residual the
        // in-band self-consistency check alone cannot catch.
        let mallory = seed_session("mallory", sid, wid);
        let events = vec![
            by(
                "mallory",
                env(
                    sid,
                    wid,
                    0,
                    SessionEvent::SessionSnapshot {
                        session: Box::new(mallory),
                    },
                ),
            ),
            by(
                "alice",
                env(
                    sid,
                    wid,
                    5,
                    SessionEvent::SessionSnapshot {
                        session: Box::new(alice),
                    },
                ),
            ),
        ];

        // Pinned to Alice (from the invite): her seed is the base despite the
        // lower-lamport forgery; Alice stays Owner, Mallory is not injected.
        let s = project_with_founder(&events, Some("alice")).expect("session");
        assert_eq!(
            s.creator_actor_id, "alice",
            "founder's seed wins over lower-lamport forgery"
        );
        assert_eq!(
            s.role_of("alice"),
            WorkspaceRole::Owner,
            "founder stays Owner"
        );
        assert_ne!(
            s.role_of("mallory"),
            WorkspaceRole::Owner,
            "forger did not become Owner"
        );
        assert!(
            !s.members.iter().any(|m| m.id == "mallory"),
            "Mallory not injected into the roster"
        );

        // Documented residual: with NO pin, the earliest self-consistent seed still
        // wins — here Mallory's lamport-0 forgery — which is exactly why the pin
        // exists (the pre-existing B2 partial behavior).
        let unpinned = project(&events).expect("session");
        assert_eq!(
            unpinned.creator_actor_id, "mallory",
            "no pin ⇒ earliest self-consistent seed wins"
        );
    }

    #[test]
    fn founder_pinned_creation_and_compaction_still_project() {
        // Legitimate creation (founder == creator) + a later compaction snapshot
        // must still project under the pin.
        let sid = Uuid::new_v4();
        let wid = Uuid::nil();
        let alice = seed_session("alice", sid, wid);
        let bob = member("bob", "bob", WorkspaceRole::Admin);
        let mut compacted = seed_session("alice", sid, wid);
        compacted.members.push(bob.clone());
        let events = vec![
            by(
                "alice",
                env(
                    sid,
                    wid,
                    1,
                    SessionEvent::SessionSnapshot {
                        session: Box::new(alice),
                    },
                ),
            ),
            by(
                "alice",
                env(
                    sid,
                    wid,
                    2,
                    SessionEvent::MemberAdded {
                        invite: None,
                        proof: None,
                        member: bob,
                    },
                ),
            ),
            by(
                "bob",
                env(
                    sid,
                    wid,
                    3,
                    SessionEvent::SessionSnapshot {
                        session: Box::new(compacted),
                    },
                ),
            ),
        ];
        let s = project_with_founder(&events, Some("alice")).expect("session");
        assert_eq!(s.creator_actor_id, "alice");
        assert_eq!(s.role_of("alice"), WorkspaceRole::Owner);
        assert_eq!(
            s.role_of("bob"),
            WorkspaceRole::Admin,
            "bob added by the founder survives"
        );
    }

    #[test]
    fn founder_pin_does_not_break_a_nonfounder_created_chat() {
        // A member (not the founder) legitimately creates a chat: its seed names
        // bob as sole-Owner creator. With the workspace founder pinned to alice,
        // there is no alice-seed for THIS chat, so projection deterministically
        // falls back to bob's own self-consistent seed — the pin must not blank out
        // a member-created chat.
        let sid = Uuid::new_v4();
        let wid = Uuid::nil();
        let bob = seed_session("bob", sid, wid);
        let events = vec![by(
            "bob",
            env(
                sid,
                wid,
                1,
                SessionEvent::SessionSnapshot {
                    session: Box::new(bob),
                },
            ),
        )];
        let s =
            project_with_founder(&events, Some("alice")).expect("member-created chat must project");
        assert_eq!(s.creator_actor_id, "bob");
        assert_eq!(s.role_of("bob"), WorkspaceRole::Owner);
    }

    #[test]
    fn founder_pinned_base_selection_converges_across_permutations() {
        // The founder-pinned base choice is a deterministic function of the event
        // set + the fixed founder string, so it is order-independent.
        let sid = Uuid::new_v4();
        let wid = Uuid::nil();
        let alice = seed_session("alice", sid, wid);
        let mallory = seed_session("mallory", sid, wid);
        let msg = ChatMessage::new(MessageRole::User, "alice", "hi");
        let events = vec![
            by(
                "mallory",
                env(
                    sid,
                    wid,
                    0,
                    SessionEvent::SessionSnapshot {
                        session: Box::new(mallory),
                    },
                ),
            ),
            by(
                "alice",
                env(
                    sid,
                    wid,
                    5,
                    SessionEvent::SessionSnapshot {
                        session: Box::new(alice),
                    },
                ),
            ),
            env(sid, wid, 6, SessionEvent::MessageAppended { message: msg }),
        ];
        let expected = project_with_founder(&events, Some("alice")).expect("session");
        assert_eq!(expected.creator_actor_id, "alice");
        assert_ne!(expected.role_of("mallory"), WorkspaceRole::Owner);
        for seed in 0..500u64 {
            let permuted = shuffled(events.clone(), seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
            assert_eq!(
                project_with_founder(&permuted, Some("alice")).expect("session"),
                expected,
                "divergence at seed {seed}"
            );
        }
    }
}
