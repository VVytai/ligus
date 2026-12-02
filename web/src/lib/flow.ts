// Teamwork plumbing: hand-offs, the review backlog, unassigned work, working
// notes on files, review rules by path and the experimental automatic
// assignment. Typed wrappers around the `flow_*` Tauri commands
// (app/src/flow.rs; the wire names stay). The shapes mirror the serde
// (camelCase) structs in ligus_core::flow.
import { invoke } from "@tauri-apps/api/core";
import { shownWorkspace } from "@/lib/shownWorkspace";

export interface HandoffQuality {
  testsPassed?: boolean;
  proposalId?: string;
  proposalStatus?: string;
  turns: number;
  costUsd: number;
  error: boolean;
}

export interface ContextParcel {
  keyFiles?: string[];
  decisions?: string[];
  ruledOut?: string[];
  notes?: string;
}

export interface HandoffCard {
  id: string;
  from: string;
  to: string;
  fromName: string;
  toName: string;
  messageId?: string;
  /// The receiver's answer, once it has replied (derived on read).
  replyMessageId?: string;
  task: string;
  taskClass: string;
  branch?: string;
  files?: string[];
  quality: HandoffQuality;
  via: string;
  parcel?: ContextParcel;
  atMs: number;
}

/// "shadow" is an old stored value; the app reads it as "off".
export type RouteMode = "off" | "shadow" | "live";
export type StopUpstream = "off" | "on" | "ab";

/// This device's choices. `handoffCards`, `offerIdleHost` and `reuseWorktrees`
/// are kept for the stored shape but no longer shown: hand-offs are always
/// recorded, idle takeover is gone and worktree reuse is always on.
export interface FlowSettings {
  handoffCards: boolean;
  routeMode: RouteMode;
  epsilonMin: number;
  epsilonMax: number;
  halfLifeDays: number;
  cooldownMinutes: number;
  stopUpstream: StopUpstream;
  queueLimit: number;
  longWaitMinutes: number;
  recruitApprovers: boolean;
  offerIdleHost: boolean;
  marksInContext: boolean;
  boardAutoPickup: boolean;
  reuseWorktrees: boolean;
}

export const getFlowSettings = () => invoke<FlowSettings>("flow_get_settings");
export const setFlowSettings = (settings: FlowSettings) => invoke<FlowSettings>("flow_set_settings", { settings });

export const listHandoffs = (sessionId: string) => invoke<HandoffCard[]>("flow_handoffs", { sessionId });

/// Index cards by the message that handed the work on, for the transcript.
export function handoffsByMessage(cards: HandoffCard[]): Map<string, HandoffCard[]> {
  const out = new Map<string, HandoffCard[]>();
  for (const c of cards) {
    if (!c.messageId) continue;
    const list = out.get(c.messageId) ?? [];
    list.push(c);
    out.set(c.messageId, list);
  }
  return out;
}

/// One-line "how good" summary of a card's measured quality.
export function qualityLine(q: HandoffQuality): string {
  const parts: string[] = [];
  if (q.testsPassed === true) parts.push("tests passed");
  if (q.testsPassed === false) parts.push("tests failing");
  if (q.proposalStatus) parts.push(`proposal ${q.proposalStatus}`);
  if (q.error) parts.push("previous turn errored");
  if (q.turns > 0) parts.push(`${q.turns} turn${q.turns === 1 ? "" : "s"} so far`);
  return parts.join(" · ");
}

export type RouteReason = "sampled" | "explore" | "threadMemory" | "fileMemory" | "only" | "fallback";

export interface ScoreRow {
  agent: string;
  agentName: string;
  taskClass: string;
  score: number;
  recent: number;
  weight: number;
  outcomes: number;
  successes: number;
  turnsPerSuccess: number | null;
}

export interface DecisionRow {
  atMs: number;
  sessionId: string;
  taskClass: string;
  mode: RouteMode;
  chosen: string;
  wouldPick: string;
  preferred: string;
  explore: boolean;
  reason: RouteReason;
  epsilon: number;
}

export interface ArmRow {
  arm: string;
  turns: number;
  proposals: number;
  accepted: number;
  judged: number;
  acceptanceRate: number | null;
  turnsPerAccepted: number | null;
  costUsd: number;
  costPerAccepted: number | null;
  localShare: number;
}

export interface RoutingReport {
  mode: RouteMode;
  sinceMs: number;
  decisions: number;
  offPrimaryShare: number;
  scores: ScoreRow[];
  arms: ArmRow[];
  recent: DecisionRow[];
  stops: StopRow[];
  exploration: ExplorationRow;
}

export interface ExplorationRow {
  explored: number;
  share: number;
  meanEpsilon: number;
  exploredWins: number;
  exploredJudged: number;
  incumbentRate: number | null;
}

export interface StopRow {
  route: string;
  name: string;
  reason: string;
  untilMs: number;
  failures: number;
}

export const clearRouteStop = (route: string) => invoke<void>("flow_clear_route_stop", { route });

export function minutesLeft(untilMs: number, now = Date.now()): number {
  return Math.max(0, Math.ceil((untilMs - now) / 60_000));
}

/// Replies the experimental automatic assignment picked (empty when it was
/// never on). Older apps don't have the command: treat that as none.
export interface RoutedReply {
  messageId: string;
  triggerId: string;
  agentId: string;
  agentName: string;
}
export const routedReplies = (sessionId: string) =>
  invoke<RoutedReply[]>("flow_routed_replies", { sessionId }).catch(() => [] as RoutedReply[]);

export const routingReport = (days?: number) => invoke<RoutingReport>("flow_routing_report", { days: days ?? null });

export const pct = (x: number | null | undefined) => (x == null ? "—" : `${Math.round(x * 100)}%`);

export const REASON_LABEL: Record<RouteReason, string> = {
  sampled: "best record for this kind of work",
  explore: "giving another agent a try",
  threadMemory: "kept the thread",
  fileMemory: "knows the file",
  only: "only choice",
  fallback: "all paused, so the primary",
};

export interface GateQueue {
  open: number;
  oldestWaitMs: number;
  medianWaitMs: number;
  trembleShare: number;
  openedLastHour: number;
  decidedLastHour: number;
  overLimit: boolean;
}

export interface EdgeStats {
  edge: "gate" | "stage" | "handoff";
  samples: number;
  medianWaitMs: number;
  trembleShare: number;
}

export interface RecruitNotice {
  id: string;
  action: "approvers" | "idle_host" | "stop_upstream" | string;
  queueLen: number;
  oldestWaitMs: number;
  memberIds?: string[];
  toHost?: string;
  fromHost?: string;
  reference?: string;
  atMs: number;
}

export interface QueueReport {
  gate: GateQueue;
  edges: EdgeStats[];
  alert: string | null;
  queueLimit: number;
  stopUpstream: StopUpstream;
  recruits: RecruitNotice[];
}

export const queueReport = () => invoke<QueueReport>("flow_queue_report");

export function duration(ms: number): string {
  const m = Math.round(ms / 60_000);
  if (m < 60) return `${m} min`;
  const h = Math.round(m / 60);
  return h < 48 ? `${h} h` : `${Math.round(h / 24)} d`;
}

export const RECRUIT_LABEL: Record<string, string> = {
  approvers: "asked more reviewers",
  idle_host: "another device ran a queued stage",
  stop_upstream: "asked agents to finish open work first",
};

/// The one line at the top of Review when changes back up (over the queue
/// limit), or null.
export function backlogLine(r: QueueReport): string | null {
  const g = r?.gate;
  if (!g?.overLimit || !g.open) return null;
  return `${g.open} wait for review · oldest ${duration(g.oldestWaitMs)}`;
}

/// Ask members who could approve and haven't voted to take a look, now.
/// Resolves to how many were asked (0: nobody eligible, or asked within the
/// hour).
export const askReviewers = () => invoke<number>("flow_ask_reviewers");

export type MarkKind = "claim" | "underConstruction" | "needsReview";

export interface MarkRow {
  id: string;
  kind: MarkKind;
  path?: string;
  lines?: [number, number];
  taskId?: string;
  note: string;
  agent: string;
  by: string;
  sessionId?: string;
  atMs: number;
  expiresMs?: number;
  chatTitle: string;
}

export const listMarks = () => invoke<MarkRow[]>("flow_marks");
export const addMark = (kind: "claim" | "lock" | "review", path: string, note: string, sessionId?: string) =>
  invoke<void>("flow_add_mark", { kind, path, note, sessionId: sessionId ?? null });
export const clearMark = (markId: string) => invoke<void>("flow_clear_mark", { markId });

/// Working notes: what people and agents leave on files. Wire kinds stay
/// (claim, underConstruction/lock, needsReview/review); the words are plain.
export const MARK_LABEL: Record<MarkKind, string> = {
  claim: "Working on",
  underConstruction: "Don't touch",
  needsReview: "Please review",
};

/// The notes that apply to a file: on the file itself, or on a folder it's in.
export function notesForPath(marks: MarkRow[], path: string): MarkRow[] {
  const p = path.replace(/^\.\//, "");
  return (Array.isArray(marks) ? marks : []).filter((m) => {
    if (!m.path) return false;
    const q = m.path.replace(/^\.\//, "").replace(/\/+$/, "");
    return p === q || p.startsWith(`${q}/`);
  });
}

/// One line for a note: "Working on · by @builder · 40 min left — note".
export function noteLine(m: MarkRow, now = Date.now()): string {
  const parts = [MARK_LABEL[m.kind], `by ${m.by}`];
  if (m.expiresMs != null) parts.push(`${minutesLeft(m.expiresMs, now)} min left`);
  return parts.join(" · ") + (m.note ? ` — ${m.note}` : "");
}

export type ZoneKind = "core" | "lowBar";
export type Role = "owner" | "admin" | "contributor" | "viewer";

export interface PathZone {
  id: string;
  pattern: string;
  kind: ZoneKind;
  approvalFloor?: Role;
  requiredApprovals?: number;
  note: string;
  atMs: number;
}

export const listZones = () => invoke<PathZone[]>("flow_zones");
export const setZone = (z: { pattern: string; kind: ZoneKind; approvalFloor?: Role; requiredApprovals?: number; note: string }) =>
  invoke<void>("flow_set_zone", {
    workspaceId: shownWorkspace(),
    pattern: z.pattern,
    kind: z.kind,
    approvalFloor: z.approvalFloor ?? null,
    requiredApprovals: z.requiredApprovals ?? null,
    note: z.note,
  });
export const removeZone = (zoneId: string) => invoke<void>("flow_remove_zone", { workspaceId: shownWorkspace(), zoneId });

export type Career = "probation" | "proposer" | "reviewer";

export interface AgentFlowProfile {
  agentId: string;
  career?: Career;
  thresholdBias: number;
  boardOptOut: boolean;
  atMs: number;
}

export interface RosterRow {
  agentId: string | null;
  name: string;
  runtimeId: string;
  career: Career;
  why: string;
  judged: number;
  approved: number;
  profile: AgentFlowProfile | null;
}

export interface Diversity {
  agents: number;
  runtimes: number;
  providers: number;
  monoculture: boolean;
  advice: string;
}

export interface RosterReport {
  agents: RosterRow[];
  diversity: Diversity;
}

export const rosterReport = () => invoke<RosterReport>("flow_roster");
export const setAgentProfile = (agentId: string, career: Career | null, thresholdBias: number, boardOptOut: boolean) =>
  invoke<void>("flow_set_agent_profile", { agentId, career, thresholdBias, boardOptOut });

export const CAREER_LABEL: Record<Career, string> = {
  probation: "New: low-risk work only",
  proposer: "Any work",
  reviewer: "Reviewing first",
};

export type BoardItemKind = "failingTests" | "unreviewedProposal" | "failedStage" | "needsReview";

export interface BoardRow {
  id: string;
  kind: BoardItemKind;
  title: string;
  sessionId: string;
  proposalId?: string;
  files?: string[];
  sinceMs: number;
  stimulus: number;
  claimedBy?: string;
  chatTitle: string;
  suggested: string | null;
  suggestedName: string | null;
  nearestThreshold: number | null;
}

export const listBoard = () => invoke<BoardRow[]>("flow_board");
export const pickupItem = (itemId: string, agent?: string) => invoke<void>("flow_pickup", { itemId, agent: agent ?? null });

export const BOARD_KIND_LABEL: Record<BoardItemKind, string> = {
  failingTests: "Failing tests",
  unreviewedProposal: "Waiting for review",
  failedStage: "Failed stage",
  needsReview: "Please review",
};

/// Unassigned work as Review shows it: only what isn't already listed
/// elsewhere (proposals are in Review, failed stages in Workflows).
export const unassigned = (rows: BoardRow[]) => (Array.isArray(rows) ? rows : []).filter((r) => r.kind === "failingTests" || r.kind === "needsReview");

export interface HomeBeacon {
  relayUrl: string;
  baseBranch: string;
  coordinatorHostId: string;
  note: string;
  updatedBy: string;
  atMs: number;
}

export interface HomeReport {
  beacon: HomeBeacon | null;
  localRelayUrl: string;
  localBaseBranch: string;
  localHostId: string;
  coordinatorLabel: string;
  coordinatorOnline: boolean | null;
  mismatches: string[];
}

export const homeReport = () => invoke<HomeReport>("flow_home");
export const publishBeacon = (note: string, coordinator: boolean) => invoke<void>("flow_publish_beacon", { note, coordinator });
