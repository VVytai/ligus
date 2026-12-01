// Dev-only: a mock that answers back, for the recorded walkthroughs in the
// docs (docs-site/tools/record). With `&walk=1` the open chat replies to
// what you send (streamed, with a tool call), its agent asks a question on
// a card mid-turn and finishes once you answer, a vote on a proposal counts
// and Implement settles it, and Guarded mode switches on. Demo data only.
// Never imported by the production build.
import { emit } from "./event";
import * as fx from "./fixtures";

type Args = Record<string, unknown> | undefined;

const params = new URLSearchParams(window.location.search);
export const walkthrough = params.get("walk") === "1";

type Msg = ReturnType<typeof message>;
const extra: Record<string, Msg[]> = {};
const votes: Record<string, boolean> = {};
const implemented = new Set<string>();
let askState: "hidden" | "open" | { optionIndex: number | null; text: string | null } = "hidden";
let askTurn = "";
let guarded: { enabled: boolean; reason: string } | null = null;
let n = 0;
type Stage = { nodeId: string; name: string; kind: string; status: string; messageId: null; proposalId: string | null; outputExcerpt: string; attempts: number; error: string };
type Run = { id: string; definitionId: string; definitionName: string; input: string; status: string; startedAt: string; driverAlive: boolean; nodes: Stage[]; lease: null };
const runs: Run[] = [];
// Code-match approvals (dev/mock/approvals.ts): the computer confirms a
// moment after you say the codes match.
const matchedAt: Record<string, number> = {};
const ended = new Set<string>();

function message(id: string, role: string, author: string, body: string, more: Record<string, unknown> = {}) {
  return {
    id,
    role,
    author,
    body,
    isStreaming: false,
    createdAt: new Date().toISOString(),
    reactions: [],
    toolCalls: [],
    toolResults: [],
    authorAvatarUrl: null,
    authorColorHex: null,
    responderName: null,
    runtimeId: null,
    runtimeLabel: null,
    ...more,
  };
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function stream(sid: string, mid: string, text: string) {
  const words = text.split(/(?<= )/);
  for (let i = 0; i < words.length; i += 2) {
    await emit("chat://stream", { sessionId: sid, messageId: mid, phase: "delta", text: words.slice(i, i + 2).join("") });
    await sleep(90);
  }
}

const FIRST =
  "Done: the scheduler now skips any day below **15 °C**, and the test for it passes.\n\n" +
  "One thing before I file it for review: ";
const SECOND = "Thanks. I'll apply the floor to swarm checks as well, and it's in **Review** as *Cold-day floor for inspections*.";

async function reply(sid: string) {
  const mid = `walk-a${++n}`;
  await sleep(700);
  const act = (kind: string, id: string, name: string, inputJson: string, content = "") =>
    emit("chat://activity", { sessionId: sid, messageId: mid, kind, id, name, inputJson, content, isError: false });
  await act("thinking", "", "", "");
  await sleep(600);
  await act("tool", "w-t1", "read_file", '{"path":"src/scheduler.rs"}');
  await sleep(700);
  await act("result", "w-t1", "", "", "pub fn next_inspection(last: NaiveDate, forecast: &[Day]) -> NaiveDate");
  await sleep(500);
  await act("tool", "w-t2", "run_command", '{"cmd":"cargo test -p apiary cold_floor"}');
  await sleep(800);
  await act("result", "w-t2", "", "", "test result: ok. 5 passed; 0 failed");
  await sleep(400);
  // The agent asks as it writes (the card shows on the next poll); the turn
  // then waits for the answer (see answer_ask).
  askTurn = mid;
  askState = "open";
  await stream(sid, mid, FIRST);
}

async function finish(sid: string, answer: string) {
  await sleep(900);
  await stream(sid, askTurn, `\n\n${SECOND}`);
  (extra[sid] ??= []).push(
    message(askTurn, "assistant", "ligus", `${FIRST}should the floor cover swarm checks too?\n\n${SECOND}`, {
      runtimeId: "rt-claude",
      runtimeLabel: "opus",
      toolCalls: [
        { id: "w-t1", name: "read_file", inputJson: '{"path":"src/scheduler.rs"}', serverId: null },
        { id: "w-t2", name: "run_command", inputJson: '{"cmd":"cargo test -p apiary cold_floor"}', serverId: null },
      ],
      toolResults: [
        { callId: "w-t1", content: "pub fn next_inspection(last: NaiveDate, forecast: &[Day]) -> NaiveDate", isError: false },
        { callId: "w-t2", content: "test result: ok. 5 passed; 0 failed", isError: false },
      ],
    }),
  );
  void answer;
  await emit("chat://stream", { sessionId: sid, messageId: askTurn, phase: "completed", text: "" });
}

function ask() {
  const q = fx.demoAsks.find((a) => a.demo === "question")!;
  const base = {
    ...q,
    askId: "walk-ask",
    turnId: askTurn,
    agentName: "ligus",
    question: "Should the cold-day floor apply to swarm checks too, or only to routine inspections?",
    atMs: Date.now(),
  };
  if (askState === "open") return base;
  const a = askState as { optionIndex: number | null; text: string | null };
  return {
    ...base,
    open: false,
    live: false,
    answer: a.optionIndex != null ? q.options[a.optionIndex] : a.text,
    answeredBy: [{ memberId: "a-zaz", name: "Zaz", deviceId: "d1", atMs: Date.now() }],
  };
}

type Proposal = { id: string; status: string; approvals: { actorId: string; displayName: string; role: string; approved: boolean }[]; qualifyingApprovals: number; requiredApprovals: number; quorumMet: boolean };
function proposal<T extends Proposal>(p: T): T {
  let out = p;
  if (p.id in votes) {
    const approvals = [...p.approvals.filter((a) => a.actorId !== "a-zaz"), { actorId: "a-zaz", displayName: "Zaz", role: "owner", approved: votes[p.id] }];
    const yes = approvals.filter((a) => a.approved).length;
    const met = yes >= p.requiredApprovals;
    out = { ...p, approvals, qualifyingApprovals: yes, quorumMet: met, status: votes[p.id] ? (met ? "approved" : p.status) : "rejected" };
  }
  if (implemented.has(p.id)) out = { ...out, status: "applied" };
  return out;
}

// A run of "Ship a change": its two agent stages finish one by one, then
// the sign-off gate waits for you (Approve is a vote on the gate's proposal).
async function drive(sid: string, run: Run) {
  const set = async (i: number, status: string, out = "") => {
    run.nodes[i] = { ...run.nodes[i], status, outputExcerpt: out, attempts: Math.max(1, run.nodes[i].attempts) };
    await emit("workflow://run", { sessionId: sid, runId: run.id });
  };
  await sleep(600);
  await set(0, "running");
  await sleep(2200);
  await set(0, "succeeded", "Patched src/scheduler.rs; 5 tests pass");
  await set(1, "running");
  await sleep(2200);
  await set(1, "succeeded", "Looks right; one nit fixed");
  run.status = "awaitingGate";
  run.nodes[2] = { ...run.nodes[2], proposalId: `gate-${run.id}` };
  await set(2, "awaitingApproval");
}

/// Applied after the rest of the mock: what this session changed.
export function walkthroughExtras(cmd: string, args: Args, base: unknown): unknown {
  const sid = String(args?.sessionId ?? "");
  switch (cmd) {
    case "send_message": {
      (extra[sid] ??= []).push(message(`walk-u${++n}`, "user", "Zaz", String(args?.body ?? "")));
      void reply(sid);
      return null;
    }
    case "get_chat": {
      const chat = base as { messages: Msg[] } | null;
      return chat && extra[sid] ? { ...chat, messages: [...chat.messages, ...extra[sid]] } : chat;
    }
    case "list_asks":
      return askState === "hidden" || sid !== "chat-1" ? base : [...((base as unknown[]) ?? []), ask()];
    case "answer_ask": {
      if (args?.askId !== "walk-ask" || askState !== "open") return base;
      const optionIndex = (args?.optionIndex as number | null) ?? null;
      askState = { optionIndex, text: (args?.text as string | null) ?? null };
      void finish(sid, String(optionIndex));
      return null;
    }
    case "approval_codes_match":
      matchedAt[String(args?.rid ?? "")] = Date.now();
      return base;
    case "approval_end":
      ended.add(String(args?.rid ?? ""));
      return base;
    case "approval_session":
    case "list_approvals": {
      const done = (rid: string) => matchedAt[rid] && Date.now() - matchedAt[rid] > 2500;
      if (cmd === "approval_session") {
        const s = base as { rid: string; phase: string } | null;
        return s && s.phase === "confirming" && done(s.rid) ? { ...s, phase: "approved" } : s;
      }
      const l = base as { requests: { rid: string; phase: string | null }[] };
      return { ...l, requests: l.requests.filter((r) => !ended.has(r.rid)).map((r) => (r.phase === "confirming" && done(r.rid) ? { ...r, phase: "approved" } : r)) };
    }
    case "start_workflow_run": {
      const wf = fx.workflows.find((w) => w.id === args?.workflowId) ?? fx.workflows[0];
      const run: Run = {
        id: `walk-run-${++n}`,
        definitionId: wf.id,
        definitionName: wf.name,
        input: String(args?.input ?? ""),
        status: "running",
        startedAt: new Date().toISOString(),
        driverAlive: true,
        nodes: wf.nodes.map((x) => ({ nodeId: x.id, name: x.name, kind: x.kind, status: "pending", messageId: null, proposalId: null, outputExcerpt: "", attempts: 0, error: "" })),
        lease: null,
      };
      runs.unshift(run);
      void drive(sid, run);
      return run.id;
    }
    case "list_workflow_runs":
      return structuredClone(runs);
    case "vote_proposal": {
      const id = String(args?.proposalId ?? "");
      const gated = runs.find((r) => r.nodes.some((x) => x.proposalId === id));
      if (gated) {
        const i = gated.nodes.findIndex((x) => x.proposalId === id);
        gated.nodes[i] = { ...gated.nodes[i], status: args?.approved ? "succeeded" : "rejected", attempts: 1 };
        gated.status = args?.approved ? "succeeded" : "failed";
        return null;
      }
      votes[id] = Boolean(args?.approved);
      const p = fx.proposals.find((x) => x.id === id);
      return p ? proposal(p as unknown as Proposal) : base;
    }
    case "implement_proposal":
      implemented.add(String(args?.proposalId ?? ""));
      return null;
    case "list_proposals":
      return Array.isArray(base) ? base.map((p) => proposal(p)) : base;
    case "set_dearth_mode":
      guarded = { enabled: Boolean(args?.enabled), reason: String(args?.reason ?? "") };
      return null;
    case "get_dearth_state":
      return guarded === null ? base : { ...fx.dearth(guarded.enabled), reason: guarded.reason, pending: [] };
    default:
      return base;
  }
}
