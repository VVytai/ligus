import { describe, it, expect, vi } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { RoutingReportView } from "./RoutingReport";
import { ExperimentalSection } from "@/components/settings/ExperimentalSection";
import { ReviewBackupSection } from "@/components/settings/ReviewSection";
import type { FlowSettings, RoutingReport } from "@/lib/flow";

const settings: FlowSettings = {
  handoffCards: true,
  routeMode: "shadow",
  epsilonMin: 0.05,
  epsilonMax: 0.3,
  halfLifeDays: 14,
  cooldownMinutes: 15,
  stopUpstream: "on",
  queueLimit: 5,
  longWaitMinutes: 120,
  recruitApprovers: false,
  offerIdleHost: false,
  marksInContext: true,
  boardAutoPickup: false,
  reuseWorktrees: true,
};

const saved: FlowSettings[] = [];
vi.mock("@tauri-apps/api/core", () => ({
  invoke: vi.fn(async (cmd: string, args?: { settings?: FlowSettings }) => {
    if (cmd === "flow_get_settings") return saved.at(-1) ?? settings;
    if (cmd === "flow_routing_report") return report;
    if (cmd === "flow_roster") return { agents: [], diversity: { agents: 0, runtimes: 0, providers: 0, monoculture: false, advice: "" } };
    if (cmd === "flow_set_settings") {
      saved.push(args!.settings!);
      return args!.settings;
    }
    return [];
  }),
}));

vi.mock("@tauri-apps/api/event", () => ({ listen: vi.fn(async () => () => {}) }));

const report: RoutingReport = {
  mode: "shadow",
  sinceMs: 0,
  decisions: 4,
  offPrimaryShare: 0.5,
  scores: [
    { agent: "a", agentName: "coder", taskClass: "refactor", score: 0.82, recent: 0.6, weight: 5, outcomes: 6, successes: 5, turnsPerSuccess: 1.5 },
  ],
  arms: [{ arm: "claude-code", turns: 10, proposals: 4, accepted: 3, judged: 4, acceptanceRate: 0.75, turnsPerAccepted: 3.33, costUsd: 0, costPerAccepted: null, localShare: 0.2 }],
  recent: [
    { atMs: 1, sessionId: "s", taskClass: "refactor", mode: "shadow", chosen: "Ligus (primary)", wouldPick: "coder", preferred: "coder", explore: false, reason: "sampled", epsilon: 0.06 },
  ],
  stops: [],
  exploration: { explored: 2, share: 0.12, meanEpsilon: 0.08, exploredWins: 2, exploredJudged: 3, incumbentRate: 0.5 },
};

describe("assignment report", () => {
  it("speaks plainly: picks, records, trying other agents", () => {
    render(<RoutingReportView report={{ ...report, mode: "live", recent: [{ ...report.recent[0], mode: "live" }] }} />);
    expect(screen.queryByText(/shadow|\barm\b|score/i)).not.toBeInTheDocument();
    expect(screen.getByText("Not the primary")).toBeInTheDocument();
    expect(screen.getByText("50%")).toBeInTheDocument();
    expect(screen.getByText("82%")).toBeInTheDocument();
    expect(screen.getByText("falling")).toBeInTheDocument();
    expect(screen.getByText("75%")).toBeInTheDocument();
    expect(screen.getByText(/picked/)).toBeInTheDocument();
    expect(screen.getByText(/12% of picks went to an agent other than the best known one/)).toBeInTheDocument();
    expect(screen.getByText(/2 of 3 of those succeeded, against 50% for the best known one/)).toBeInTheDocument();
  });
});

describe("paused after errors", () => {
  it("lists paused agents and resumes one", () => {
    const cleared: string[] = [];
    const untilMs = Date.now() + 10 * 60_000;
    render(
      <RoutingReportView
        report={{ ...report, stops: [{ route: "runtime:cc", name: "every agent on cc", reason: "rate_limited", untilMs, failures: 1 }] }}
        onClearStop={(r) => cleared.push(r)}
      />,
    );
    expect(screen.getByText("every agent on cc")).toBeInTheDocument();
    expect(screen.getByText(/rate limited · 10 min left/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Actions for paused every agent on cc" }));
    fireEvent.click(screen.getByRole("menuitem", { name: "Resume" }));
    expect(cleared).toEqual(["runtime:cc"]);
  });
});

describe("experimental settings", () => {
  it("is off for an old shadow setting, and the reports show only when it's on", async () => {
    const qc = new QueryClient();
    render(
      <QueryClientProvider client={qc}>
        <ExperimentalSection />
      </QueryClientProvider>,
    );
    const sw = await screen.findByRole("switch", { name: "Automatic assignment" });
    expect(sw).toHaveAttribute("aria-checked", "false");
    expect(screen.queryByText("Assignment report")).not.toBeInTheDocument();
    expect(screen.queryByText(/shadow/i)).not.toBeInTheDocument();
    fireEvent.click(sw);
    await waitFor(() => expect(saved.at(-1)?.routeMode).toBe("live"));
    await waitFor(() => expect(screen.getByText("Assignment report")).toBeInTheDocument());
    fireEvent.click(screen.getByRole("switch", { name: "Automatic assignment" }));
    await waitFor(() => expect(saved.at(-1)?.routeMode).toBe("off"));
  });
});

describe("review backup settings", () => {
  it("turns the finish-open-work note off and back on, with no A/B or idle option", async () => {
    saved.length = 0;
    const qc = new QueryClient();
    render(
      <QueryClientProvider client={qc}>
        <ReviewBackupSection />
      </QueryClientProvider>,
    );
    const sw = await screen.findByRole("switch", { name: "Ask agents to finish open work first when the queue is full" });
    expect(screen.queryByText(/A\/B|idle|worktree/i)).not.toBeInTheDocument();
    fireEvent.click(sw);
    await waitFor(() => expect(saved.at(-1)?.stopUpstream).toBe("off"));
  });
});
