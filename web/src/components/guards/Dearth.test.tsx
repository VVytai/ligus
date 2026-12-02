import { describe, expect, it, vi, beforeEach } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { DearthStateDto } from "@/bindings/DearthStateDto";

const state: { d: DearthStateDto } = { d: null as unknown as DearthStateDto };
const setDearthMode = vi.fn(async () => {});
const approveJoin = vi.fn(async () => {});
vi.mock("@/lib/ipc", () => ({
  getThrottleState: vi.fn(async () => ({
    backgroundPct: 70,
    workflowPct: 85,
    staggerPct: 8,
    windows: [{ runtime: "ClaudeCode", status: "warning", effectivePct: 88, reported: true, window: "five_hour", resetsAt: "", ageSecs: 3 }],
    deferred: [{ priority: "background", what: "scheduled run", runtime: "ClaudeCode", utilizationPct: 88, thresholdPct: 70 }],
  })),
  getHygieneReport: vi.fn(async () => ({ ranAt: "", repoBound: false, turnWorktreesRemoved: 0, chatCheckoutsRemoved: 0, parkedWorktreesRemoved: 0, staleProposals: [] })),
  runHygieneNow: vi.fn(async () => ({ ranAt: "2026-11-13T00:00:00Z", repoBound: true, turnWorktreesRemoved: 2, chatCheckoutsRemoved: 0, parkedWorktreesRemoved: 0, staleProposals: [] })),
  getDearthState: vi.fn(async () => state.d),
  getEgressPresets: vi.fn(async () => ({ available: [], workspace: [], chat: null, host: [], restrictedBy: "" })),
  setWorkspaceEgressPresets: vi.fn(async () => {}),
  setChatEgressPresets: vi.fn(async () => {}),
  getWorkspaceCliUserConfig: vi.fn(async () => false),
  setWorkspaceCliUserConfig: vi.fn(async () => {}),
  listAccessGrants: vi.fn(async () => []),
  getAcceptAccessGrants: vi.fn(async () => false),
  setAcceptAccessGrants: vi.fn(async () => {}),
  revokeAccessGrant: vi.fn(async () => {}),
  dropAccessGrant: vi.fn(async () => {}),
  setDearthMode: (...a: unknown[]) => setDearthMode(...(a as [])),
  approveJoin: (...a: unknown[]) => approveJoin(...(a as [])),
}));
vi.mock("@/components/Toast", () => ({ toast: { success: vi.fn(), error: vi.fn() }, errMsg: (e: unknown) => String(e) }));

import { DearthBanner, dearthSummary } from "./DearthBanner";
import { GuardsSection, guardedEffects, hygieneSummary, windowTone } from "./GuardsSection";

const base: DearthStateDto = {
  enabled: false,
  reason: "",
  broodPaths: [".github/**"],
  allowedMcpServers: [],
  setBy: "",
  setAt: "",
  canManage: true,
  defaultBroodPaths: [".github/**"],
  pending: [],
  entrances: [{ name: "linear", kind: "mcp", state: "open" }],
  adminCount: 2,
};

const wrap = (ui: React.ReactNode) =>
  render(<QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>{ui}</QueryClientProvider>);

beforeEach(() => {
  setDearthMode.mockClear();
  approveJoin.mockClear();
});

describe("Guarded mode banner", () => {
  it("is hidden when off and visible when on", async () => {
    state.d = base;
    const { unmount } = wrap(<DearthBanner onManage={() => {}} />);
    await new Promise((r) => setTimeout(r, 20));
    expect(screen.queryByTestId("dearth-banner")).toBeNull();
    unmount();
    state.d = { ...base, enabled: true, reason: "leaked invite", pending: [{ subject: "x", kind: "device", name: "Device x", addedBy: "Ada", canApprove: true }] };
    const onManage = vi.fn();
    wrap(<DearthBanner onManage={onManage} />);
    await waitFor(() => expect(screen.getByTestId("dearth-banner")).toBeInTheDocument());
    expect(screen.getByText("Guarded mode is on")).toBeInTheDocument();
    expect(screen.getByText("(leaked invite)")).toBeInTheDocument();
    expect(screen.getByText("1 waiting for approval")).toBeInTheDocument();
    await userEvent.click(screen.getByText("Manage"));
    expect(onManage).toHaveBeenCalled();
  });

  it("summarizes the restrictions", () => {
    expect(dearthSummary({ ...base, allowedMcpServers: [] })).toContain("no network tools");
    expect(dearthSummary({ ...base, allowedMcpServers: ["a", "b"] })).toContain("2 allowed MCP servers");
  });
});

describe("guards settings", () => {
  it("turns Guarded mode on with the edited lists", async () => {
    state.d = base;
    wrap(<GuardsSection />);
    await waitFor(() => expect(screen.getByText("Turn on")).toBeInTheDocument());
    expect(screen.getByTestId("guarded-heading").textContent).toBe("Guarded mode · Off");
    expect(screen.queryByText(/When it's on/)).toBeNull();
    await userEvent.type(screen.getByPlaceholderText("e.g. invite link leaked"), "audit");
    await userEvent.click(screen.getByText("Turn on"));
    expect(setDearthMode).toHaveBeenCalledWith(true, "audit", [".github/**"], []);
  });

  it("hides the switch from non-admins and only offers approvals that count", async () => {
    state.d = {
      ...base,
      enabled: true,
      canManage: false,
      pending: [
        { subject: "m1", kind: "member", name: "Bob", addedBy: "Ada", canApprove: false },
      ],
    };
    wrap(<GuardsSection />);
    await waitFor(() => expect(screen.getByText("Bob")).toBeInTheDocument());
    expect(screen.queryByText("Turn off")).toBeNull();
    expect(screen.getByTestId("guarded-heading").textContent).toBe("Guarded mode · On");
    expect(screen.queryByText("Approve")).toBeNull();
    expect(screen.getByText("needs another Admin")).toBeInTheDocument();
  });
});

describe("Guarded mode effects", () => {
  it("mutes only the effects that aren't in effect, with a reason", () => {
    const two = guardedEffects(base);
    expect(two.map((e) => e.idle)).toEqual(["", "", "", ""]);
    expect(two[0].text).toContain("two different Admins");
    const none = guardedEffects({ ...base, broodPaths: [] });
    expect(none[2].idle).toContain("No protected paths");
  });

  it("says plainly that no one new can join with one Admin, and links to People", async () => {
    const one = guardedEffects({ ...base, adminCount: 1 });
    expect(one[0]).toMatchObject({ text: "No one new can join while it's on — you're the only Admin.", idle: "", addAdmin: true });
    expect(guardedEffects({ ...base, adminCount: 1, canManage: false })[0]).toMatchObject({ addAdmin: false });
    state.d = { ...base, adminCount: 1 };
    const onOpenPeople = vi.fn();
    wrap(<GuardsSection onOpenPeople={onOpenPeople} />);
    await waitFor(() => expect(screen.getByTestId("guarded-effects")).toBeInTheDocument());
    const effects = screen.getByTestId("guarded-effects");
    expect(effects.querySelectorAll("li[data-idle]").length).toBe(0);
    const line = screen.getByText(/No one new can join while it's on/).closest("li")!;
    expect(line.className).not.toContain("text-ink-soft");
    await userEvent.click(screen.getByText("Add a second Admin"));
    expect(onOpenPeople).toHaveBeenCalled();
  });
});

describe("hygiene", () => {
  it("summarizes a sweep", () => {
    const r = { ranAt: "x", repoBound: true, turnWorktreesRemoved: 1, chatCheckoutsRemoved: 0, parkedWorktreesRemoved: 0, staleProposals: [] };
    expect(hygieneSummary(r)).toBe("1 leftover worktree removed, 0 stale proposals set aside.");
    expect(hygieneSummary({ ...r, parkedWorktreesRemoved: 2 })).toBe("3 leftover worktrees removed, 0 stale proposals set aside.");
    expect(hygieneSummary({ ...r, repoBound: false })).toContain("No git repository");
    expect(hygieneSummary({ ...r, ranAt: "" })).toContain("No sweep");
  });

  it("sweeps on demand", async () => {
    state.d = base;
    wrap(<GuardsSection />);
    await userEvent.click(await screen.findByText("Sweep now"));
    await waitFor(() => expect(screen.getByTestId("hygiene-summary").textContent).toContain("2 leftover worktrees removed"));
  });
});

describe("plan windows", () => {
  it("shows windows and what is being held back", async () => {
    state.d = base;
    wrap(<GuardsSection />);
    await waitFor(() => expect(screen.getByTestId("windows").textContent).toContain("88%"));
    expect(screen.getByTestId("deferred").textContent).toContain("scheduled run");
  });

  it("grades a window against the thresholds", () => {
    const t = { backgroundPct: 70, workflowPct: 85, staggerPct: 8, windows: [], deferred: [] };
    expect(windowTone(50, t)).toBe("ok");
    expect(windowTone(72, t)).toBe("warn");
    expect(windowTone(90, t)).toBe("bad");
  });
});
