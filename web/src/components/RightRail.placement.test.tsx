import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import * as ipc from "@/lib/ipc";

const NOTE = "agy can't run on macOS: the Mac's sandbox can't keep agy's helper server private to the turn. Place it on a Linux host with bubblewrap, or pick another harness.";

const base = {
  runtimeId: "antigravity",
  role: "",
  ownerActorId: "me",
  hostId: "mac-mini-id",
  avatarUrl: null,
  avatarColorHex: null,
  access: "owner",
  memberTurnsPerDay: null,
  effectiveMemberTurnsPerDay: null,
  usdCentsPerDay: null,
  notifyOnUse: false,
  available: true,
  unavailableReason: null,
};

const agents = [
  { ...base, id: "a1", name: "gem", canManageAccess: true, placementNote: NOTE },
  { ...base, id: "a2", name: "theirs", canManageAccess: false, placementNote: NOTE },
  { ...base, id: "a3", name: "fine", canManageAccess: true, runtimeId: "claude-code" },
];

vi.mock("@/lib/ipc", async (orig) => ({
  ...(await orig<typeof import("@/lib/ipc")>()),
  listRuntimes: vi.fn(async () => []),
  listAgents: vi.fn(async () => agents),
  listMcpServers: vi.fn(async () => []),
  listWorkspaceHosts: vi.fn(async () => []),
  workspaceRules4Status: vi.fn(async () => ({ rules: 4, isOwner: true, changes: [], readiness: [], oldDevices: [], unknownDevices: [], endpointRuntimes: [], pins: [] })),
  setupForm: vi.fn(async () => ({
    flow: { id: "agent", title: "Add an agent", summary: "", why: "", keywords: "", minRole: "Contributor", personSteps: false },
    preflight: [],
    blocked: false,
    action: "Save",
    confirmations: 0,
    steps: [],
  })),
  setupCancel: vi.fn(async () => {}),
  onSetupConfirming: vi.fn(async () => () => {}),
}));

import { ToolsPane } from "./RightRail";

function renderPane() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <ToolsPane sessionId="00000000-0000-4000-8000-000000000001" activeRuntimeId="" />
    </QueryClientProvider>,
  );
}

describe("an agent placed where its harness can't run", () => {
  beforeEach(() => vi.clearAllMocks());

  it("shows one quiet line with the reason behind the ? and Move it… for its manager", async () => {
    renderPane();
    const notice = await screen.findByTestId("placement-notice-gem");
    expect(notice).toHaveTextContent("Can't run where it's placed.");
    // Calm: never the danger colour.
    expect(notice.getAttribute("style") ?? "").toContain("--ligus-ink-soft");
    expect(notice.getAttribute("style") ?? "").not.toContain("danger");
    await userEvent.click(within(notice).getByRole("button", { name: "Move it…" }));
    await waitFor(() => expect(ipc.setupForm).toHaveBeenCalledWith("agent", expect.objectContaining({ agent: "a1" })));
    expect(await screen.findByText("Where @gem runs")).toBeInTheDocument();
  });

  it("offers no move to someone who can't move it, and says nothing for an agent that runs", async () => {
    renderPane();
    const theirs = await screen.findByTestId("placement-notice-theirs");
    expect(theirs).toHaveTextContent("Can't run where it's placed.");
    expect(within(theirs).queryByRole("button", { name: "Move it…" })).toBeNull();
    expect(screen.queryByTestId("placement-notice-fine")).toBeNull();
  });
});
