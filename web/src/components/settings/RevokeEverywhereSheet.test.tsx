import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import * as ipc from "@/lib/ipc";
import { RevokeEverywhereSheet, rowsFromPlan, summary } from "./RevokeEverywhereSheet";

vi.mock("@/lib/ipc", () => ({
  revokeEverywherePlan: vi.fn(),
  revokeDeviceInWorkspace: vi.fn(),
  revokeRetrySync: vi.fn(),
}));

const plan = {
  deviceId: "p1",
  rows: [
    { workspaceId: "a", name: "Acme", state: "active" as const },
    { workspaceId: "b", name: "Beta", state: "active" as const },
    { workspaceId: "g", name: "Gamma", state: "active" as const },
    { workspaceId: "d", name: "Delta", state: "revoked" as const },
  ],
};

describe("RevokeEverywhereSheet", () => {
  beforeEach(() => {
    vi.mocked(ipc.revokeEverywherePlan).mockResolvedValue(plan);
    vi.mocked(ipc.revokeDeviceInWorkspace).mockImplementation(async (_d, ws) => {
      if (ws === "b") return { workspaceId: ws, state: "waiting", message: "Revoked on this computer. Beta's relay didn't answer." };
      if (ws === "g") return { workspaceId: ws, state: "failed", message: "The passkey sheet was cancelled." };
      return { workspaceId: ws, state: "revoked", message: null };
    });
    vi.mocked(ipc.revokeRetrySync).mockResolvedValue({ workspaceId: "b", state: "revoked", message: null });
  });

  it("revokes in each workspace in turn, counting the passkeys, and retries what didn't go through", async () => {
    const onChanged = vi.fn();
    render(<RevokeEverywhereSheet deviceId="p1" name="Phone" onClose={vi.fn()} onChanged={onChanged} />);
    await screen.findByText("Acme");
    await userEvent.click(screen.getByTestId("revoke-everywhere-go"));
    await screen.findByTestId("revoke-summary");
    // Delta was already revoked: three steps, counted 1..3 of 3.
    expect(vi.mocked(ipc.revokeDeviceInWorkspace).mock.calls).toEqual([
      ["p1", "a", 1, 3],
      ["p1", "b", 2, 3],
      ["p1", "g", 3, 3],
    ]);
    expect(screen.getByTestId("revoke-summary")).toHaveTextContent("Revoked in 2 of 4 workspaces · 1 waiting for the relay · 1 not revoked.");
    expect(onChanged).toHaveBeenCalled();
    // The waiting one is pushed again; the cancelled one asks its passkey again.
    const retries = screen.getAllByRole("button", { name: "Retry" });
    expect(retries).toHaveLength(2);
    await userEvent.click(retries[0]);
    await waitFor(() => expect(ipc.revokeRetrySync).toHaveBeenCalledWith("b"));
    vi.mocked(ipc.revokeDeviceInWorkspace).mockResolvedValueOnce({ workspaceId: "g", state: "revoked", message: null });
    await userEvent.click(screen.getByRole("button", { name: "Retry" }));
    await waitFor(() => expect(ipc.revokeDeviceInWorkspace).toHaveBeenLastCalledWith("p1", "g", 1, 1));
    await waitFor(() => expect(screen.getByTestId("revoke-summary")).toHaveTextContent("Revoked in all 4 workspaces."));
  });

  it("says plainly when it isn't your device anywhere here", async () => {
    vi.mocked(ipc.revokeEverywherePlan).mockRejectedValueOnce("That isn't one of your devices in any workspace on this computer.");
    render(<RevokeEverywhereSheet deviceId="p1" name="Phone" onClose={vi.fn()} onChanged={vi.fn()} />);
    expect(await screen.findByRole("alert")).toHaveTextContent("isn't one of your devices");
  });

  it("summarises", () => {
    const rows = rowsFromPlan(plan.rows);
    expect(rows.map((r) => r.state)).toEqual(["toRevoke", "toRevoke", "toRevoke", "already"]);
    expect(summary(rows.map((r) => ({ ...r, state: "revoked" as const })))).toBe("Revoked in all 4 workspaces.");
  });
});
