import { describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { AccessGrantDto } from "@/lib/ipc";

const grant = (over: Partial<AccessGrantDto>): AccessGrantDto => ({
  workspaceId: "w1",
  chatId: "c1",
  chatTitle: "Shopping",
  grantId: "g1",
  agentName: "Builder",
  scope: "chat",
  items: ["Reach docs.rs"],
  grantorId: "me",
  grantorName: "Ana",
  hostDeviceId: "d1",
  givenAtMs: 1,
  expiresAtMs: Date.now() + 86_400_000,
  inForce: true,
  ended: null,
  heldHere: true,
  mine: true,
  ...over,
});

const revokeAccessGrant = vi.fn(async () => {});
const dropAccessGrant = vi.fn(async () => {});
const setAcceptAccessGrants = vi.fn(async () => {});
vi.mock("@/lib/ipc", () => ({
  listAccessGrants: vi.fn(async () => [
    grant({}),
    grant({ grantId: "g2", mine: false, grantorName: "Bo", items: ["Use the github network preset"] }),
    grant({ grantId: "g3", inForce: false, ended: "revoked" }),
  ]),
  getAcceptAccessGrants: vi.fn(async () => false),
  setAcceptAccessGrants: (...a: unknown[]) => setAcceptAccessGrants(...(a as [])),
  revokeAccessGrant: (...a: unknown[]) => revokeAccessGrant(...(a as [])),
  dropAccessGrant: (...a: unknown[]) => dropAccessGrant(...(a as [])),
}));
vi.mock("@/components/Toast", () => ({ toast: { success: vi.fn(), error: vi.fn() }, errMsg: (e: unknown) => String(e) }));

import { AccessGrantsPanel } from "./AccessGrantsPanel";

describe("Access you've given agents", () => {
  it("revokes yours everywhere, stops others' here, and says why one ended", async () => {
    render(
      <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
        <AccessGrantsPanel />
      </QueryClientProvider>,
    );
    const rows = await screen.findAllByTestId("access-grant");
    expect(rows).toHaveLength(3);
    expect(screen.getByText(/ended: revoked/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Revoke" }));
    expect(revokeAccessGrant).toHaveBeenCalledWith("c1", "g1");
    await userEvent.click(screen.getByRole("button", { name: "Stop on this device" }));
    expect(dropAccessGrant).toHaveBeenCalledWith("w1", "g2");
    expect(screen.getByText(/allowed by Bo/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole("switch", { name: /Accept access grants/ }));
    expect(setAcceptAccessGrants).toHaveBeenCalledWith(true);
  });
});
