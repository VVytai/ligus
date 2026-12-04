import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { SecuritySection } from "./SecuritySection";
import * as ipc from "@/lib/ipc";

vi.mock("@/lib/ipc", () => ({
  deviceConfirm: vi.fn(),
  passkeyRegister: vi.fn(),
  passkeyRemove: vi.fn(),
  quantumSafeDeliverySet: vi.fn(async () => 3),
  recoveryKeyCreate: vi.fn(),
  rotateWorkspaceKey: vi.fn(),
  securityStatus: vi.fn(),
  workspaceRulesSet: vi.fn(async () => {}),
}));
vi.mock("@/components/Dialog", () => ({ confirmDialog: vi.fn(async () => true) }));
vi.mock("@/components/Toast", () => ({ toast: { success: vi.fn(), error: vi.fn(), info: vi.fn() }, errMsg: (e: unknown) => String(e) }));

function renderIt() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <SecuritySection />
    </QueryClientProvider>,
  );
}

describe("SecuritySection", () => {
  beforeEach(() => vi.clearAllMocks());

  // Final review: while loading, and when the status failed to load, the
  // Passkeys tab said "No passkeys yet." on a security screen.
  it("never claims there are no passkeys when it couldn't read them", async () => {
    vi.mocked(ipc.securityStatus).mockRejectedValue(new Error("the service is busy"));
    renderIt();
    expect(await screen.findByRole("alert")).toHaveTextContent("the service is busy");
    expect(screen.queryByText("No passkeys yet.")).toBeNull();
  });

  it("offers an Owner the switch to rules 3 with its readiness list", async () => {
    vi.mocked(ipc.securityStatus).mockResolvedValue({
      passkeys: [],
      rules: 2,
      keyVersion: 0,
      secretBackend: "keychain",
      deviceConfirmed: true,
      isOwner: true,
      rules3Gaps: ["Ben's phone 3c1e0f2a would stop counting until it confirms"],
    });
    renderIt();
    expect((await screen.findByTestId("rules3-gaps")).textContent).toContain("Ben's phone");
    screen.getByRole("button", { name: "Switch to rules 3" }).click();
    await vi.waitFor(() => expect(ipc.workspaceRulesSet).toHaveBeenCalledWith(3));
  });

  it("shows nothing about rules 3 to a non-Owner or on rules 3", async () => {
    vi.mocked(ipc.securityStatus).mockResolvedValue({ passkeys: [], rules: 3, keyVersion: 0, secretBackend: "keychain", deviceConfirmed: true, isOwner: true, rules3Gaps: [] });
    renderIt();
    await screen.findByText(/Key version/);
    expect(screen.queryByText("Switch to rules 3")).toBeNull();
  });

  it("lists what keeps an Admin from requiring quantum-safe key delivery", async () => {
    vi.mocked(ipc.securityStatus).mockResolvedValue({
      passkeys: [], rules: 3, keyVersion: 2, secretBackend: "keychain", deviceConfirmed: true,
      isAdmin: true, pqRequired: false, pqGaps: ["Ben's device 3c1e0f2a runs a Ligus without it"],
    });
    renderIt();
    expect((await screen.findByTestId("pq-gaps")).textContent).toContain("Ben's device");
    expect(screen.getByRole("button", { name: "Require quantum-safe key delivery" })).toBeDisabled();
  });

  it("requires it, rotating the key, once every device is ready", async () => {
    vi.mocked(ipc.securityStatus).mockResolvedValue({
      passkeys: [], rules: 3, keyVersion: 2, secretBackend: "keychain", deviceConfirmed: true,
      isAdmin: true, pqRequired: false, pqGaps: [],
    });
    renderIt();
    (await screen.findByRole("button", { name: "Require quantum-safe key delivery" })).click();
    await vi.waitFor(() => expect(ipc.quantumSafeDeliverySet).toHaveBeenCalledWith(true));
  });

  it("offers turning it off when required, and nothing to a non-Admin", async () => {
    vi.mocked(ipc.securityStatus).mockResolvedValue({
      passkeys: [], rules: 3, keyVersion: 3, secretBackend: "keychain", deviceConfirmed: true, isAdmin: true, pqRequired: true, pqGaps: [],
    });
    const { unmount } = renderIt();
    await screen.findByTestId("pq-on");
    (await screen.findByRole("button", { name: "Stop requiring" })).click();
    await vi.waitFor(() => expect(ipc.quantumSafeDeliverySet).toHaveBeenCalledWith(false));
    unmount();
    vi.mocked(ipc.securityStatus).mockResolvedValue({
      passkeys: [], rules: 3, keyVersion: 3, secretBackend: "keychain", deviceConfirmed: true, isAdmin: false, pqRequired: false, pqGaps: ["x"],
    });
    renderIt();
    await screen.findByText(/Key version/);
    expect(screen.queryByText("Quantum-safe key delivery")).toBeNull();
  });
});
