import { describe, expect, it, vi, beforeEach } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { SandboxSwitchDto } from "@/bindings/SandboxSwitchDto";

const setSwitch = vi.fn(async (_o: unknown) => base);
const setRule = vi.fn(async (_f: boolean) => base);
vi.mock("@/lib/ipc", () => ({
  getSandboxSwitch: vi.fn(async () => base),
  setSandboxSwitch: (o: unknown) => setSwitch(o),
  setUnsandboxedTurnsRule: (f: boolean) => setRule(f),
}));
vi.mock("@/components/Toast", () => ({ toast: { success: vi.fn(), error: vi.fn() }, errMsg: (e: unknown) => String(e) }));
vi.mock("@tauri-apps/api/event", () => ({ listen: vi.fn(async () => () => {}) }));

import { UnsandboxedSheet, switchLine } from "./UnsandboxedSwitch";

const base: SandboxSwitchDto = {
  unsandboxed: false,
  keep: false,
  sharedWorkspaces: false,
  setAt: "",
  via: "",
  guard: "data-dir-guard",
  tier: "seatbelt",
  warning: "Agents will run without the sandbox on this Mac. Ligus keeps its own keys and database out of their reach on this Mac.",
  deviceHasSharedWorkspace: true,
  limit: "",
  presence: "touch-id",
  workspaceRule: "allowed",
  canSetRule: false,
  solo: false,
  reminderDue: false,
  resetNote: "",
};

function sheet(s: SandboxSwitchDto) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <UnsandboxedSheet s={s} onClose={() => {}} />
    </QueryClientProvider>,
  );
}

beforeEach(() => vi.clearAllMocks());

describe("UnsandboxedSheet", () => {
  it("shows this device's warning before anything turns off", () => {
    sheet(base);
    expect(screen.getByTestId("unsandboxed-warning").textContent).toContain("keeps its own keys and database out of their reach");
  });

  it("asks a second confirmation for Keep it off", async () => {
    sheet(base);
    const go = screen.getByRole("button", { name: "Turn the sandbox off" });
    await userEvent.click(screen.getByRole("radio", { name: "Keep it off" }));
    expect(go).toBeDisabled();
    await userEvent.click(screen.getByRole("checkbox", { name: /keep it off after Ligus restarts/ }));
    expect(go).toBeEnabled();
    await userEvent.click(go);
    await waitFor(() => expect(setSwitch).toHaveBeenCalledWith({ unsandboxed: true, keep: true, confirmKeep: true, sharedWorkspaces: false }));
  });

  it("covers shared workspaces only when ticked", async () => {
    sheet(base);
    await userEvent.click(screen.getByRole("checkbox", { name: /Also in shared workspaces/ }));
    await userEvent.click(screen.getByRole("button", { name: "Turn the sandbox off" }));
    await waitFor(() => expect(setSwitch).toHaveBeenCalledWith({ unsandboxed: true, keep: false, confirmKeep: false, sharedWorkspaces: true }));
  });

  it("can't turn off where this device can't guard a shared workspace", () => {
    sheet({ ...base, guard: "off", limit: "this device can't keep Ligus's own data out of reach" });
    expect(screen.getByRole("alert").textContent).toContain("Not available on this device now");
    expect(screen.getByRole("button", { name: "Turn the sandbox off" })).toBeDisabled();
  });

  it("leaves the workspace rule to its Owner", async () => {
    sheet(base);
    expect(screen.getByRole("switch", { name: /Members may run their own agents/ })).toBeDisabled();
    sheet({ ...base, canSetRule: true });
    const sw = screen.getAllByRole("switch", { name: /Members may run their own agents/ })[1];
    await userEvent.click(sw);
    await waitFor(() => expect(setRule).toHaveBeenCalledWith(true));
  });
});

describe("switchLine", () => {
  it("says what is on and what stays protected", () => {
    expect(switchLine(base)).toBe("Off: your agents run in the sandbox.");
    expect(switchLine({ ...base, unsandboxed: true })).toBe("On until you quit Ligus: your own turns in workspaces where you're the only member; Ligus's own data stays guarded.");
    expect(switchLine({ ...base, unsandboxed: true, guard: "off", sharedWorkspaces: true })).toContain("also in shared workspaces; no protection at all");
  });
});
