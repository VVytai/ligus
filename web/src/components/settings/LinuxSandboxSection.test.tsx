import { describe, expect, it, vi, beforeEach } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { LinuxSandboxDto } from "@/lib/ipc";

const state: { d: LinuxSandboxDto } = { d: null as unknown as LinuxSandboxDto };
const enable = vi.fn(async () => ({ ...state.d, enabled: true, ready: true, state: "ready", lastBootMs: 210 }));
const disable = vi.fn(async (purge: boolean) => ({ ...state.d, enabled: false, ready: false, state: "off", purged: purge }));
const openExternal = vi.fn(async (_u: string) => {});
let signinCb: ((e: { kind: string; text: string; ok: boolean }) => void) | null = null;
vi.mock("@/lib/ipc", () => ({
  linuxSandboxStatus: vi.fn(async () => state.d),
  linuxSandboxEnable: () => enable(),
  linuxSandboxDisable: (p: boolean) => disable(p),
  linuxSandboxSetResources: vi.fn(async () => state.d),
  linuxSandboxSigninStart: vi.fn(async () => {}),
  linuxSandboxSigninInput: vi.fn(async () => {}),
  linuxSandboxSigninCancel: vi.fn(async () => {}),
  onLinuxSandboxProgress: vi.fn(async () => () => {}),
  onLinuxSandboxSignin: vi.fn(async (cb: (e: { kind: string; text: string; ok: boolean }) => void) => {
    signinCb = cb;
    return () => {};
  }),
  openExternal: (u: string) => openExternal(u),
}));
vi.mock("@/components/Toast", () => ({ toast: { success: vi.fn(), error: vi.fn() }, errMsg: (e: unknown) => String(e) }));

import { LinuxSandboxSection, SigninSheet, plainText, progressLine, signinUrl, statusLine } from "./LinuxSandboxSection";

const base: LinuxSandboxDto = {
  supported: true,
  unsupportedReason: null,
  enabled: false,
  ready: false,
  state: "off",
  problem: null,
  lastBootMs: null,
  agyInstalled: false,
  agySignedIn: false,
  cpus: 2,
  memoryMib: 2048,
  runIn: {},
  downloadMb: 240,
};

function renderIt(node: React.ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(<QueryClientProvider client={qc}>{node}</QueryClientProvider>);
}

describe("Linux sandbox helpers", () => {
  it("says the state in one line", () => {
    expect(statusLine({ ...base, state: "ready", ready: true, lastBootMs: 230 })).toBe("Ready · starts in 0.2 s");
    expect(statusLine({ ...base, state: "broken", problem: "image changed" })).toBe("Couldn't start: image changed");
    expect(statusLine(base)).toBe("Off");
    expect(progressLine({ stage: "image", done: 50, total: 200 })).toBe("Downloading the Linux sandbox… 25%");
    expect(progressLine({ stage: "boot", done: 0, total: 1 })).toBe("Checking that it starts…");
  });

  it("offers only Google's sign-in page as a link", () => {
    expect(signinUrl("visit\n  https://accounts.google.com/o/oauth2/auth?x=1&y=2\nthen")).toBe("https://accounts.google.com/o/oauth2/auth?x=1&y=2");
    expect(signinUrl("open https://evil.example/accounts.google.com/x")).toBeNull();
    expect(plainText("\x1b[1mhi\x1b[0m\r\n")).toBe("hi\n");
  });
});

describe("LinuxSandboxSection", () => {
  beforeEach(() => {
    state.d = { ...base };
    enable.mockClear();
    disable.mockClear();
  });

  it("is hidden where this Mac can't run it", async () => {
    state.d = { ...base, supported: false };
    const { container } = renderIt(<LinuxSandboxSection />);
    await waitFor(() => expect(container.textContent).toBe(""));
  });

  it("turns on through one sheet that says the download size", async () => {
    renderIt(<LinuxSandboxSection />);
    await userEvent.click(await screen.findByRole("switch", { name: "Run agents in a Linux sandbox on this Mac" }));
    expect(await screen.findByText(/Downloads about 240 MB/)).toBeTruthy();
    await userEvent.click(screen.getByRole("button", { name: "Turn on" }));
    // In the sheet and in the row behind it.
    expect((await screen.findAllByText("Ready · starts in 0.2 s")).length).toBeGreaterThan(0);
    expect(enable).toHaveBeenCalledTimes(1);
  });

  it("turns off without a sheet, and shows the fix when broken", async () => {
    state.d = { ...base, enabled: true, state: "broken", problem: "the image changed" };
    renderIt(<LinuxSandboxSection />);
    expect(await screen.findByText("Couldn't start: the image changed")).toBeTruthy();
    expect(screen.getByRole("button", { name: "Fix" })).toBeTruthy();
    await userEvent.click(screen.getByRole("switch", { name: "Run agents in a Linux sandbox on this Mac" }));
    await waitFor(() => expect(disable).toHaveBeenCalledWith(false));
  });

  it("asks agy to sign in once it's ready", async () => {
    state.d = { ...base, enabled: true, ready: true, state: "ready", lastBootMs: 180, agyInstalled: true };
    renderIt(<LinuxSandboxSection />);
    expect(await screen.findByRole("button", { name: "Sign in to agy" })).toBeTruthy();
  });
});

describe("SigninSheet", () => {
  it("shows agy's terminal, opens only the Google link, and finishes", async () => {
    renderIt(<SigninSheet onClose={() => {}} />);
    await waitFor(() => expect(signinCb).not.toBeNull());
    signinCb!({ kind: "output", text: "Authentication required. Please visit the URL to log in:\r\n  https://accounts.google.com/o/oauth2/auth?a=b\r\n", ok: false });
    await userEvent.click(await screen.findByRole("button", { name: "Open the sign-in page" }));
    expect(openExternal).toHaveBeenCalledWith("https://accounts.google.com/o/oauth2/auth?a=b");
    signinCb!({ kind: "done", text: "agy is signed in inside the Linux sandbox", ok: true });
    expect(await screen.findByText("agy is signed in.")).toBeTruthy();
  });
});
