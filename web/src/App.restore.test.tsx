import { describe, it, expect, vi, beforeEach } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

// Reopen where you left off: on launch the app opens the chat you last had
// open in the workspace (if it still exists and isn't archived) in the canvas
// mode you left it in.

const chat = (id: string, lastActivityAt: string, archived = false) => ({
  id,
  title: id,
  lastActivityAt,
  messageCount: 1,
  archived,
  channelId: "",
  isChannelDefault: false,
  workspaceId: "w1",
});
const backend = {
  chats: [] as ReturnType<typeof chat>[],
  activeChats: [] as (string | null)[],
};

vi.mock("@tauri-apps/api/core", () => ({
  invoke: vi.fn(async (cmd: string, args?: Record<string, unknown>) => {
    switch (cmd) {
      case "get_app_settings":
        return {
          displayName: "Ana",
          gitEmail: "",
          deviceName: "This device",
          workspaceRoot: "",
          workspaceFolder: "",
          knownWorkspaces: [],
          model: "",
          gitBranch: null,
          gitDirtyCount: 0,
          avatarUrl: null,
          onboarded: true,
          tourSeen: true,
        };
      case "list_workspaces":
        return [{ id: "w1", name: "Home", kind: "local", active: true }];
      case "list_chats":
        return backend.chats;
      case "set_active_chat":
        backend.activeChats.push((args?.sessionId as string | null) ?? null);
        return null;
      case "list_runtimes":
      case "list_channels":
        return [];
      default:
        return null;
    }
  }),
  convertFileSrc: (p: string) => p,
}));
vi.mock("@tauri-apps/api/event", () => ({ listen: vi.fn(async () => () => {}) }));

import { App } from "./App";

function renderApp() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <App />
    </QueryClientProvider>,
  );
}

const lastActive = () => backend.activeChats[backend.activeChats.length - 1];

describe("App reopens where you left off", () => {
  beforeEach(() => {
    backend.chats = [chat("older", "2026-01-01T00:00:00Z"), chat("newest", "2026-03-01T00:00:00Z")];
    backend.activeChats = [];
  });

  it("reopens the chat you last had open, not the most recent one", async () => {
    window.localStorage.setItem("ligus.restore.lastChat", JSON.stringify([["w1", "older"]]));
    renderApp();
    await waitFor(() => expect(lastActive()).toBe("older"));
  });

  it("falls back to the most recent chat when the remembered one is archived", async () => {
    backend.chats[0] = chat("older", "2026-01-01T00:00:00Z", true);
    window.localStorage.setItem("ligus.restore.lastChat", JSON.stringify([["w1", "older"]]));
    renderApp();
    await waitFor(() => expect(lastActive()).toBe("newest"));
  });

  it("falls back to the most recent chat when the remembered one is gone", async () => {
    window.localStorage.setItem("ligus.restore.lastChat", JSON.stringify([["w1", "deleted"]]));
    renderApp();
    await waitFor(() => expect(lastActive()).toBe("newest"));
  });

  it("restores the chat's canvas mode", async () => {
    window.localStorage.setItem("ligus.restore.lastChat", JSON.stringify([["w1", "older"]]));
    window.localStorage.setItem("ligus.restore.chat.older", JSON.stringify({ mode: "diff" }));
    renderApp();
    await waitFor(() => expect(lastActive()).toBe("older"));
    expect(await screen.findByRole("tab", { name: "Diff", selected: true })).toBeInTheDocument();
  });

  it("switching chats brings back each chat's mode", async () => {
    window.localStorage.setItem("ligus.restore.chat.older", JSON.stringify({ mode: "diff" }));
    renderApp();
    await waitFor(() => expect(lastActive()).toBe("newest"));
    expect(await screen.findByRole("tab", { name: "Chat", selected: true })).toBeInTheDocument();
    fireEvent.click(await screen.findByText("older"));
    await waitFor(() => expect(lastActive()).toBe("older"));
    expect(await screen.findByRole("tab", { name: "Diff", selected: true })).toBeInTheDocument();
    // And the choice is remembered for this workspace.
    expect(JSON.parse(window.localStorage.getItem("ligus.restore.lastChat") ?? "[]")).toEqual([["w1", "older"]]);
  });

  it("opens Chat when nothing was saved", async () => {
    renderApp();
    await waitFor(() => expect(lastActive()).toBe("newest"));
    expect(await screen.findByRole("tab", { name: "Chat", selected: true })).toBeInTheDocument();
  });

  it("works when its storage throws", async () => {
    // A full or blocked store: every read and write of these keys fails.
    const ls = window.localStorage;
    const get = ls.getItem.bind(ls);
    const set = ls.setItem.bind(ls);
    const blocked = (k: string) => k.startsWith("ligus.restore.");
    const spyGet = vi.spyOn(ls, "getItem").mockImplementation((k) => {
      if (blocked(k)) throw new Error("blocked");
      return get(k);
    });
    const spySet = vi.spyOn(ls, "setItem").mockImplementation((k, v) => {
      if (blocked(k)) throw new Error("quota");
      set(k, v);
    });
    try {
      renderApp();
      await waitFor(() => expect(lastActive()).toBe("newest"));
      expect(await screen.findByRole("tab", { name: "Chat", selected: true })).toBeInTheDocument();
    } finally {
      spyGet.mockRestore();
      spySet.mockRestore();
    }
  });
});
