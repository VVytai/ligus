import { describe, expect, it, vi } from "vitest";
import { createCodeTabsKeeper, type CodeTabsStore } from "./codeTabsKeeper";
import type { ChatCodeState, ChatUiState } from "@/lib/persistedUi";
import type { EditorPosition, EditorState } from "@/state/editorStore";

// A stand-in for the editor store: tabs, positions and listeners.
function fakeStore(): CodeTabsStore & { open(path: string, dirty?: boolean): void } {
  let state: EditorState = { tabs: [], activePath: null, pendingOpen: null };
  let positions: Record<string, EditorPosition> = {};
  const listeners = new Set<() => void>();
  const emit = () => listeners.forEach((l) => l());
  return {
    getState: () => state,
    subscribe: (l) => {
      listeners.add(l);
      return () => listeners.delete(l);
    },
    subscribePositions: () => () => {},
    getPositions: () => positions,
    restore: (paths, activePath, pos = {}) => {
      positions = pos;
      state = { tabs: paths.map((path) => ({ path, dirty: false })), activePath, pendingOpen: null };
      emit();
    },
    open: (path, dirty = false) => {
      state = { ...state, tabs: [...state.tabs, { path, dirty }], activePath: path };
      emit();
    },
  };
}

function setup(saved: Record<string, ChatCodeState>, onDisk: string[]) {
  const store = fakeStore();
  const writes: [string, ChatCodeState][] = [];
  const keeper = createCodeTabsKeeper({
    store,
    load: (id): ChatUiState => (saved[id] ? { code: saved[id] } : {}),
    save: (id, code) => writes.push([id, code]),
    exists: async (p) => onDisk.includes(p),
    debounceMs: 0,
  });
  return { store, writes, keeper };
}

describe("code tabs per chat", () => {
  it("reopens a chat's tabs, active tab and cursor", async () => {
    const pos = { "b.ts": { line: 4, column: 2, scrollTop: 30 } };
    const { store, keeper } = setup({ c1: { tabs: ["a.ts", "b.ts"], active: "b.ts", positions: pos } }, ["a.ts", "b.ts"]);
    await keeper.switchTo("c1");
    expect(store.getState().tabs.map((t) => t.path)).toEqual(["a.ts", "b.ts"]);
    expect(store.getState().activePath).toBe("b.ts");
    expect(store.getPositions()).toEqual(pos);
  });

  it("drops files that no longer exist, without complaint", async () => {
    const { store, keeper, writes } = setup({ c1: { tabs: ["gone.ts", "b.ts"], active: "gone.ts", positions: {} } }, ["b.ts"]);
    await keeper.switchTo("c1");
    expect(store.getState().tabs.map((t) => t.path)).toEqual(["b.ts"]);
    expect(store.getState().activePath).toBe("b.ts");
    await vi.waitFor(() => expect(writes.at(-1)).toEqual(["c1", { tabs: ["b.ts"], active: "b.ts", positions: {} }]));
  });

  it("saves tab changes against the open chat and swaps on switching", async () => {
    const { store, keeper, writes } = setup({ c2: { tabs: ["x.ts"], active: "x.ts", positions: {} } }, ["a.ts", "x.ts"]);
    await keeper.switchTo("c1");
    expect(store.getState().tabs).toEqual([]);
    store.open("a.ts");
    await vi.waitFor(() => expect(writes.at(-1)?.[0]).toBe("c1"));
    await keeper.switchTo("c2");
    expect(writes.some(([id, c]) => id === "c1" && c.tabs.includes("a.ts"))).toBe(true);
    expect(store.getState().tabs.map((t) => t.path)).toEqual(["x.ts"]);
  });

  it("never closes a tab with unsaved edits", async () => {
    const { store, keeper } = setup({ c2: { tabs: ["x.ts"], active: "x.ts", positions: {} } }, ["a.ts", "x.ts"]);
    await keeper.switchTo("c1");
    store.open("a.ts", true);
    await keeper.switchTo("c2");
    expect(store.getState().tabs.map((t) => t.path)).toEqual(["a.ts"]);
  });

  it("a later switch wins over a slower earlier one", async () => {
    const { store, keeper } = setup(
      {
        c1: { tabs: ["a.ts"], active: "a.ts", positions: {} },
        c2: { tabs: ["x.ts"], active: "x.ts", positions: {} },
      },
      ["a.ts", "x.ts"],
    );
    const first = keeper.switchTo("c1");
    const second = keeper.switchTo("c2");
    await Promise.all([first, second]);
    expect(store.getState().tabs.map((t) => t.path)).toEqual(["x.ts"]);
  });
});
