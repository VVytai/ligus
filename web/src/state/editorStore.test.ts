import { afterEach, describe, expect, it } from "vitest";
import { editorStore } from "./editorStore";

afterEach(() => editorStore.restore([], null));

describe("editorStore restore", () => {
  it("replaces the tabs, keeps the active one and the positions", () => {
    editorStore.openFile("old.ts");
    editorStore.restore(["a.ts", "b.ts", "a.ts"], "b.ts", { "b.ts": { line: 2, column: 1, scrollTop: 0 }, "z.ts": { line: 1, column: 1, scrollTop: 0 } });
    expect(editorStore.getState().tabs).toEqual([
      { path: "a.ts", dirty: false },
      { path: "b.ts", dirty: false },
    ]);
    expect(editorStore.getState().activePath).toBe("b.ts");
    expect(editorStore.getPositions()).toEqual({ "b.ts": { line: 2, column: 1, scrollTop: 0 } });
  });

  it("marks restored tabs until they load, so a vanished one can close quietly", () => {
    editorStore.restore(["a.ts", "b.ts"], "zzz.ts");
    expect(editorStore.getState().activePath).toBe("a.ts");
    expect(editorStore.isRestored("a.ts")).toBe(true);
    editorStore.markLoaded("a.ts");
    expect(editorStore.isRestored("a.ts")).toBe(false);
    editorStore.closeTab("b.ts");
    expect(editorStore.isRestored("b.ts")).toBe(false);
    editorStore.openFile("c.ts");
    expect(editorStore.isRestored("c.ts")).toBe(false);
  });

  it("notes positions only for open files", () => {
    editorStore.restore(["a.ts"], "a.ts");
    editorStore.notePosition("a.ts", { line: 9, column: 3, scrollTop: 120 });
    editorStore.notePosition("closed.ts", { line: 1, column: 1, scrollTop: 0 });
    expect(editorStore.getPositions()).toEqual({ "a.ts": { line: 9, column: 3, scrollTop: 120 } });
    editorStore.closeTab("a.ts");
    expect(editorStore.getPositions()).toEqual({});
  });
});
