// Reopen where you left off: the per-device store behind it.
import { expect, it } from "vitest";
import {
  loadLastChat,
  loadChatUi,
  saveLastChat,
  saveChatMode,
  saveChatCode,
  loadView,
  saveView,
  pickRestoredChat,
  filterExisting,
  MAX_CHATS,
  MAX_WORKSPACES,
  MAX_TABS,
} from "./persistedUi";

// 1. Empty storage
it("empty storage", () => {
  expect(loadLastChat("w1")).toBeNull();
  expect(loadChatUi("c1")).toStrictEqual({});
  expect(loadView()).toBe("workspace");
});

// 2. Saving last chat in multiple workspaces
it("save last chat sequence", () => {
  saveLastChat("w1", "c1");
  saveLastChat("w2", "c2");
  saveLastChat("w1", "c3");
  expect(loadLastChat("w1")).toBe("c3");
  expect(loadLastChat("w2")).toBe("c2");
});

// 3. Workspace cap
it("workspace cap", () => {
  const total = MAX_WORKSPACES + 5;
  for (let i = 0; i < total; i++) {
    saveLastChat(`w${i}`, `c${i}`);
  }
  // first 5 should be evicted
  for (let i = 0; i < 5; i++) {
    expect(loadLastChat(`w${i}`)).toBeNull();
  }
  // last one should persist
  expect(loadLastChat(`w${total - 1}`)).toBe(`c${total - 1}`);
});

// 4. Chat cap / eviction
it("chat cap / eviction", () => {
  const total = MAX_CHATS + 10;
  for (let i = 0; i < total; i++) {
    saveChatMode(`c${i}`, "diff");
  }
  expect(loadChatUi("c0").mode).toBeUndefined();
  expect(loadChatUi("c9").mode).toBeUndefined();
  expect(loadChatUi("c10").mode).toBe("diff");
  expect(window.localStorage.getItem(`ligus.restore.chat.c0`)).toBeNull();

  // re-saving an old chat refreshes it
  for (let i = 0; i < MAX_CHATS; i++) {
    saveChatMode(`c${i}`, "diff");
  }
  saveChatMode("c0", "diff");
  saveChatMode("cx", "diff");
  expect(loadChatUi("c0").mode).toBe("diff");
  expect(loadChatUi("c1").mode).toBeUndefined();
});

// 5. Mode and code coexist
it("mode and code coexist", () => {
  saveChatMode("c1", "code");
  saveChatCode("c1", {
    tabs: ["a.ts", "b.ts"],
    active: "b.ts",
    positions: {
      "b.ts": { line: 3, column: 2, scrollTop: 40 },
    },
  });
  expect(loadChatUi("c1")).toStrictEqual({
    mode: "code",
    code: {
      tabs: ["a.ts", "b.ts"],
      active: "b.ts",
      positions: {
        "b.ts": { line: 3, column: 2, scrollTop: 40 },
      },
    },
  });
});

// 6. Cleaning
it("cleaning of chat code", () => {
  const code = {
    tabs: ["a.ts", "a.ts", "", "b.ts"],
    active: "gone.ts",
    positions: {
      "a.ts": { line: 0, column: 1, scrollTop: 0 },
      "zzz.ts": { line: 1, column: 1, scrollTop: 0 },
    },
  };
  saveChatCode("c1", code);
  expect(loadChatUi("c1").code).toStrictEqual({
    tabs: ["a.ts", "b.ts"],
    active: null,
    positions: {},
  });

  // tab cap
  const manyTabs = Array.from({ length: 40 }, (_, i) => `t${i}.ts`);
  saveChatCode("c2", {
    tabs: manyTabs,
    active: null,
    positions: {},
  });
  expect(loadChatUi("c2").code?.tabs).toHaveLength(MAX_TABS);
  expect(loadChatUi("c2").code?.tabs).toEqual(manyTabs.slice(0, MAX_TABS));

  // empty tabs leaves code undefined
  saveChatCode("c3", { tabs: [], active: null, positions: {} });
  expect(loadChatUi("c3").code).toBeUndefined();
});

// 7. Malformed storage never throws
it("malformed storage", () => {
  window.localStorage.setItem("ligus.restore.chat.c1", "not json");
  window.localStorage.setItem("ligus.restore.chats", "42");
  window.localStorage.setItem("ligus.restore.lastChat", "{\"a\":1}");
  window.localStorage.setItem("ligus.restore.view", "\"settings\"");

  expect(loadChatUi("c1")).toStrictEqual({});
  expect(loadLastChat("a")).toBeNull();
  expect(loadView()).toBe("workspace");

  // should not throw
  expect(() => saveChatMode("c1", "diff")).not.toThrow();
  expect(() => saveLastChat("a", "b")).not.toThrow();
  expect(loadChatUi("c1").mode).toBe("diff");
  expect(loadLastChat("a")).toBe("b");
});

// 8. Storage that throws
it("storage throws", () => {
  const orig = Object.getOwnPropertyDescriptor(window, "localStorage")!;
  Object.defineProperty(window, "localStorage", {
    configurable: true,
    get() {
      throw new Error("blocked");
    },
  });
  try {
    expect(loadLastChat("x")).toBeNull();
    expect(loadChatUi("x")).toStrictEqual({});
    expect(loadView()).toBe("workspace");
    expect(() => saveLastChat("x", "y")).not.toThrow();
    expect(() => saveChatMode("x", "diff")).not.toThrow();
    expect(() => saveChatCode("x", { tabs: [], active: null, positions: {} })).not.toThrow();
    expect(() => saveView("inbox")).not.toThrow();
  } finally {
    Object.defineProperty(window, "localStorage", orig);
  }
});

// 9. View persistence
it("view persistence", () => {
  saveView("inbox");
  expect(loadView()).toBe("inbox");
});

// 10. pickRestoredChat
it("pick restored chat", () => {
  const chats = [
    { id: "a", archived: false, lastActivityAt: "2026-01-01T00:00:00Z" },
    { id: "b", archived: false, lastActivityAt: "2026-03-01T00:00:00Z" },
    { id: "z", archived: true, lastActivityAt: "2026-05-01T00:00:00Z" },
  ];
  expect(pickRestoredChat("a", chats)).toBe("a");
  expect(pickRestoredChat("z", chats)).toBe("b");
  expect(pickRestoredChat("gone", chats)).toBe("b");
  expect(pickRestoredChat(null, chats)).toBe("b");
  expect(pickRestoredChat(null, [])).toBeNull();
  const single = [{ id: "s", archived: false, lastActivityAt: "garbage" }];
  expect(pickRestoredChat(null, single)).toBe("s");
});

// 11. filterExisting
it("filter existing", async () => {
  const result = await filterExisting(
    ["a", "b", "c"],
    async (p) => {
      if (p === "b") return false;
      if (p === "c") throw new Error("x");
      return true;
    },
  );
  expect(result).toStrictEqual(["a"]);
});

