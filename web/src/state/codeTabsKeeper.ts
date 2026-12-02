import type { ChatCodeState, ChatUiState } from "@/lib/persistedUi";
import { filterExisting } from "@/lib/persistedUi";
import type { EditorPosition, EditorState } from "@/state/editorStore";

// Keeps the code view's open tabs per chat: saves them (debounced) as they
// change, and swaps in a chat's saved tabs when that chat opens. Tabs whose
// files have gone are dropped without a word. Dependency-injected so the
// swapping rules are testable without Monaco or the backend.

export interface CodeTabsStore {
  getState(): EditorState;
  subscribe(listener: () => void): () => void;
  subscribePositions(listener: () => void): () => void;
  getPositions(): Record<string, EditorPosition>;
  restore(paths: string[], activePath: string | null, positions?: Record<string, EditorPosition>): void;
}

export interface CodeTabsDeps {
  store: CodeTabsStore;
  load: (chatId: string) => ChatUiState;
  save: (chatId: string, code: ChatCodeState) => void;
  /// Resolves true when the path still exists in the chat's working tree.
  exists: (path: string) => Promise<boolean>;
  debounceMs?: number;
}

export interface CodeTabsKeeper {
  /// The chat whose tabs the editor now holds. Call once its code dir is active.
  switchTo(chatId: string | null): Promise<void>;
  /// Write any pending change now (before quitting).
  flush(): void;
  dispose(): void;
}

export function createCodeTabsKeeper({ store, load, save, exists, debounceMs = 300 }: CodeTabsDeps): CodeTabsKeeper {
  // The chat the open tabs belong to; null while none (or while restoring).
  let owner: string | null = null;
  let timer: ReturnType<typeof setTimeout> | null = null;
  let generation = 0;

  const flush = () => {
    if (timer) clearTimeout(timer);
    timer = null;
    if (!owner) return;
    const { tabs, activePath } = store.getState();
    save(owner, { tabs: tabs.map((t) => t.path), active: activePath, positions: store.getPositions() });
  };
  const schedule = () => {
    if (!owner) return;
    if (timer) clearTimeout(timer);
    timer = setTimeout(flush, debounceMs);
  };
  const unTabs = store.subscribe(schedule);
  const unPos = store.subscribePositions(schedule);

  return {
    async switchTo(chatId) {
      if (chatId === owner) return;
      flush();
      const gen = ++generation;
      // Unsaved edits are never thrown away: the tabs stay open and carry
      // over to this chat.
      if (store.getState().tabs.some((t) => t.dirty)) {
        owner = chatId;
        schedule();
        return;
      }
      owner = null;
      if (!chatId) return;
      const saved = load(chatId).code;
      const kept = saved ? await filterExisting(saved.tabs, exists) : [];
      if (gen !== generation) return; // another chat opened meanwhile
      if (store.getState().tabs.some((t) => t.dirty)) {
        // Something was edited while we checked; keep it.
        owner = chatId;
        schedule();
        return;
      }
      const active = saved?.active && kept.includes(saved.active) ? saved.active : (kept[0] ?? null);
      store.restore(kept, active, saved?.positions ?? {});
      owner = chatId;
      if (saved && kept.length !== saved.tabs.length) schedule(); // forget the vanished
    },
    flush,
    dispose() {
      flush();
      generation++;
      unTabs();
      unPos();
    },
  };
}
