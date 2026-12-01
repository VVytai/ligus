// Reopen where you left off: the chat you had open in each workspace, each
// chat's canvas mode and its open code tabs (paths, active tab, cursor and
// scroll). Per-device convenience only, in localStorage: ids, paths and modes,
// never file contents or message text. Storage may be empty, full or blocked;
// every access is guarded, so a failure just means nothing is restored.
// Entries are capped (oldest evicted) so storage doesn't grow without limit.

export type CanvasMode = "chat" | "diff" | "code";
export type RestorableView = "workspace" | "inbox" | "friends";
export interface CursorPos { line: number; column: number; scrollTop: number }
export interface ChatCodeState {
  tabs: string[];               // open file paths, in tab order
  active: string | null;        // the active path (must be one of tabs, else null)
  positions: Record<string, CursorPos>; // only for paths in tabs
}
export interface ChatUiState { mode?: CanvasMode; code?: ChatCodeState }
export interface ChatSummary { id: string; archived: boolean; lastActivityAt: string }

export const MAX_CHATS = 200;
export const MAX_WORKSPACES = 50;
export const MAX_TABS = 30;

const LAST_CHAT_KEY = "ligus.restore.lastChat";

// ---------------------------------------------------------------------------
// Private helpers – all localStorage access is wrapped in try/catch.
// ---------------------------------------------------------------------------
function readJson(key: string): unknown {
  try {
    const raw = window.localStorage.getItem(key);
    if (raw === null) return undefined;
    return JSON.parse(raw) as unknown;
  } catch {
    return undefined;
  }
}

function readArray(key: string): unknown[] {
  const v = readJson(key);
  return Array.isArray(v) ? v : [];
}

const isPair = (p: unknown): p is [string, string] =>
  Array.isArray(p) && p.length === 2 && typeof p[0] === "string" && typeof p[1] === "string";

function writeJson(key: string, value: unknown): void {
  try {
    window.localStorage.setItem(key, JSON.stringify(value));
  } catch {
    /* a full or blocked store just means nothing is remembered */
  }
}

function removeItem(key: string): void {
  try {
    window.localStorage.removeItem(key);
  } catch {
    /* as above */
  }
}

const validId = (id: string) => typeof id === "string" && id.length > 0 && id.length <= 256;

// ---------------------------------------------------------------------------
// Helper to keep a chat ID at the end of the recent‑chat index.
// ---------------------------------------------------------------------------
function updateChatIndex(id: string): void {
  const key = "ligus.restore.chats";
  const list = readArray(key).filter((x): x is string => typeof x === "string");
  const idx = list.indexOf(id);
  if (idx !== -1) list.splice(idx, 1);
  list.push(id);
  while (list.length > MAX_CHATS) {
    const old = list.shift()!;
    removeItem(`ligus.restore.chat.${old}`);
  }
  writeJson(key, list);
}

// ---------------------------------------------------------------------------
// Cleaning logic for ChatCodeState when loading or saving.
// ---------------------------------------------------------------------------
function cleanCode(raw: unknown): ChatCodeState | null {
  if (typeof raw !== "object" || raw === null) return null;
  const obj = raw as Record<string, unknown>;
  if (!Array.isArray(obj.tabs)) return null;
  const seen = new Set<string>();
  const tabs: string[] = [];
  for (const t of obj.tabs) {
    if (typeof t !== "string") continue;
    if (t.length < 1 || t.length > 1024) continue;
    if (seen.has(t)) continue;
    seen.add(t);
    tabs.push(t);
    if (tabs.length >= MAX_TABS) break;
  }
  if (tabs.length === 0) return null;
  let active: string | null = null;
  if (typeof obj.active === "string" && tabs.includes(obj.active)) {
    active = obj.active;
  }
  const positions: Record<string, CursorPos> = {};
  if (obj.positions && typeof obj.positions === "object" && obj.positions !== null) {
    const posObj = obj.positions as Record<string, unknown>;
    for (const key of Object.keys(posObj)) {
      if (!tabs.includes(key)) continue;
      const p = posObj[key];
      if (typeof p !== "object" || p === null) continue;
      const pos = p as Record<string, unknown>;
      const { line, column, scrollTop } = pos;
      if (typeof line !== "number" || typeof column !== "number" || typeof scrollTop !== "number") continue;
      if (!Number.isFinite(line) || !Number.isFinite(column) || !Number.isFinite(scrollTop)) continue;
      if (line < 1 || column < 1 || scrollTop < 0) continue;
      positions[key] = { line, column, scrollTop };
    }
  }
  return { tabs, active, positions };
}

// ---------------------------------------------------------------------------
// Public API – all functions are defensive and never throw.
// ---------------------------------------------------------------------------
export function loadLastChat(workspaceId: string): string | null {
  if (!validId(workspaceId)) return null;
  const pair = readArray(LAST_CHAT_KEY).filter(isPair).find((p) => p[0] === workspaceId);
  return pair && validId(pair[1]) ? pair[1] : null;
}

export function saveLastChat(workspaceId: string, chatId: string): void {
  if (!validId(workspaceId) || !validId(chatId)) return;
  const list = readArray(LAST_CHAT_KEY).filter(isPair).filter((p) => p[0] !== workspaceId);
  list.push([workspaceId, chatId]);
  writeJson(LAST_CHAT_KEY, list.slice(-MAX_WORKSPACES));
}

export function loadChatUi(chatId: string): ChatUiState {
  if (!validId(chatId)) return {};
  const raw = readJson(`ligus.restore.chat.${chatId}`);
  if (!raw || typeof raw !== "object") return {};
  const obj = raw as Record<string, unknown>;
  const state: ChatUiState = {};
  const modeVal = obj.mode;
  if (modeVal === "chat" || modeVal === "diff" || modeVal === "code") {
    state.mode = modeVal;
  }
  const codeRaw = obj.code;
  const cleaned = cleanCode(codeRaw);
  if (cleaned) state.code = cleaned;
  return state;
}

export function saveChatMode(chatId: string, mode: CanvasMode): void {
  if (!validId(chatId)) return;
  const state = loadChatUi(chatId);
  state.mode = mode;
  writeJson(`ligus.restore.chat.${chatId}`, state);
  updateChatIndex(chatId);
}

export function saveChatCode(chatId: string, code: ChatCodeState): void {
  if (!validId(chatId)) return;
  const cleaned = cleanCode(code) ?? null;
  const state = loadChatUi(chatId);
  if (cleaned) {
    state.code = cleaned;
  } else {
    delete state.code;
  }
  writeJson(`ligus.restore.chat.${chatId}`, state);
  updateChatIndex(chatId);
}

export function loadView(): RestorableView {
  const val = readJson("ligus.restore.view");
  if (val === "workspace" || val === "inbox" || val === "friends") return val;
  return "workspace";
}

export function saveView(view: RestorableView): void {
  writeJson("ligus.restore.view", view);
}

export function pickRestoredChat(remembered: string | null, chats: ChatSummary[]): string | null {
  const live = chats.filter(c => !c.archived);
  if (remembered && live.some(c => c.id === remembered)) return remembered;
  let best: string | null = live[0]?.id ?? null;
  let bestScore = -Infinity;
  for (const c of live) {
    const d = Date.parse(c.lastActivityAt);
    const score = Number.isNaN(d) ? -Infinity : d;
    if (score > bestScore) {
      bestScore = score;
      best = c.id;
    }
  }
  return best;
}

export async function filterExisting(paths: string[], exists: (path: string) => Promise<boolean>): Promise<string[]> {
  const results = await Promise.all(paths.map(async p => {
    try {
      return await exists(p);
    } catch {
      return false;
    }
  }));
  return paths.filter((_, i) => results[i]);
}
