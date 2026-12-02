// How often a chat looks again for a waiting turn's row (the quiet line
// under a message whose turn doesn't run: queued, host offline, or a host
// that hasn't picked it up). The rows are computed from the clock on each
// read, so a chat has to read again for one to appear or change.

/** The fields of a message this rule reads. */
export type RouteRefreshMessage = { role: string; createdAt: string; route?: unknown | null };

/** While a row shows: it changes with time (queued, then offline). */
export const ROUTE_ROW_MS = 30_000;
/** While the newest message is a recent unanswered one: its row may be due. */
export const UNANSWERED_MS = 10_000;
/** How long after a message an unanswered one keeps the chat looking. */
export const UNANSWERED_WINDOW_MS = 5 * 60_000;

/** The refetch interval for a chat's messages, or false for none. */
export function routeRefetchMs(messages: RouteRefreshMessage[] | undefined, now: number = Date.now()): number | false {
  if (!messages?.length) return false;
  if (messages.some((m) => m.route)) return ROUTE_ROW_MS;
  const last = [...messages].reverse().find((m) => m.role !== "system");
  if (last?.role !== "user") return false;
  const at = Date.parse(last.createdAt);
  return Number.isFinite(at) && now - at < UNANSWERED_WINDOW_MS ? UNANSWERED_MS : false;
}
