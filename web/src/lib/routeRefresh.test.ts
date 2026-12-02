import { describe, expect, it } from "vitest";
import { routeRefetchMs, ROUTE_ROW_MS, UNANSWERED_MS } from "./routeRefresh";

const at = (ms: number) => new Date(ms).toISOString();
const now = Date.parse("2026-12-01T08:30:00Z");

describe("routeRefetchMs", () => {
  it("keeps looking while a row shows", () => {
    expect(routeRefetchMs([{ role: "user", createdAt: at(now - 3_600_000), route: { state: "queued" } }], now)).toBe(ROUTE_ROW_MS);
  });

  // A message for an agent on another of your devices that hasn't been
  // picked up: its row is only due after a wait, so the chat has to look
  // again even though nothing shows yet.
  it("looks again while the newest message is a recent unanswered one", () => {
    const msgs = [
      { role: "assistant", createdAt: at(now - 60_000) },
      { role: "user", createdAt: at(now - 5_000) },
      { role: "system", createdAt: at(now - 4_000) },
    ];
    expect(routeRefetchMs(msgs, now)).toBe(UNANSWERED_MS);
  });

  it("stops once answered, or long after", () => {
    expect(routeRefetchMs([{ role: "user", createdAt: at(now - 5_000) }, { role: "agent", createdAt: at(now - 1_000) }], now)).toBe(false);
    expect(routeRefetchMs([{ role: "user", createdAt: at(now - 10 * 60_000) }], now)).toBe(false);
    expect(routeRefetchMs([], now)).toBe(false);
  });
});
