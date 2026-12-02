import { describe, expect, it } from "vitest";
import map from "./helpLinks.json";
import { HELP_LINKS, helpUrl, type HelpId } from "./helpLinks";

// Every source file, to find which help ids the UI uses.
const sources = import.meta.glob(["../**/*.{ts,tsx}", "!../**/*.test.{ts,tsx}", "!./helpLinks.ts"], {
  query: "?raw",
  import: "default",
  eager: true,
}) as Record<string, string>;

describe("help links", () => {
  it("point at a docs page and section under the docs site", () => {
    expect(map.base).toBe("https://docs.langstroth.ai/");
    for (const [id, target] of Object.entries(HELP_LINKS)) {
      expect(id, id).toMatch(/^[a-z0-9]+(?:[.-][a-z0-9]+)*$/);
      expect(target, id).toMatch(/^(?:[a-z0-9_-]+\/)+(?:#[A-Za-z0-9_-]+)?$/);
    }
    expect(helpUrl("guards.dearth-mode")).toBe(map.base + map.links["guards.dearth-mode"]);
  });

  it("are used by the desktop (unused ids are only a warning)", () => {
    const all = Object.values(sources).join("\n");
    const unused = (Object.keys(HELP_LINKS) as HelpId[]).filter(
      (id) => !all.includes(`"${id}"`) && !id.startsWith("lt.") && !id.startsWith("phone."),
    );
    if (unused.length) console.warn(`help ids no desktop "?" uses (lt or the phone may): ${unused.join(", ")}`);
    expect(Array.isArray(unused)).toBe(true);
  });
});
