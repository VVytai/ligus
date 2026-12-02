// Links into the public docs site, so panes can point at their help page
// instead of carrying paragraphs of explanation on screen.

import type { HelpId } from "./helpLinks";

export const DOCS_BASE = "https://docs.langstroth.ai/";

/// Absolute docs URL for a site path such as "ligus/features/workflows/".
export function docsUrl(path: string): string {
  return DOCS_BASE + path.replace(/^\/+/, "");
}

/// The help link behind each rail pane's "?" (lib/helpLinks.json).
export const PANE_DOCS = {
  tools: "pane.tools",
  review: "pane.review",
  people: "pane.people",
  vaults: "pane.vaults",
  skills: "pane.skills",
  workflows: "pane.workflows",
  flow: "pane.flow",
  memory: "pane.memory",
  context: "pane.context",
  activity: "pane.activity",
} as const satisfies Record<string, HelpId>;
