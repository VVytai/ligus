// The docs link behind every "?" explanation. The map is helpLinks.json, a
// stable help id -> a docs page and section; lt and the phone app carry
// generated copies of it (docs-site/tools/help_links.py), and the docs CI
// checks that every page and anchor exists. An id not in the map fails the
// typecheck. See docs-site/README.md, "Help links".

import map from "./helpLinks.json";
import { openExternal } from "./ipc";

export type HelpId = keyof typeof map.links;

export const HELP_LINKS: Readonly<Record<HelpId, string>> = map.links;

/// The docs URL for a help id: page and section.
export function helpUrl(id: HelpId): string {
  return map.base + map.links[id];
}

/// Open a docs URL in the system browser (the desktop webview can't open a
/// window of its own); in a plain browser, a new tab.
export function openDocs(url: string): void {
  void Promise.resolve()
    .then(() => openExternal(url))
    .catch(() => window.open(url, "_blank", "noopener"));
}
