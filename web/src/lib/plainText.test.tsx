import { describe, it, expect, afterEach } from "vitest";
import indexHtml from "../../index.html?raw";
import mainSrc from "../main.tsx?raw";
import { render } from "@testing-library/react";
import { installPlainTextFields } from "./plainText";

// Code, paths, @mentions and model names get mangled by autocorrect, and red
// underlines are noise: every text field in the app is plain.
function expectPlain(el: Element) {
  expect(el.getAttribute("autocorrect"), el.outerHTML).toBe("off");
  expect(el.getAttribute("autocapitalize"), el.outerHTML).toBe("off");
  expect(el.getAttribute("spellcheck"), el.outerHTML).toBe("false");
}

describe("plain text fields", () => {
  let stop: (() => void) | null = null;
  afterEach(() => {
    stop?.();
    stop = null;
  });

  it("the page turns spell-check, autocorrect and autocapitalize off at the root", () => {
    const tag = indexHtml.match(/<html[^>]*>/)?.[0] ?? "";
    expect(tag).toContain('spellcheck="false"');
    expect(tag).toContain('autocorrect="off"');
    expect(tag).toContain('autocapitalize="off"');
  });

  it("every input, textarea and editable region gets the attributes, including ones added later", async () => {
    stop = installPlainTextFields(document);
    const { container, rerender } = render(
      <form>
        <input aria-label="name" />
        <textarea aria-label="body" />
      </form>,
    );
    rerender(
      <form>
        <input aria-label="name" />
        <textarea aria-label="body" />
        <input type="search" aria-label="find" />
        <div contentEditable suppressContentEditableWarning aria-label="edit" />
        <input type="checkbox" aria-label="tick" />
      </form>,
    );
    await new Promise((r) => setTimeout(r, 0));
    for (const el of container.querySelectorAll("input:not([type=checkbox]), textarea, [contenteditable]")) expectPlain(el);
    // Not a text field: left alone.
    expect(container.querySelector("input[type=checkbox]")!.hasAttribute("autocorrect")).toBe(false);
  });

  it("main.tsx installs it before the app renders", () => {
    expect(mainSrc).toMatch(/installPlainTextFields\(document\)/);
  });
});
