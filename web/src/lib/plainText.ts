/// Plain text fields everywhere: no autocorrect, no autocapitalize, no
/// spell-check underlines. Code, paths, @mentions and model names get mangled
/// by autocorrect, and red underlines under them are noise. index.html turns
/// them off at the root (spell-check inherits from there); this also stamps
/// each field as it appears, since autocorrect and autocapitalize don't
/// inherit in every engine. (macOS's smart quotes, dashes and text
/// replacement in the desktop's webview are turned off by the app itself.)

const TEXT_FIELDS = "input, textarea, [contenteditable]:not([contenteditable=false])";
const NOT_TEXT = new Set(["checkbox", "radio", "range", "color", "file", "button", "submit", "reset", "image", "hidden"]);

function stamp(el: Element) {
  if (el instanceof HTMLInputElement && NOT_TEXT.has(el.type)) return;
  if (el.getAttribute("autocorrect") !== "off") el.setAttribute("autocorrect", "off");
  if (el.getAttribute("autocapitalize") !== "off") el.setAttribute("autocapitalize", "off");
  if (el.getAttribute("spellcheck") !== "false") el.setAttribute("spellcheck", "false");
}

function stampTree(node: Node) {
  if (!(node instanceof Element)) return;
  if (node.matches(TEXT_FIELDS)) stamp(node);
  node.querySelectorAll(TEXT_FIELDS).forEach(stamp);
}

/// Stamp every text field under `doc` now and as fields are added. Returns
/// a stop function.
export function installPlainTextFields(doc: Document): () => void {
  stampTree(doc.documentElement);
  const obs = new MutationObserver((records) => {
    for (const r of records) {
      if (r.type === "attributes") stampTree(r.target);
      else r.addedNodes.forEach(stampTree);
    }
  });
  // A field's own spellcheck/autocorrect being switched back on is re-stamped.
  obs.observe(doc.documentElement, {
    childList: true,
    subtree: true,
    attributes: true,
    attributeFilter: ["spellcheck", "autocorrect", "autocapitalize", "contenteditable", "type"],
  });
  return () => obs.disconnect();
}
