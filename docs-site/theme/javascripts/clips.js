// Walkthrough clips: with reduced motion asked for, they don't play on
// their own; their controls show instead. Only the clip for the current
// colour scheme plays.
(() => {
  const still = window.matchMedia("(prefers-reduced-motion: reduce)");
  const apply = () => {
    for (const v of document.querySelectorAll(".ligus-clip video")) {
      const shown = v.offsetParent !== null;
      if (still.matches || !shown) {
        v.pause();
        v.controls = still.matches;
      } else if (v.paused) {
        v.play().catch(() => {});
      }
    }
  };
  // Material swaps pages without a reload, and the scheme toggle changes a
  // body attribute: run on both.
  if (window.document$) window.document$.subscribe(apply);
  else document.addEventListener("DOMContentLoaded", apply);
  new MutationObserver(apply).observe(document.body, { attributes: true, attributeFilter: ["data-md-color-scheme"] });
  still.addEventListener("change", apply);
})();
