#!/usr/bin/env node
// Short walkthrough clips of the Ligus desktop UI for the docs and the
// README, recorded from the web mock (web/dev/mock with &walk=1: demo data
// that answers back, no backend).
//
//   node docs-site/tools/record/record-desktop.mjs [--out DIR] [--only a,b]
//        [--modes light,dark] [--port 5311] [--install]
//
// Run it from the root of a Ligus checkout, after `bun install` in web/, or
// use record.sh next to this file, which does both and installs the clips.
// For every clip and mode it starts the mock (vite --config
// vite.mock.config.ts), plays the clip's scripted steps in Chrome at
// 1280x800 in the Pollen palette, records the page with the DevTools
// screencast, and writes:
//
//   DIR/<clip>-<mode>.mp4         H.264, for the docs (<video>)
//   DIR/<clip>-<mode>.webm        VP9, for the docs (<video>, smaller)
//   DIR/<clip>-<mode>.webp        the last frame: the <video> poster
//   DIR/<clip>-<mode>.gif         960 px wide, for the README (clips that have one)
//
// --install copies them where the docs and the README use them (see CLIPS).
// Needs Google Chrome (or CHROME=/path/to/chrome), bun, ffmpeg (with libx264
// and libvpx), cwebp and gifski (brew install ffmpeg webp gifski).
// Nothing in the repo is changed except by --install: the demo data's names
// are rewritten in the browser (REWRITES, as in ../screenshots) so no clip
// shows a real person, host or account. Look at every frame before you
// commit a clip.
import { spawn, execFileSync } from "node:child_process";
import { createRequire } from "node:module";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const args = process.argv.slice(2);
const opt = (name, dflt) => {
  const i = args.indexOf(`--${name}`);
  return i >= 0 ? args[i + 1] : dflt;
};
const ROOT = process.cwd();
const WEB = path.join(ROOT, "web");
if (!fs.existsSync(path.join(WEB, "dev/mock/walkthrough.ts"))) {
  console.error("run this from the root of a Ligus checkout with web/dev/mock/walkthrough.ts");
  process.exit(2);
}
const OUT = path.resolve(opt("out", "clips-out"));
const PORT = Number(opt("port", "5311"));
const ONLY = opt("only", "")?.split(",").filter(Boolean);
const MODES = opt("modes", "light,dark").split(",").filter(Boolean);
const INSTALL = args.includes("--install");
const CHROME = process.env.CHROME ?? "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
for (const tool of ["ffmpeg", "cwebp", "gifski"]) {
  try {
    execFileSync("which", [tool], { stdio: "ignore" });
  } catch {
    console.error(`${tool} not found (brew install ffmpeg webp gifski)`);
    process.exit(3);
  }
}
const require = createRequire(path.join(WEB, "package.json"));
const { chromium } = require("playwright-core");

const W = 1280;
const H = 800;
const FPS = 30;

// The same rewrites as ../screenshots/capture-desktop.mjs: demo data stays
// demo data. Keep the two lists in step.
const REWRITES = [
  [/zazulam/g, "mike-dev"],
  [/Zaz/g, "Mike"],
  // Not in file paths: the mock imports fixtures by absolute path, and a
  // checkout under /Users/zaz must keep resolving.
  [/(?<!\/Users\/)zaz/g, "mike"],
  [/home-server/g, "serve box"],
  [/\bAna\b/g, "Mike"],
  [/relay\.langstroth\.ai/g, "relay.example.org"],
  [/content: "error: patch did not apply cleanly at src\/scheduler\.rs:41",\s*isError: true/g, 'content: "Applied: src/scheduler.rs (+4 -0)", isError: false'],
  [/(turns: 3,\s*costUsd: 0?\.42,\s*error: )true/g, "$1false"],
  // The computer in the device clip.
  [/lt on mbp/g, "lt on the studio Mac"],
];

// ---------------------------------------------------------------------------
// A visible pointer: Playwright moves no real cursor, so the clips draw one
// and glide it to whatever is clicked next.

const POINTER = `
(() => {
  if (document.getElementById("rec-pointer")) return;
  const el = document.createElement("div");
  el.id = "rec-pointer";
  el.innerHTML = '<svg width="22" height="22" viewBox="0 0 22 22"><path d="M3 2l14 8.5-6.2 1.3L7.5 18z" fill="#1a1206" stroke="#fff" stroke-width="1.6" stroke-linejoin="round"/></svg>';
  Object.assign(el.style, { position: "fixed", left: "${W - 120}px", top: "${H - 90}px", zIndex: 2147483647, pointerEvents: "none",
    transition: "left 650ms cubic-bezier(.4,0,.2,1), top 650ms cubic-bezier(.4,0,.2,1), transform 120ms", transformOrigin: "3px 2px" });
  document.body.appendChild(el);
})()`;

function steps(p) {
  const pause = (ms) => p.waitForTimeout(ms);
  const moveTo = async (loc) => {
    await loc.scrollIntoViewIfNeeded();
    const b = await loc.boundingBox();
    if (!b) throw new Error("no box to point at");
    await p.evaluate(POINTER);
    await p.evaluate(([x, y]) => {
      const el = document.getElementById("rec-pointer");
      el.style.left = `${x}px`;
      el.style.top = `${y}px`;
    }, [b.x + Math.min(b.width / 2, 40), b.y + b.height / 2]);
    await pause(750);
  };
  const press = async () => {
    await p.evaluate(() => (document.getElementById("rec-pointer").style.transform = "scale(.8)"));
    await pause(130);
    await p.evaluate(() => (document.getElementById("rec-pointer").style.transform = ""));
  };
  return {
    pause,
    moveTo,
    click: async (loc) => {
      await moveTo(loc);
      await press();
      await loc.click();
      // Park the real mouse where its hover shows nothing.
      await p.mouse.move(W - 8, H - 8);
      await pause(400);
    },
    type: async (text) => {
      await p.keyboard.type(text, { delay: 35 });
      await pause(300);
    },
    key: async (k) => {
      await p.keyboard.press(k);
      await pause(400);
    },
    // Scroll an element into view gently, the way a person would.
    reveal: async (loc) => {
      await loc.evaluate((el) => el.scrollIntoView({ behavior: "smooth", block: "end" }));
      await pause(700);
    },
    hidePointer: () => p.evaluate(() => document.getElementById("rec-pointer")?.remove()),
  };
}

const rail = (p) => p.locator('aside[data-tour="right-rail"]');
const nav = (p, name) => p.getByRole("button", { name: new RegExp(`^${name}( \\d+)?$`) }).last();
const settingsTab = (p, tab) => p.getByRole("dialog").getByRole("button", { name: tab, exact: true }).last();
const closeRail = async (p) => {
  try {
    await rail(p).getByRole("button", { name: /^Close/ }).first().click({ timeout: 1500 });
  } catch {}
};

// ---------------------------------------------------------------------------
// The clips. Each: the mock's query, steps before recording starts (`ready`,
// not in the clip), the recorded steps (`play`), the caption the docs show
// under it (also its alt text), where --install puts it, and whether the
// README uses a GIF of it.

const CLIPS = {
  chat: {
    query: "",
    ready: closeRail,
    async play(p, s) {
      await s.pause(600);
      await s.click(p.getByPlaceholder(/^Message/).first());
      await s.type("Add a cold-day floor: skip inspections below 15 °C");
      await s.key("Enter");
      const card = p.getByRole("button", { name: "Swarm checks too" }).last();
      await card.waitFor({ timeout: 15000 });
      await s.reveal(card);
      await s.pause(800);
      await s.click(card);
      await p.locator('[aria-label="generating"]').first().waitFor({ state: "detached", timeout: 15000 });
      await s.pause(400);
      await s.reveal(p.locator("[data-author]").last());
      await s.hidePointer();
      await s.pause(1800);
    },
    caption: "You ask in a chat; the agent works (reading a file, running the tests), streams its reply, asks a question on a card, and finishes once you answer.",
    docs: ["getting-started/first-chat.md", "features/agent-questions.md"],
    readme: "hero",
  },
  review: {
    query: "",
    async ready(p) {
      await nav(p, "Review").click();
      await p.waitForTimeout(600);
      // Fold the proposal set so the clip is about the one proposal.
      try {
        await rail(p).getByRole("button", { name: /^How should we schedule/ }).first().click({ timeout: 1500 });
        await p.waitForTimeout(300);
        await rail(p).getByRole("button", { name: /^Run cargo fmt/ }).first().click({ timeout: 1500 });
      } catch {}
      await p.waitForTimeout(300);
    },
    async play(p, s) {
      await s.pause(500);
      const row = rail(p).getByTestId("proposal-row").filter({ hasText: "Cold-day floor" });
      await s.click(row.getByRole("button", { name: /^Cold-day floor/ }).first());
      await s.pause(600);
      await s.click(row.getByRole("button", { name: /View full diff/ }));
      await s.pause(2600);
      await s.click(p.getByRole("dialog").getByRole("button", { name: /^Close/ }).first());
      await s.pause(500);
      await s.click(row.getByRole("button", { name: "Approve" }));
      await s.pause(600);
      await s.moveTo(row.getByRole("button", { name: /^Implement/ }));
      await s.hidePointer();
      await s.pause(2200);
    },
    caption: "In Review, open an agent's proposal, read its full diff and approve it: with your vote it meets its two approvals, and Implement applies it.",
    docs: ["getting-started/first-chat.md#proposals-review-and-implement"],
    readme: "light",
  },
  devices: {
    query: "&approvals=computer",
    async play(p, s) {
      await s.pause(500);
      await s.click(p.getByRole("button", { name: /^Inbox/ }).first());
      await s.pause(500);
      await s.click(p.getByText(/A computer asks to be your device/));
      await s.pause(2400);
      await s.click(p.getByRole("button", { name: "Codes match" }));
      await p.getByRole("button", { name: "Done" }).waitFor({ timeout: 10000 });
      await s.pause(1600);
      await s.click(p.getByRole("button", { name: "Done" }));
      await s.hidePointer();
      await s.pause(1500);
    },
    caption: "A new computer asks to be one of your devices: you check it shows the same short code, say the codes match, and once it confirms it is yours.",
    docs: ["features/linked-devices.md"],
    readme: "light",
  },
  setup: {
    query: "&devices=1",
    async play(p, s) {
      await s.pause(600);
      await s.key("Meta+,");
      await s.click(settingsTab(p, "Set up Ligus"));
      await s.pause(1800);
      // The My devices row's Review (the first "Review" is the Settings tab).
      const review = p.getByRole("dialog").getByRole("button", { name: "Review", exact: true }).last();
      await s.moveTo(review);
      await s.pause(600);
      await s.click(review);
      await s.hidePointer();
      await s.pause(2400);
    },
    caption: "Settings, Set up Ligus: one checklist of what is set up and what still needs you, each row one click from its fix.",
    docs: ["features/set-up-ligus.md"],
  },
  guards: {
    query: "",
    async play(p, s) {
      await s.pause(500);
      await s.key("Meta+,");
      await s.click(settingsTab(p, "Guards"));
      await s.pause(800);
      await s.click(p.getByRole("dialog").getByPlaceholder(/invite link leaked/));
      await s.type("an invite link was shared too widely");
      await s.click(p.getByRole("dialog").getByRole("button", { name: /^Switch on/ }));
      await s.pause(1800);
      await s.key("Escape");
      await s.hidePointer();
      await s.pause(2200);
    },
    caption: "Switch on the workspace's guarded mode with a reason: new members and devices then need two approvals, agents reach only allowed servers, and everyone sees a banner.",
    docs: ["features/guards.md"],
  },
  workflows: {
    query: "",
    async ready(p) {
      await nav(p, "Workflows").click();
      await p.waitForTimeout(600);
    },
    async play(p, s) {
      await s.pause(500);
      await s.click(rail(p).getByRole("button", { name: /^Ship a change/ }).first());
      await s.pause(1200);
      await s.click(rail(p).getByRole("button", { name: "Run", exact: true }));
      await s.type("Add a cold-day floor");
      await s.key("Enter");
      const approve = rail(p).getByRole("button", { name: "Approve" });
      await approve.waitFor({ timeout: 15000 });
      await s.pause(900);
      await s.click(approve);
      await s.hidePointer();
      await s.pause(2400);
    },
    caption: "Run a workflow: its agent stages run one after another, then its sign-off gate waits for a person; approve it and the run succeeds.",
    docs: ["features/workflows.md"],
  },
  models: {
    query: "",
    ready: closeRail,
    async play(p, s) {
      await s.pause(500);
      await s.key("Meta+,");
      await s.click(settingsTab(p, "Models & runtimes"));
      await s.pause(900);
      await s.reveal(p.getByRole("dialog").getByText("Models (runtimes)").first());
      await s.pause(1600);
      await s.key("Escape");
      await s.click(p.getByRole("button", { name: /via claude-code/ }).first());
      await s.pause(1200);
      await s.click(p.getByRole("button", { name: /^Codex/ }).first());
      await s.hidePointer();
      await s.pause(2200);
    },
    caption: "Settings, Models & runtimes lists your providers, subscription CLIs and runtimes; in a chat, the picker under the message box changes which runtime answers.",
    docs: ["getting-started/configuring-a-runtime.md"],
  },
};

// ---------------------------------------------------------------------------

const vite = spawn("bunx", ["vite", "--config", "vite.mock.config.ts", "--port", String(PORT), "--strictPort"], { cwd: WEB, stdio: "ignore" });
process.on("exit", () => vite.kill());
const base = `http://localhost:${PORT}/`;
for (let i = 0; ; i++) {
  try {
    if ((await fetch(base)).ok) break;
  } catch {}
  if (i > 60) throw new Error("the mock server did not start");
  await new Promise((r) => setTimeout(r, 500));
}

fs.mkdirSync(OUT, { recursive: true });
const browser = await chromium.launch({ executablePath: CHROME });
const made = [];
const failed = [];

for (const name of Object.keys(CLIPS).filter((c) => !ONLY?.length || ONLY.includes(c))) {
  const clip = CLIPS[name];
  for (const mode of MODES) {
    const ctx = await browser.newContext({ viewport: { width: W, height: H }, deviceScaleFactor: 1, colorScheme: mode });
    await ctx.addInitScript((m) => {
      localStorage.setItem("ligus.theme", "pollen");
      localStorage.setItem("ligus.appearance", m);
    }, mode);
    await ctx.route(/\/dev\/mock\/[^/?]+\.ts|\/setup-checklist\/[^/?]+\.json/, async (route) => {
      let res;
      for (let i = 0; ; i++) {
        try {
          res = await route.fetch();
          break;
        } catch (e) {
          if (i > 4) throw e;
          await new Promise((r) => setTimeout(r, 500));
        }
      }
      let body = await res.text();
      for (const [re, to] of REWRITES) body = body.replace(re, to);
      await route.fulfill({ response: res, body });
    });
    const p = await ctx.newPage();
    p.setDefaultTimeout(10000);
    await p.goto(`${base}?shot=1&walk=1${clip.query}`, { waitUntil: "networkidle" });
    await p.waitForTimeout(900);
    try {
      await p.getByRole("button", { name: "Dismiss suggestion" }).first().click({ timeout: 1500 });
    } catch {}
    if (clip.ready) await clip.ready(p);
    await p.waitForTimeout(700);

    // Record: the screencast sends a frame whenever the page repaints.
    const frames = [];
    const cdp = await ctx.newCDPSession(p);
    cdp.on("Page.screencastFrame", (f) => {
      // Arrival time, on the same clock as t0 and t1.
      frames.push({ data: f.data, t: Date.now() / 1000 });
      cdp.send("Page.screencastFrameAck", { sessionId: f.sessionId }).catch(() => {});
    });
    const t0 = Date.now() / 1000;
    await cdp.send("Page.startScreencast", { format: "jpeg", quality: 95, maxWidth: W, maxHeight: H, everyNthFrame: 1 });
    let ok = true;
    try {
      await clip.play(p, steps(p));
    } catch (e) {
      ok = false;
      console.error(`${name} (${mode}): ${e.message.split("\n")[0]}`);
    }
    const t1 = Date.now() / 1000;
    await cdp.send("Page.stopScreencast");
    await ctx.close();
    if (!ok || frames.length < 2) {
      failed.push(`${name}-${mode}`);
      continue;
    }

    const work = fs.mkdtempSync(path.join(os.tmpdir(), `ligus-clip-${name}-`));
    let list = "";
    frames.forEach((f, i) => {
      const file = path.join(work, `f${String(i).padStart(5, "0")}.jpg`);
      fs.writeFileSync(file, Buffer.from(f.data, "base64"));
      const start = i === 0 ? t0 : f.t;
      const end = i + 1 < frames.length ? frames[i + 1].t : t1;
      list += `file '${file}'\nduration ${Math.max(end - start, 0.001).toFixed(4)}\n`;
    });
    // The concat demuxer needs the last file listed twice for its duration to count.
    list += `file '${path.join(work, `f${String(frames.length - 1).padStart(5, "0")}.jpg`)}'\n`;
    fs.writeFileSync(path.join(work, "list.txt"), list);

    const stem = path.join(OUT, `${name}-${mode}`);
    const input = ["-hide_banner", "-loglevel", "error", "-y", "-f", "concat", "-safe", "0", "-i", path.join(work, "list.txt")];
    const even = `fps=${FPS},scale=${W}:${H}:flags=lanczos,format=yuv420p`;
    execFileSync("ffmpeg", [...input, "-vf", even, "-c:v", "libx264", "-preset", "slow", "-crf", "26", "-tune", "animation", "-movflags", "+faststart", "-an", `${stem}.mp4`]);
    execFileSync("ffmpeg", [...input, "-vf", even, "-c:v", "libvpx-vp9", "-crf", "40", "-b:v", "0", "-row-mt", "1", "-deadline", "good", "-cpu-used", "2", "-an", `${stem}.webm`]);
    const last = path.join(work, `f${String(frames.length - 1).padStart(5, "0")}.jpg`);
    execFileSync("cwebp", ["-quiet", "-q", "80", "-m", "6", last, "-o", `${stem}.webp`]);
    made.push(`${stem}.mp4`, `${stem}.webm`, `${stem}.webp`);
    if (clip.readme === "hero" || (clip.readme === "light" && mode === "light")) {
      const gifFrames = path.join(work, "gif");
      fs.mkdirSync(gifFrames);
      execFileSync("ffmpeg", [...input, "-vf", "fps=12,scale=960:-1:flags=lanczos", path.join(gifFrames, "g%05d.png")]);
      const pngs = fs.readdirSync(gifFrames).sort().map((f) => path.join(gifFrames, f));
      execFileSync("gifski", ["--quiet", "--fps", "12", "--quality", "80", "--width", "960", "-o", `${stem}.gif`, ...pngs]);
      made.push(`${stem}.gif`);
    }
    fs.rmSync(work, { recursive: true, force: true });
    console.log(`${name} (${mode}): ${(t1 - t0).toFixed(1)} s, ${frames.length} frames`);
  }
}
await browser.close();
vite.kill();

const kb = (f) => `${Math.round(fs.statSync(f).size / 1024)} KB`;
for (const f of made) console.log(`  ${path.relative(ROOT, f)}  ${kb(f)}`);

if (INSTALL) {
  const docs = path.join(ROOT, "docs-site/docs/ligus/images/clips");
  const readme = path.join(ROOT, "assets/readme");
  fs.mkdirSync(docs, { recursive: true });
  for (const f of made) {
    const b = path.basename(f);
    if (b.endsWith(".gif")) fs.copyFileSync(f, path.join(readme, `clip-${b}`));
    else fs.copyFileSync(f, path.join(docs, b));
  }
  console.log(`installed into ${path.relative(ROOT, docs)} and ${path.relative(ROOT, readme)}`);
}
if (failed.length) {
  console.error(`failed: ${failed.join(", ")}`);
  process.exit(1);
}
process.exit(0);
