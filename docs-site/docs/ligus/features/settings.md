# Settings

Ligus's Settings view has a **grouped, searchable sidebar** so the page
isn't one overwhelming scroll — only the active section mounts. The
groups are **You** ([Set up Ligus](set-up-ligus.md), Profile, Appearance),
**This workspace** (Folder & Git, Repositories, Code hosts, Team sync,
Passkeys & keys, Workspace rules, File attachments, Review, Guards,
Schedules), **Agents** (Models & runtimes, Tools & MCP, Permissions,
Sandbox), and **Advanced** (Updates & data, Diagnostics, Experimental,
Danger zone). A **Search settings** box at the top filters the nav by section
name *and* by the controls a section contains — typing `api key`,
`dark mode`, `relay`, or `bypass` jumps you to the right place.

Every section **applies its changes immediately** (no Save button).
Workspace-scoped config (runtimes, MCP servers) is written back to
`ligus.config.toml`; connection settings persist to a `settings.json` in
the app data dir; the theme is stored locally per device.

![Settings, Profile: linked accounts and My devices, with Add a computer (demo data)](../images/desktop-settings-profile-light.png#only-light){ width="800" loading=lazy }
![Settings, Profile: linked accounts and My devices, with Add a computer (demo data)](../images/desktop-settings-profile-dark.png#only-dark){ width="800" loading=lazy }

## Profile {#profile}

- **Profile** — your **display name**, an optional **picture** and your
  **git email** (the commit author for work an agent does on your behalf;
  members of your workspaces can see it). No provider signs you in. Your
  name and picture are your **profile** in every workspace you're in: a
  change shows for everyone, in past messages too. A picture is a PNG, JPEG
  or WebP of 16 KB at most (the desktop shrinks it for you). Change them on
  a desktop: a linked computer, a box or a phone can't.
- **Safety code** — the fingerprint of your account key, as eight groups of
  four hex characters, to compare out of band with people you invite. See
  [Identity & devices](../concepts/identity.md#safety-code).
- **Linked accounts** — optionally show the members of chosen workspaces
  that you are also someone on GitHub, GitLab, Codeberg, Forgejo or Gitea,
  proven with an SSH key the forge lists for you. Also
  here: **Contact forges to check linked identities** (on by default) and the
  self-managed forges this device may ask. See [Linked accounts](linked-identities.md).
- **My devices** — devices that act as you in this workspace. **Rename…**
  on a row names it; other members see the name only where **Show my device
  names here** (under **Privacy**) is on, else "one of *your* devices"
  ([Device names](linked-devices.md#device-names)). A box names itself after
  its `--label`, and a linked computer after its link request. **Revoke
  everywhere…** revokes a device in every workspace on this computer
  ([Revoke everywhere](linked-devices.md#revoke-everywhere)). A computer you approved that never redeemed its code says
  *Approved on …, it hasn't written anything yet* and offers **Remove**.
  Each device reads **pending**, **active**, **idle** or **revoked** (see
  [Device states](linked-devices.md#device-states)). **Add a computer**
  shows **Link a device** with a short code (`K7Q-4MX`): type it on the
  other computer (its first run, `lt`'s **Add to my devices**, or `ligus
  devices request --code`), check both screens show the same code, and
  confirm with your passkey, so it acts as you instead of as a separate
  member. The approval address and the paste are under **Can't type a
  code? Other ways to link**. See [Add a computer](linked-devices.md). A `ligus
  serve` box isn't added here: it joins as its own member (workspace menu →
  Admit a box).
  **Add a phone** shows a QR code that the phone app scans (**Settings → This
  phone → Add to my devices**); compare the fingerprint and confirm with your
  passkey. **Can't scan?** takes the phone's code as text instead. See
  [Add your phone](phone-app.md#add-this-phone).
- <span id="privacy"></span>**Privacy → Share typing status** (on by default) — show people in a chat
  when you're typing. Only that you're typing is shared, sealed under the
  workspace key; never what you type. Off, this device only ever says "not
  typing". The phone app has the same switch. See
  [Security](../../operate/security/index.md#encryption).
- **Privacy → Let members use @ligus on this device** (off by default) — in a
  chat with other people, let them use `@ligus`, which runs on this device
  and your account. Off, it answers only you. Not synced. See
  [Who can use your agents](agent-access.md#ligus-the-built-in-assistant).

## Appearance {#appearance}

- **Mode** — `Auto` (follows your OS light/dark setting, any platform),
  `Light`, or `Dark`.
- **Theme** — the accent family: **pollen** (the gold default),
  **studio** (neutral graphite), **harbor** (ocean blue), **meadow**
  (green), **slate** (cool, low-chroma blue-grey), or **obsidian**. Most
  themes have a light and a dark variant and the mode picks which;
  **obsidian is a true dark, monochrome theme** — a neutral near-black
  glass with an achromatic silver accent that stays dark regardless of
  the Mode toggle.
- **Import a theme… / Export current theme** — bring your own colours as
  a theme file (TOML or JSON, the same file lt reads), or save the theme in
  use as a starting file. Imported themes are listed under the palettes,
  with **Rename** and **Remove** in the row menu, and stay on this device.
  See [Themes](themes.md).
- **Density** — how much room rows, cards and messages take:
  **Compact** (shorter rows, tighter turns, a slightly smaller message
  body), **Comfortable** (the default) or **Spacious** (taller rows, more
  space between turns). Stored on this device. It is separate from zoom
  (⌘+ and ⌘−), which scales everything.

## Folder & Git {#folder-git}

Each workspace links to a **folder on this device** — its code directory,
which drives the Code view, the Diff canvas, and git integration. Set it
with the **Choose folder…** button (a native OS directory picker) or by
typing/pasting a path. The section also shows a one-line git status
(current **branch** + **changed-file count**) and an **Open in editor**
shortcut.

**Workspace home** below it shows the relay and base branch an Admin
published as the workspace's home, and where this device differs (then
[Set up Ligus](set-up-ligus.md#the-rows) shows a row too). An Admin
publishes this device's setup as home from there; it shares the relay
address and branch name, never a token or passphrase.

The folder link is **per workspace and local to this device** — it's
never synced, so teammates in the same workspace each point it at their
own clone. Switching workspaces switches the folder the editor/terminal/
Diff and agents operate on; a workspace you haven't linked yet shows a
**link-a-folder** prompt in the Code/Diff canvas (you can still chat,
review, and drive remote agents while it's unlinked). See
[Workspaces](../concepts/workspaces.md#code-directories-per-chat-worktrees)
and [Git integration](git.md).

## Team sync {#team-sync}

Everything needed to share a workspace, editable at runtime (applied
within a few seconds, no restart). Teams are normally created/joined
from the **workspace rail's ＋ button** (which generates the room, key,
and a shareable code); this tab is the manual/advanced surface and the
relay configuration:

- **Relay URL** — peers on the same relay + room converge. Blank =
  local-only. Use the **https base origin** (e.g. `https://relay.example`)
  — no `/v1` suffix, no `wss://`. **Use the community relay** fills in
  `https://relay.langstroth.ai`, the free, best-effort
  [community relay](../../operate/networking/community-relay.md).
- **Relay access token** — needed for a relay that gates access with
  tokens, and to claim a workspace on a relay with membership on: there the
  token has to name your account (an `hrt1` token with a `sub`, see
  [Claiming a workspace](../../operate/ops/server-side-membership.md#claiming-a-workspace)).
  Leave it blank otherwise (the default).
  Sent as a bearer on every relay request; never echoed back. If your
  token was issued as `name:token`, either form works — Ligus sends just
  the token part.
- **Test connection** — actually hits the relay and reports
  **Connected**, **Unauthorized** (reached it, token rejected), or
  **Unreachable**. The status card above it only means a URL is
  *configured*; the probe is the source of truth for whether it works.

Under **Advanced — set room & key by hand**:

- **Room** + **Workspace key** — the room id and the shared passphrase
  → end-to-end encryption; the relay sees only ciphertext (status shows
  `🔒 encrypted`).
- **Relay issuer key** — an Ed25519 seed (64-hex) that lets you **mint
  agent identity tokens locally** for the People pane's *Add a remote
  agent* flow. It's stored on this device only and never leaves it; the
  field shows `✓ set` once configured (enter a new value to replace it).
  See [Remote agents](#remote-agents-people-pane).

See [Self-hosting a relay](../../operate/networking/self-host.md) and the
[team deployment guide](../../operate/ops/deployment.md).

### Organization sign-in {#org-sign-in}

If your organization runs langstroth-auth, sign in with your company account
instead of pasting a relay token: paste the sign-in address your admin gave
you, then enter the code it shows on the sign-in page. This only lets you
reach the relay. To join a workspace, an Admin still adds you as a member.
**Sign out** is in the row's menu. See
[Signing in to an organization's relay](../reference/cli.md#signing-in-to-an-organizations-relay).

### Relay access tokens {#relay-access-tokens}

Ligus doesn't manage relay users or tokens. If your relay requires an
access token, the relay operator issues one (see
[Self-hosting a relay](../../operate/networking/self-host.md)) and you
paste it into the **Relay access token** field above.

## Workspace rules

What every device accepts on this workspace. Below rules 5 the Owner sees
**Upgrade workspace rules**: the readiness list (devices on Ligus before
0.6 by name and build, which go read-only there; from rules 3, also agents
whose host wouldn't count, members with no account and model server
addresses kept on the workspace), **What changes** behind a disclosure, and
one button that asks for the passkey once and can't be undone. Other members
see the rules version and that the Owner can upgrade it. On rules 4 and
later, agents that still name a runtime are listed with **Pin**. Below
that, on any rules version, **Review rules by path**: Stricter review or
Lighter review for a folder, file or glob. See
[Workspace rules](workspace-rules.md).

## Schedules

Define **scheduled agents** — recurring runs that kick off a chat turn
on a cron-like schedule without you present. Each schedule has a
**label**, the **prompt** to send each run, a cadence (**Every**
interval or **Daily at** a time), and an optional runtime to pin it to
(defaults to the chat's primary runtime). See
[Scheduled agents](scheduling.md) for the full walkthrough.

## Models & runtimes {#models-runtimes}

LLM access is organized as a hierarchy:

- **Providers** — `anthropic`, `openAI`, `openRouter`, `ollama`,
  `azure` (Azure OpenAI), `custom`, plus the CLI coding agents: `claude`
  (**Claude Code**), `pi`, `aider`, **Codex** (OpenAI's `codex exec`),
  **Google Antigravity** (`agy`), **GitHub Copilot** (`copilot`), and
  **Hermes** (any stdin-driven CLI — set the executable + flags on the
  runtime). API providers hold their **own API key** and optional base URL
  (so multiple providers can have distinct keys, including any generic
  OpenAI-compatible endpoint); the CLI agents use their own login and need
  no key.
- **Models (runtimes)** — a model on a provider (id + capability flags).
  The model field offers the harness's own list and says when a typed
  model isn't on a complete one; a chat can also pick its model from the
  route pill ([Picking the model for a chat](../getting-started/configuring-a-runtime.md#pick-a-model)).
  The add form includes an optional **Context window in tokens** — set
  it for Ollama/custom models whose window Ligus can't infer from the
  name; the [context planner](voice-and-slash.md) budgets against it.
  Ollama runtimes add **Keep alive** (how long the server keeps the
  model loaded) and **Let the model think** (reasoning models: the
  chain of thought streams live but never lands in the transcript).
- **Models panel (Ollama)** — each Ollama runtime row has a **Models**
  panel showing what is installed on that server (parameters, quant,
  size, a *loaded* badge with the context window it is loaded at).
  **Pull** a new tag or **Update** an installed one with per-layer
  progress, **Cancel** a pull (the server keeps downloaded layers, so a
  retry resumes), **Remove** a model, or **Use** one to point the
  runtime at it — no ssh + `ollama pull` needed.
- **Agents**: **Add an agent** opens the one-step sheet (name, what
  answers, model, where it runs). The workspace's agents are in each chat's
  **Tools** pane. Saved agent templates from older versions are no longer
  shown.
- **List this computer's tools** and **Run other people's agents on this
  computer**: see [below](#list-tools).
- **Prompt templates**: see [below](#prompt-templates).

The default runtime is the **`claude` CLI** — no API key needed, it uses
your Claude subscription. See
[Runtimes and models](../getting-started/configuring-a-runtime.md).

### List this computer's tools {#list-tools}

On by default. Your own computers say which coding tools, gateways and
model servers they have, and whether each is signed in, so the people you
work with can place agents there. Only names and kinds are listed, never an
address, account or key. Off, this computer lists none (or set
`list_tools = false` in the data dir's `host.toml`). Workers and boxes
always list theirs.

### Run other people's agents on this computer {#run-others-agents}

Off by default. An agent someone else placed on your computer runs here only
with this on, on this computer's tools and sign-ins; while it's off, their
chat says the agent can't run here. It is `run_others_agents` in
`host.toml`. Workers and boxes run any agent placed on them.

### Prompt templates {#prompt-templates}

Reusable prompts you drop into the composer from its `/` menu. They're
stored on this device and aren't shared with the workspace.

### Detect my setup {#detect-my-setup}

**Detect** (then **Re-scan**) sweeps the machine for providers that
would answer right now — a running Ollama, CLI agents already on your
`PATH` (`claude`, `codex`, `aider`, …), and API keys present in the
environment — and offers to add each with one click, so a fresh install
is usable without hand-typing config.

### Subscription CLIs {#subscription-clis}

The **Subscription CLIs** panel (under **LLM providers**) looks for the
Google Antigravity CLI (`agy`) and the GitHub Copilot CLI (`copilot`), so
a Google AI Pro / Ultra or Copilot subscription can drive a runtime. For
each it shows **not installed** (with the install command) or the installed
version and sign-in state: **signed in**, **not signed in** (with the
command to run in a terminal: `agy` or `copilot login`), or **sign-in not
checked**. Antigravity's Google sign-in lives in the OS keychain, so it
reads *not checked* until you click **Check Google sign-in**, which runs the
read-only `agy models`. **Add runtime** adds a keyless runtime in one
click, optionally with a model. A `gemini` binary is listed only to explain
that Gemini CLI no longer serves Google AI Pro / Ultra sign-ins. See
[Runtimes and models](../getting-started/configuring-a-runtime.md#subscription-clis-google-antigravity-and-github-copilot).

### Testing a provider or model

- On a provider row, **Test** makes a real call and reports whether the
  stored key/endpoint actually works.
- In the add-model form, **Test** validates the just-typed key/base URL
  *before* you save, and **Add model** then registers a ready-to-use
  runtime for that model.

### Portable config {#portable-config}

**Export** dumps this machine's runtimes + MCP setup as a `ligus.toml`
you can copy to another device or share with a teammate; **Import**
stamps a pasted `ligus.toml` onto this machine (**additive** — it adds
what's missing and never deletes what you already have). No API keys or
tokens are included: a runtime records only the env var its key is read
from. Agents aren't part of it; add them with **Add an agent**. An older
export's agents are skipped on import.

### Context commands {#context-commands}

The instructions behind `/summarize` and `/compact` are editable here —
blank uses the built-in default (shown as the placeholder). The
`/summarize` instruction also guides the automatic summarization of
overflowed history. See
[Managing context](voice-and-slash.md#customizing-the-instructions).

## Tools & MCP

Install / enable / remove **Model Context Protocol (MCP) servers**. An
installed server stays **inert until you enable it** — enabling is what
launches the command or opens the connection, and only enabled servers
expose their tools to agents. Two transports: `stdio` (Ligus spawns the
binary) and `http`. See [MCP servers](../addons/mcp.md).

## Permissions {#permissions}

How agents are allowed to touch files — and this differs **per agent
type** (Claude Code is not the only agent that edits files):

- **`claude` permission mode** — `Read-only` (default; proposes edits
  but blocks writes), **Edit files** (can write files), **Edit files & run
  commands** (also build, test and git through the shell), or **Bypass all
  permissions** (edits, commands and every tool). Injected as
  `--permission-mode` into the `claude` CLI, which runs headless and
  can't show an interactive prompt. Because bypass mode grants
  unattended file **and** shell execution, switching into it pops a
  **confirmation dialog** first — the same friction a data reset gets.
- **`agy` and `copilot`** (the subscription CLIs) follow the same setting,
  mapped to each CLI's own flags; anything a tier doesn't grant is denied,
  since there's no one to prompt. See
  [Bring-your-own agents](../addons/byo-agents.md#subscription-clis-google-antigravity-and-github-copilot)
  for the exact flags.
- **aider / pi** gate via their own flags.
- **API/MCP-backed agents** can only call the MCP tools you've
  **enabled** on the Tools & MCP tab — an installed-but-disabled server
  is inert, so nothing runs until you turn it on.

### macOS file access {#macos-file-access}

On a Mac, agents run local CLIs (Claude Code, Codex and others) that read
your workspace files. macOS counts that access as Ligus's, and may put up a
folder-permission prompt that a turn waits on without saying so. Grant Ligus
**Full Disk Access** (**Open Full Disk Access settings**) so turns don't
stall. A copy running from a temporary location (App Translocation) or
still carrying the download quarantine flag can't keep the grant: move
Ligus to `/Applications`, or install it with Homebrew.

<a id="flow"></a>

## Review and experimental options

Per-device choices (workers and `ligus serve` use the defaults):

- **Settings → Review → When reviews back up**: the queue limit (5) that
  shows a line at the top of Review, and **Ask agents to finish open work
  first when the queue is full** (on). The long-wait time (2 h) is under
  **More options**. See [When reviews back up](approvals.md#when-reviews-back-up).
- **Settings → Review → Working notes**: **Show working notes to agents**
  (on). See [Working notes](working-notes.md).
- **Settings → Experimental → Automatic assignment** (off). See
  [Experimental: automatic assignment](experimental-assignment.md).

A workspace setting, not a device one: **Settings → Workspace rules →
Review rules by path** (Admins change it). See
[Review rules by path](workspace-rules.md#review-rules-by-path). The
workspace home is in **Settings → Folder & Git**.

Hand-offs are always recorded, and worktree reuse is always on: neither has
a setting any more.

## Updates & data

- **Check for updates** — reports the version you're on and checks
  whether a newer **signed** build is available, then installs it.  When an
  in-place update can't be applied, Ligus links to the release on GitHub
  instead. A newer release also shows as **Update available** in the status
  bar; click it for **Download**, **Later** (until the next launch) or
  **Skip this version**.
- **Export data** — download a copy of this device's local data.

## Diagnostics {#diagnostics}

Open the **log file** (structured logs plus panics) — useful when
something misbehaves silently. Set `LIGUS_LOG=debug` in the environment
before launching for verbose output while you're chasing an issue.

## Danger zone

**Reset local data** wipes this device's chats, identity, keys,
settings, and workspaces, then relaunches Ligus fresh. It's the supported
way to start over — uninstalling leaves data behind. See
[Reset local data](../getting-started/first-launch.md#reset-local-data)
for the per-OS data directories.

## Remote agents (People pane) {#remote-agents-people-pane}

Not a Settings tab, but the counterpart to the **Relay issuer key**
above: the right rail's **People** pane has **Add a remote agent…** in its
**⋯** menu (shown once a relay is connected), and lists boxes and workers
under **Members → Boxes**. A box on an older release shows one grey line
there, such as "0.4.1 → 0.5.0 available · how": **how** says to run
`ligus-local upgrade` on the box. Enroll a remote agent by handle and
Ligus **generates the exact command** — with the relay URL, room, a
minted agent token, and workspace credentials filled in — for a
developer to copy and run on the agent's box. Detached agents run on
**workspace credentials**, never a personal API key. See
[Headless agents](../../operate/concepts/headless-agents.md).

## Notes

- **Reopens where you left off.** Quit and relaunch, and each workspace
  opens the chat you last had open there, in the mode you left it in
  (Chat, Diff or Code). In Code, that chat's open files come back with
  the active tab and the cursor and scroll position; a file that has
  since been deleted is skipped. The Inbox or Friends view comes back
  too; Settings doesn't. This is remembered on this device only (chat
  ids, file paths and modes, never file contents or messages), and
  **Reset local data** forgets it. If the chat was archived or deleted,
  Ligus opens the workspace's most recent chat instead.
- New chats are **auto-titled** from the opening exchange using the
  chat's primary runtime — no setting required. Rename any chat with the
  ✎ pencil next to its title.
- **System tray / menu bar** — the tray icon's menu jumps straight to
  **People**, **Team & Relay Sync** (this page's Team sync tab), and
  **Settings**, besides showing/quitting the app. Its tooltip says how many
  things need you ("Ligus · 2 need you"), the same number as the
  [Inbox](inbox.md).
- **Command palette** — **⌘K** finds anything by typing part of it (the
  match is fuzzy, so "nw ch" finds "New chat"): chats, workspaces,
  settings tabs, panes, proposals waiting on a decision (**Review "…"**),
  the workspace's agents (**@name** starts a message to it), **Add a
  phone…**, **Open Inbox**, **Recent errors** and **Keyboard shortcuts**.
  With nothing typed it lists what you ran recently, then what needs you,
  then everything else; what you ran recently also ranks higher as you
  type.
- **Keyboard shortcuts** — **⌘/** (or "Keyboard shortcuts" in the
  palette) opens a sheet of every shortcut, grouped General, Chat, Panes,
  View and Code. It's built from the same list the keys use, so it is
  always current. **⌘⌥1** to **⌘⌥9** open the nine panes, and **Esc** stops
  a running turn unless you're typing in a field with text in it (your
  draft is never touched). On Windows and Linux, ⌘ is Ctrl and ⌥ is Alt.
- **Tooltips** — buttons and controls show a short themed tooltip on
  hover and when they get keyboard focus, with the shortcut as a small key
  chip where there is one. Menus (such as the **⋯** more-actions menus)
  work from the keyboard: arrow keys to move, Enter to pick, Esc to close.
- **Focus mode** — **⌘.** (or "Focus mode" in the ⌘K palette) hides
  everything but the chat and the message box: the workspace rail, the
  sidebar, the tools rail and the status bar. A lockdown or Guarded mode
  banner still shows. The chat header keeps one quiet "N need you" badge
  that opens the [Inbox](inbox.md), and **Leave focus**. Press **⌘.** again
  to bring everything back as it was; **⌘B**, **⌘J** or opening a pane also
  leaves focus mode. Focus mode lasts until you leave it or restart.
- **Sidebar and tools rail** — collapse the sidebar with **⌘B** (or the
  panel button at the bottom of the workspace rail) and the tools rail with
  **⌘J** (or the **Tools** button in the chat header). Both persist across
  restarts, and both live in the ⌘K palette as "Toggle sidebar" / "Toggle
  tools rail".
- Workspace config round-trips through the TOML encoder, so hand-edited
  and GUI-edited `ligus.config.toml` files stay compatible (comments
  aren't preserved). See
  [`ligus.config.toml` reference](../../operate/reference/config-toml.md).
