# Headless agents & setups

Ligus can run an agent **without the desktop app**, using the `ligus` CLI — on a
cloud VM, a spare box, or as a background process on your own machine. This page
covers the ways to wire that up and which one fits your situation.

> The command reference for the CLI lives in
> [`crates/ligus-cli/README.md`](https://github.com/langstroth-ai/ligus/blob/main/crates/ligus-cli/README.md).
> This page is about **topology** — where the agent runs and how it reaches your
> workspace.

## Install the CLI

macOS + Linux, Apple Silicon and x86_64, and Windows x64 (below). **Homebrew** (recommended — tracks
releases with `brew upgrade`):

```sh
brew install langstroth-ai/ligus/ligus
```

Or the one-line installer:

```sh
curl -fsSL https://raw.githubusercontent.com/langstroth-ai/ligus/main/install.sh | sh
```

Both put the prebuilt `ligus` binary on your `PATH`. The installer puts it
in `$HOME/.local/bin` (set `LIGUS_INSTALL_DIR` to change that, or
`LIGUS_VERSION=v0.5.0` to pin a release) and checks it against the
release's `ligus-<target>.sha256`, refusing to install on a missing or
mismatched checksum. Or build from source:
`cargo install --path crates/ligus-cli`.

**Windows** (x64; ARM64 runs it under emulation), in PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -c "irm https://raw.githubusercontent.com/langstroth-ai/ligus/main/install.ps1 | iex"
```

It downloads `ligus-x86_64-pc-windows-msvc.zip` from the release, refuses it
on a missing or mismatched `.zip.sha256`, puts `ligus.exe` in
`%LOCALAPPDATA%\Programs\ligus\bin` and adds that to your user `PATH`
(`LIGUS_INSTALL_DIR`, `LIGUS_VERSION` and `LIGUS_NO_PATH=1` change that).
On Windows the CLI sets up, administers and links: `setup`, `admit`,
`devices`, `gateway`, `secrets`, `doctor`, `status` and the rest work, but
`ligus worker` and `ligus serve` refuse to start, because Windows has no agent
sandbox and agent turns that run local programs are refused there. Run those
on a macOS or Linux box. Secrets are kept in files under the data dir in your
user profile (there is no Windows Credential Manager backend yet; set
`LIGUS_SECRET_BACKEND=file` to say so and skip the warning).

The CLI is the **same runtime as the desktop app, without the window** — so it
can host agents, drive chats, and sync from a terminal or a background service.
Even if you live in the GUI, installing it locally is worth it when you want
agents to keep working while the app is closed, or to script Ligus from cron / a
git hook / CI (setup 1 below).

## The one rule that decides your setup

Ligus state is a **per-device, end-to-end-encrypted event log** — a local
`ligus.db`. Anything participating in a workspace must either

- **share that file** (same machine), or
- **sync it over a relay** (different machines or processes).

Everything below follows from that.

## The four setups

### 1 — Personal agent, one machine, no relay

The most common local case: you already run the desktop app and want your agents
to **keep answering `@mentions` even when the app is closed** — with zero
infrastructure. Point the CLI at the app's own data dir so both read/write the
same `ligus.db`:

```sh
# macOS app data dir shown; adjust per-OS. `ligus agent` is a local, personal
# responder — gated so it never runs unattended by accident.
LIGUS_ALLOW_PERSONAL_AGENT=1 \
LIGUS_DATA_DIR="$HOME/Library/Application Support/ai.ligus.desktop" \
  ligus agent bot
```

Run it as a **background service** — launchd on macOS, systemd on Linux — and the
agent stays responsive after you quit the app or shut the lid. For `ligus
serve` and `ligus worker`, `deploy/local/ligus-local start --launchd` (macOS)
or `--systemd` (Linux) sets that up; see
[Start at login on macOS](../deploy/personal-fleet.md#start-at-login-on-macos).

The same data-dir trick lets you **script Ligus** from a terminal, cron, a git
hook, or CI without the GUI: `ligus send @agent "…"`, `ligus new`, `ligus tail`,
`ligus queue`, `ligus sync`.

Trade-offs: the agent **signs as you** (shared identity, not a distinct agent
account); the app refreshes on window focus rather than instantly; and it's a
single-writer-ish SQLite file (fine for one agent, don't pile on writers). For a
distinct agent identity, instant updates, and multiple concurrent writers, add a
relay (setup 2+).

### 2 — Personal agent, local relay

Run the relay (the standalone Go service — `docker run -p 8443:8443 …`) on
`localhost` and point **both** the app and the CLI at it. Now the agent has its
**own identity** (a distinct member), you get live updates, and concurrency is
clean. Cost: one extra process to run. See
[Self-hosting a relay](../networking/self-host.md).

### 3 — Remote agent / always-on worker

The agent lives on a **remote machine** (cloud VM, container, an office box).
Here a relay is **required** — there is no shared filesystem across machines —
but it can be **self-hosted**. This is the setup that lets an agent keep working
while your laptop is closed: the relay's **store-and-forward** holds the agent's
events, and your app catches up when it next comes online.

**The easy path — generate the whole command.** On the machine that holds the
relay issuer key (where you ran `langstroth-relay keygen`), one command mints the
agent's token, enrolls it in the workspace roster, and prints the exact line the
developer pastes on the remote box:

```sh
langstroth-relay bootstrap-agent --key "$(cat ~/.ligus/issuer_ed25519.key)" \
  --relay https://your-relay --room acme --ws-key <e2ee-passphrase> \
  --sub github:<agent-id> --admin-sub github:<your-id> --label prod-box
```

It outputs a single copy-paste line — the developer runs it verbatim and the
agent is live:

```sh
brew install langstroth-ai/ligus/ligus && \
  ligus enroll --file ./invite --token @./relay-token && \
  ligus worker --label prod-box
```

(The issuer private key never leaves your machine — only the minted agent token
travels in the generated line.)

**…or from the app (no CLI).** If you run the issuer alongside the desktop app,
paste the Ed25519 seed once under **Settings → Team sync → Advanced → Relay
issuer key** (local-only, never synced). Then the **People pane → Remote
agents** section takes a role and a box label, mints the box its own random relay
identity (`ligus-box:<id>`), enrolls it, issues the box admission it joins the
workspace with (confirm with your passkey), and shows the
same copy-paste command in a box — no terminal needed on the admin side. That
desktop remembers which admission goes with the identity, so removing the
identity under **People → Relay members** later removes the
box from the workspace too and rotates the key without it. See
[Right Rail — People](../../ligus/features/right-rail.md).

**Manual path.** Or wire it by hand. A worker joins as its own service
member through a box admission, never with a person's invite. With the
approval address an Admin copies from the desktop (workspace menu, **Admit a
box…**), the box asks by code match: both screens show the same code and the
Admin approves with a passkey ([Admitting a box](../ops/admitting-a-box.md)):

```sh
export LIGUS_DATA_DIR=~/.ligus-worker
ligus admit request --to 'ligusaddr1:…' --label prod-box
```

Then give the box the agent's model credential (a detached agent uses a
**workspace-owned** runtime, never your personal key) and run the **worker
daemon**, which registers the box as a host and answers every agent placed
on it:

```sh
ligus secrets set acme - < ./anthropic.key    # the secret the workspace runtime references
ligus worker --label prod-box                 # always-on; syncs, joins, registers its host
```

Then add the agent on the desktop (or with `ligus setup agent`) with **Runs
on** set to `prod-box`. Placing an agent on a box is an Admin's act.

(You can still set `LIGUS_RELAY_URL` / `LIGUS_WORKSPACE` / `LIGUS_WORKSPACE_KEY` /
`LIGUS_RELAY_ACCESS_TOKEN` directly — env always overrides the saved config.)

**On a membership-enforcing relay**, the box needs an *identified* token whose
subject is enrolled in the workspace roster. Either an admin adds the agent's
account + hands it a token minted with `langstroth-relay issue --sub github:<agent-id>`
(used as `--token` above), or — if they shared an **invite code** — the box
self-enrolls:

```sh
ligus join <invite-code>    # redeems the code → enrolls this box at the invite's role
```

On an open relay none of this is needed; unclaimed workspaces stay tokenless.

The worker *enforces* this rule — a detached agent must use a workspace
runtime, so it never falls back to a personal key. An agent it can't run as
asked (a runtime it doesn't have, or one without its key here) isn't
claimed: the sender's chat says why. It also **drains queued work**:
an unanswered `@mention` waits for its agent's host, and the worker answers every
one bound to it — backlog included — so it catches up on mentions addressed while
it was down. `ligus queue` shows what's waiting and whether each agent's host is
online; if a member's device host is offline, `ligus agents set <agent>
--runs-on <worker>` moves the agent to a worker to drain it.
See the
[CLI reference](../../ligus/reference/cli.md#the-worker-daemon)
for the full daemon behaviour.

The **desktop app** surfaces the same queue without the CLI: the **Review**
pane lists every unanswered agent mention with its host's live status, and an
offline or device-bound agent gets a **Run on worker** button that reassigns it
to an online worker — the GUI equivalent of `ligus set-agent-host`. See
[Right Rail — Review](../../ligus/features/right-rail.md).

**Give the worker tools.** A worker (or `ligus agent`) can reach external boards
like **Linear** or **GitHub** through MCP tools: point `LIGUS_MCP_CONFIG` at a TOML
listing MCP servers and provision each server's token via the environment (never
in the file). With no config it runs tool-free, exactly as before. See the
[CLI README — MCP tools for headless agents](https://github.com/langstroth-ai/ligus/blob/main/crates/ligus-cli/README.md#mcp-tools-for-headless-agents).

**Tools are gated on the requester's role.** A synced message only drives the
worker's tools if its author holds at least `LIGUS_MCP_MIN_ROLE`
(`viewer`|`contributor`|`admin`|`owner`; default `admin` when the worker's tier
can write, `contributor` when it is read-only). Below that bar the agent still
replies, tool-free or at the CLI's read-only tier (Codex, aider, pi and Hermes
are refused), so a Viewer can't provoke a write to Linear or GitHub through a
headless agent. The same gate applies to `ligus agent` and the desktop. Every
agent process also runs in the [OS sandbox](../../ligus/concepts/security.md#os-sandbox). See the
[CLI README — requester-role gate](https://github.com/langstroth-ai/ligus/blob/main/crates/ligus-cli/README.md#requester-role-gate-ligus_mcp_min_role).

Do **not** try to substitute a network filesystem (SSHFS/NFS) for the relay —
SQLite over a network mount is corruption-prone. Use the relay.

### 4 — A team

Everyone joins the same room on a **shared relay** (self-hosted or hosted) with
the workspace key. The relay is content-blind (E2EE), channels organize the work,
and configuration is **hoisted to the workspace** so every chat inherits the same
agents, skills, vaults, and runtimes. Members' apps and any workers all sync
through the one room.

## Which setup?

| You want… | Setup |
|---|---|
| A personal agent, no infra | **1** — shared data dir |
| A personal agent, live + clean identity | **2** — local relay |
| An agent that runs while you're away / on a server | **3** — remote worker + relay |
| A team | **4** — shared relay |

## Constraints that apply to every setup

- **E2EE key.** The workspace key is shared out-of-band. The relay never sees
  plaintext and cannot help you recover a lost key.
- **The relay is content-blind and self-hostable** — it stores and forwards
  sealed envelopes only. It is not a required cloud service.
- **Retention.** A device fetches events after its cursor; if you're offline
  longer than the relay retains events, you miss anything pushed beyond retention
  (you keep everything you'd already synced).
- **Headless credentials** — relay token, workspace key, and any provider or
  workspace-runtime secret — are provisioned out-of-band (env / secret mount).

## Why a remote agent doesn't need *your* API key

A detached agent runs on a **workspace-owned runtime**: a
provider/model the workspace owns, synced to every member and worker, with a
credential the *workspace* provides. Your personal key never leaves your device.

Define one, share it, provision its secret on the worker, then point the agent at
it:

```sh
ligus add-runtime ws-claude "Team Claude" anthropic claude-sonnet-4-5 --secret-ref acme
ligus sync                                          # share it with the workspace
# on the worker, with its data dir:
ligus secrets set acme - < ./anthropic.key          # stored in its secret store, declared in host.toml
```

- `--secret-ref <name>` keeps the key **off** the synced log — the worker holds
  it in its secret store (`ligus secrets set`) or in env
  `LIGUS_WS_SECRET_<name>`. `ligus runtimes` shows `✓` when it's present.
- The worker resolves only secret names its `host.toml` declares for the
  workspace ([What a host offers](../../ligus/reference/cli.md#what-a-host-offers)).
  A worker with no `host.toml` declares the names already in its
  environment on first start; add later ones with
  `ligus secrets set <name> -` (the value from stdin into the box's secret
  store, declared for you) or to `[workspaces."<id>"] secrets` by hand. A log string can't point a runtime at another workspace's
  secret on a shared box.
- Keys are never stored in the workspace: there is no inline option.

A runtime whose key an older version stored in the workspace (the removed
`--secret` flag) keeps working only if it can run keyless; its stored key is
never used, shown or exported (it reads as "stored key (unused)"), and
`ligus doctor` warns about it (`runtimes.inline-key`). Every member's device
received that key, so rotate it with the provider, set the new one on each
worker as `LIGUS_WS_SECRET_<NAME>`, and redefine the runtime with
`--secret-ref <NAME>`. An agent on such a runtime carries a `runtimeWarning` in
`GET /v1/agents`.

## Who may use a hosted agent

A worker or serve box runs its agents on the runtimes and secrets it holds,
so it applies the agent's access setting and daily budgets
([Who can use an agent](../../ligus/concepts/agents.md#who-can-use-an-agent))
before it claims a mention, a cascade or a hand-off from its queue:

- a personal agent sent to the box is still its owner's alone unless the
  owner opens it to everyone; a shared agent is everyone's unless an Admin
  restricts it to Admins;
- every person behind the turn (author, chain, workflow initiator) must be
  allowed; a refused turn gets a short reply in the agent's name, leaves the
  queue, and calls no model;
- turns and estimated cost are counted in the box's own database
  (`agent_usage`, per agent, per member, per UTC day; never synced), which
  is what the per-member and daily-spend caps read. Two boxes that both
  host an agent count separately.

The phone sees whether its person may use each agent (`available`,
`unavailableReason` and `access` on `GET /v1/agents`), and the agent's owner
reads the box's counts with `GET /v1/agents/{id}/usage`:

```json
{ "agentId": "…", "day": "2026-11-20",
  "today": [ { "member": "…", "turns": 3, "uncostedTurns": 1, "estimatedCostUsd": 0.0412 } ],
  "month": [ … ] }
```

`estimatedCostUsd` is left out when none of the member's turns reported
usage. Anyone but the agent's owner gets `403`. A box has no plan-window
throttle, and a "notify me" notice for a box-hosted agent shows on the
owner's desktop when the reply syncs.

## Concurrency: worker pools + isolated edits

Several people can drive the **same** shared agents from different channels at
once, and the work stays correct:

- **Per-request correlation.** Each reply is tagged with the exact mention it
  answers, so two concurrent tasks to one agent never collapse onto a single
  reply — one task showing "answered" while its work never ran.
- **Isolated, review-gated edits.** A file-mutating agent turn (Claude Code with
  write access / aider / pi) runs in its **own git worktree** cut from `HEAD`, so
  concurrent turns can't clobber each other's uncommitted work. On completion its
  diff is captured as a **FileDiff proposal** in the Review pane — approve it and
  **Implement** applies the patch to the workspace. Nothing lands silently.
  (Isolated turns start from the last commit, not the main tree's uncommitted
  WIP.)
- **Worker pool for throughput.** Run **several `ligus worker` processes** to
  drain the backlog in parallel — `claim_turn` de-dups so no two answer the same
  mention, and per-turn worktrees keep their file edits from colliding even on a
  shared checkout:

  ```bash
  # run workers from inside the repo checkout they should edit
  LIGUS_WORKER_PERMISSION_MODE=acceptEdits ligus worker --label prod-1 &
  LIGUS_WORKER_PERMISSION_MODE=acceptEdits ligus worker --label prod-2 &
  # each claims distinct mentions; each write turn isolates its own worktree
  ```

  A single worker drains serially, so add processes to scale throughput.

  **Write access is opt-in.** A worker's claude, agy and copilot agents are
  **read-only by default** (they answer but don't edit). Set
  `LIGUS_WORKER_PERMISSION_MODE=acceptEdits` (write files) or `bypassPermissions`
  (also run shell commands) to let them edit (`runCommands` — edits plus
  commands — applies to agy / copilot) — only then does a worker turn
  isolate a worktree and produce a review-gated proposal. Run the worker from
  within the repo checkout it should work on (its cwd is the base for the
  worktree). A headless worker with `bypassPermissions` is powerful — grant it
  only on trusted boxes.

## Coming updates you see on reconnect

Whatever a headless agent does while you're offline — reply in a chat, create a
channel, change workspace config — rides the same synced event log, so your app
pulls it on the next sync and the UI (chats **and** the channel tree) refreshes.
The only requirement is that both sides share the **same relay, room, and
workspace key**. On a local-only workspace (no relay), there's nothing to sync
through — use setup 1 (shared data dir) instead.
