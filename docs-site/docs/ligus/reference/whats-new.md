# What's new

Changes in each release, newest first, with links to where each is documented.
Full release notes are on the
[GitHub releases page](https://github.com/langstroth-ai/ligus/releases).

## 0.7.0

Quantum-safe keys. The workspace key travels sealed with ML-KEM-768 as well
as X25519, an Admin can require it, and the phone's connection to the box is
keyed with a pre-shared key from pairing. Update every device, the box and
the phone app, and don't roll a device back afterwards.

### Added

- **Workspace keys are sealed quantum-safe.** A rotated key, and the key a
  box, a computer or a direct message receives, is sealed to each device
  with X25519 and ML-KEM-768 together, so a copy recorded on the relay today
  stays closed against a future quantum computer. Devices on 0.7 publish
  their post-quantum key on their own. See [Quantum-safe key
  delivery](../concepts/security.md#quantum-safe-key-delivery).
- **Require quantum-safe key delivery** (Admins, **Settings → Passkeys &
  keys**). It waits until every device has a post-quantum key, then rotates
  the key and records the setting, each with a passkey. While it is on,
  devices on an older Ligus get no new keys and can't be admitted or linked,
  and a key sealed the old way is refused. **My devices** marks your own
  devices that still need the update.
- **The phone's connection is quantum-safe.** Sessions between the phone app
  and the box use a pre-shared key from pairing as well as X25519, on the
  relay and the direct path. Paired phones switch on their own, without
  re-pairing, and the box doesn't let them fall back. With the setting on, a
  box gives invites, codes and tokens only over such a session.

### Upgrading

- Once a device runs 0.7, don't roll it back: an older Ligus can't open the
  new seals and stops getting new keys. On Kubernetes, roll every pod to
  0.7 before turning on the setting ([Upgrades](../../operate/deploy/kubernetes.md#upgrades)).

## 0.6.1

A desktop freeze fixed, and the model a gateway picked shown on each reply.
Update the desktop app; update a box for the model name on agents that run
there.

### Fixed

- **No freeze while the desktop waits for your passkey.** Adding an agent
  that runs on another device, and other changes that ask for your passkey,
  could lock the window with the passkey dialog stuck on screen until the
  wait gave up three minutes later. Five small background requests waited
  on the change in progress on the app's main thread, so the system dialog
  could never finish. They now run in the background.
- **A reply shows the model a gateway's `auto` picked.** An agent whose
  model is a gateway's `auto` (or a router's `…/auto`) showed "auto" under
  every reply; it now shows the model the gateway says answered. Other
  models show as before, and older replies keep "auto". See [Model
  gateways](../../operate/deploy/model-gateways.md).

## 0.6.0

The everyday rough edges, smoothed. The phone's direct path on your network
is encrypted, dearth mode is now Guarded mode, and Flow moved into the
places you already look. Agents can open the links you send, use your
GitHub login and ask for access on a card. You can revoke a device in every
workspace at once. New workspaces start on rules 5. Update the box and every device first.

### Added

- **Links you send are allowed for that turn.** When your own message
  contains a link, the agent can open it: the turn's sandbox allows exactly
  those hosts (and their `www.` twin) on port 443, Claude Code's web fetch
  is approved for them, and the chat shows one quiet line such as *Allowed
  amazon.com for this turn (you linked it)*. Only public addresses, only
  your own message, never under Guarded mode or a lockdown. See [Links you
  send](../concepts/security.md#linked-hosts).
- **Let agents use my GitHub login on this device.** A switch in
  **Settings → Code hosts** (on a box, `LIGUS_SANDBOX_GITHUB_LOGIN=1`), off
  by default: `gh`, `git push` and GitHub API calls work in turns you start,
  with your GitHub login, and the agent never sees the token. See [Let
  agents use your GitHub login](../features/code-hosts.md#github-login).
- **A `github` network preset** for reading GitHub without npm, crates.io
  and PyPI. `package-registries` still includes GitHub. See [Egress
  presets](../concepts/security.md#egress-presets).
- **Agents ask for access on a card.** When the sandbox blocks a site an
  agent needs, it asks with `ligus_request_access`: one exact public host, a
  network preset or read-only GitHub, with a short reason. Ligus checks the
  request first (no private or local addresses, IP addresses, wildcards,
  telemetry, paste sites, tunnels, webhook catchers, shorteners or dynamic
  DNS), then shows the person who started the turn an access card: **Allow
  for this turn**, **Allow for this chat** (that agent's turns you start,
  on that machine, 7 days at most) or **Not now**, with a 2-second hold, or
  your passkey for a host the agent found itself; Face ID on the phone.
  What you allow works at once, public addresses only, and a revoke takes
  it back at once. See [Agents asking for
  access](../concepts/security.md#access-requests).
- **Settings → Guards → Access you've given agents** lists your grants with
  Revoke, and the grants your device applies for others. **Accept access
  grants from people using my agents** (off by default;
  `LIGUS_ACCESS_GRANTS=accept` on a box) decides whether a teammate's turn
  on your machine can be granted anything. On the command line: `ligus
  access list | revoke | drop`, and `GET` and `DELETE /v1/access-grants` on
  `ligus serve` for the phone.
- **Revoke a device everywhere.** In **Settings → Profile → My devices**,
  **Revoke everywhere…** lists every workspace on this computer where the
  device is yours and revokes it in each, one passkey per workspace ("in
  “Beta” (2 of 3)"). Each workspace shows revoked, waiting for the relay
  (Ligus keeps sending it; **Retry** sends it now) or not revoked
  (**Retry**). A device revoked in some workspaces and still active in
  others shows **Finish revoking**. A revoked device keeps what it already
  read: rotate the workspace key to cut that. `ligus devices revoke` does
  the same from a terminal, with your passkey (handed off to your desktop or
  phone) or your recovery key; exit 7 means it's written but not on the
  relay yet (`ligus sync`). See
  [Revoke everywhere](../features/linked-devices.md#revoke-everywhere).
- **Show my device names here.** In **Settings → Profile → Privacy**, per
  workspace. Off, other members see "one of Mike's devices" and the name
  stays on your devices. It's on while you're the workspace's only person
  and off once anyone else is in it, unless you choose. Names used before
  stay in older history. See
  [Device names](../features/linked-devices.md#device-names).
- **Sync my fork.** When you work through your own fork, Ligus now keeps
  the fork's default branch on GitHub (or another code host) current with
  the parent project, like GitHub's Sync fork: on the desktop (**Settings →
  Repositories**, a fork checkout's menu), with `ligus repos sync-fork
  <repo>`, and from the phone through your box
  (`POST /v1/chats/:id/repo/sync-fork`, next to Pull latest). It only
  fast-forwards: if your fork's branch has commits the parent doesn't, it
  changes nothing and says so. It pushes only to your fork. A box can also
  do it on a schedule you set (`ligus repos sync-fork <repo> --every 1d`, or
  from the phone). See
  [Keeping your fork current](../../operate/ops/serve-repos.md#keeping-your-fork-current).
- **Reopens where you left off.** After a relaunch, each workspace opens
  the chat you last had open there, in the mode you left it in (Chat, Diff
  or Code), and Code brings back that chat's open files, active tab and
  cursor. Files that have since gone are skipped quietly. See
  [Settings → Notes](../features/settings.md#notes).
- **The `ligus` CLI on Windows.** Releases now ship
  `ligus-x86_64-pc-windows-msvc.zip` with its `.sha256`, and a PowerShell
  one-liner installs it: `powershell -ExecutionPolicy Bypass -c "irm
  https://raw.githubusercontent.com/langstroth-ai/ligus/main/install.ps1 |
  iex"`. Setup, admin, gateways, secrets and devices commands work, so a
  Windows desktop has a CLI next to it. Agent turns that run local programs
  still don't run on Windows (no agent sandbox): `ligus worker` and `ligus
  serve` refuse to start there and say to run them on a macOS or Linux box.
  See [Install the CLI](../../operate/concepts/headless-agents.md#install-the-cli).
- **The fix for Ubuntu's AppArmor user-namespace restriction, printed for
  your host.** On Ubuntu 23.10+ and 24.04, AppArmor keeps bubblewrap from
  creating namespaces and Ligus falls back to its Landlock tier. Ligus now
  says when that is the cause, and `ligus doctor --sandbox` (check
  `sandbox.apparmor`, also in `--json`) and **Settings → Set up → Sandbox**
  show the fix: an AppArmor profile for the bwrap binary alone that grants
  user namespaces, and the `sudo apparmor_parser -r` that loads it (or only
  the load, when a bwrap profile is there but not loaded). Restart Ligus
  after applying it. The bubblewrap tier gives each turn its own network
  namespace, so **May run local servers** works there. Ligus only reads
  the sysctl and `/etc/apparmor.d`; it never changes AppArmor or runs
  `sudo`. See [AppArmor profile](../../operate/ops/linux-sandbox.md#apparmor-profile).

### Changed

- **Dearth mode is now Guarded mode.** Same switch, plainer name: Settings →
  Guards shows a **Guarded mode · Off** card with one **Turn on** button and
  the effects as a short list. In a workspace with one Admin it says first
  that no one new can join while it's on, with **Add a second Admin**. The
  banner reads **Guarded mode is on**, on the desktop and the phone, and
  refusals that used to say the workspace was "in lockdown" now say Guarded
  mode is on, so they no longer read like a
  [chat lockdown](../features/guards.md#chat-lockdown). The CLI's help and
  exit-code 6 text say Guarded mode or a chat lockdown too. Settings, events
  and `LIGUS_*` names don't change. See
  [Guarded mode](../features/guards.md#guarded-mode).
- **Flow is spread into the places you already look.** The Flow pane and
  its settings page are gone; an old link to either opens Review.
  Hand-offs are one quiet line under the message ("→ @scout · test ·
  2 files · tests passed · notes ▸"). The top of **Review** says when
  changes back up, with a one-click **Ask reviewers**, and lists
  **Unassigned work** (failing tests and Please review notes) to hand to an
  agent from its **⋯**. Marks are now **Working on**, **Don't touch** and
  **Please review** notes, shown as a dot on the file in the file tree and
  editor tab, as a line in their chat, and under Review. Path zones are
  **Review rules by path** in Settings → Workspace rules. The queue limit
  and **Ask agents to finish open work first when the queue is full** are
  in Settings → Review. The workspace home is in Settings → Folder & Git,
  and Set up Ligus shows a row when this device's relay or base branch
  differs from it. A full review queue no longer posts a note in the chat.
  See [Review: what waits for you](../features/approvals.md),
  [Working notes](../features/working-notes.md) and
  [Where Flow went](../features/flow.md).
- **Automatic assignment is an experiment, off by default.** Picking an
  agent for a message that names nobody (once "routing", with its shadow
  mode) is under **Settings → Experimental**, off for everyone, and records
  nothing while off. When on, each reply it picked says so, and its
  reports show there. See
  [Experimental: automatic assignment](../features/experimental-assignment.md).
- **Hand-off notes and working notes reach agents wherever they run**,
  including workers and `ligus serve`, and worktree reuse is always on
  there too (no setting).
- **Agents read working notes, hand-offs and open questions** with the
  `ligus_read_board` tool; its description now says so. Tool ids are
  unchanged, but the frozen [Ligus MCP](../addons/ligus-mcp.md) schema for
  this release has a new digest because that description changed.
- **Setup won't place agy where it can't run.** Google Antigravity (`agy`)
  runs only on a Linux host with the bubblewrap sandbox. Add an agent, Runs
  on…, `ligus setup agent` and lt now dim a Mac or a Landlock-only Linux
  host for an agy agent, with the reason, and refuse it with the fix: place
  it on a Linux host with bubblewrap, or pick another harness. An agy agent
  already placed on such a host shows one quiet line with **Move it…**, and
  `ligus doctor --sandbox` on a Landlock-only host says how to get
  bubblewrap. See [Where agy can run](../addons/byo-agents.md#where-agy-runs).
- **People shows one members list, grouped by owner.** **You** has your
  name and role as your profile shows it, with your devices nested under
  it, each with a status dot and "runs @agent" when agents run there.
  **Boxes** lists each box once ("home-server · online · offers rdna"),
  with its role in its **⋯** menu, and **Other people** has each person
  with their devices. The separate Workers & hosts list and the
  "device", "worker" and "service" tags are gone, and the relay
  membership note is a **?** by the title, shown only in a team on a
  relay that doesn't check membership. See
  [Right rail](../features/right-rail.md).
- **Devices are named for what they are.** New computers are "Mac",
  "Windows PC" or "Linux box", lt is "lt on Mac", the CLI "ligus on Mac", a
  `ligus serve` box without `--label` "Linux box", and a phone "iPhone":
  never the computer's host name or Sharing name. Name a computer on the
  link screen, or rename any device later.
- **The rules readiness list doesn't name other people's devices.**
  Settings → Workspace rules says "2 of Ben's devices are on 0.4.1"; your
  own devices and boxes keep their names.
- **Every "?" links to its docs.** The explanation behind each "?" in the
  desktop app now ends with **Learn more →**, which opens the matching
  section of these docs; clicking the "?" opens it too. `lt` and the phone
  app show the same links. See [Right Rail](../features/right-rail.md).
- **Reply to an agent's question from the message box.** On a question
  card, **Reply…** now moves you to the chat's message box with a small
  "Replying to Ligus's question" chip; what you send there answers the
  question, and ✕ on the chip cancels. See
  [Agent questions](../features/agent-questions.md#the-card).
- **No autocorrect or spell-check in text fields.** The desktop's text
  fields no longer autocorrect, capitalize or underline words, and macOS's
  smart quotes, smart dashes and text replacement are off in the app, so
  code, paths, @mentions and model names stay exactly as you typed them.
- **Web search works in Claude Code turns** whenever the chat's network
  isn't restricted (it runs on Anthropic's side). Web fetch is approved for
  exactly the hosts the turn's sandbox lets through; before, both were
  offered but always refused.
- **Agents ask for access instead of coaching you on secrets.** They're
  told the real options (send the link, a network preset, the GitHub login
  switch) and never to suggest copying a token or exporting one. The
  "sandbox blocked" note names the `github` preset when GitHub was blocked,
  and suggests sending the link otherwise. The security page now says what
  "open" egress means: agents reach their model, the chat's MCP servers,
  your presets and the links you send, not the whole internet.
- **The CLI's built-in help matches 0.5 and later.** `ligus help setup`,
  `help agents`, `help worker` and `help agents-guide` add an agent in one
  step (`ligus setup agent --name … --source … --runs-on …`); `help box` and
  `help worker` ask to join by code match (`ligus admit request --to`) and
  keep the paste as the fallback; keys are kept with `ligus secrets set
  NAME -`. A test now checks that every command's usage lines, flags and
  examples agree. See [CLI reference](cli.md).
- **The relay docs and the Kubernetes chart follow relay 0.5.** The
  `ligus` chart's relay dependency, `ligus-k8s` and the Kubernetes check now
  pin langstroth-relay 0.5.0. Self-hosting a relay covers approval
  mailboxes and short link codes, attachment renewal and the relay's
  built-in backups and `langstroth-relay restore`. See
  [Self-hosting a relay](../../operate/networking/self-host.md#approval-mailboxes)
  and [Kubernetes](../../operate/deploy/kubernetes.md).

### Removed

- **Take queued stages when idle.** Use **Run here this time** on a queued
  turn instead.

### Fixed

- **An agent on your other device that doesn't pick a turn up now says so.**
  When you message an agent placed on another of your devices and that
  device is online but hasn't taken the turn after about half a minute, the
  line under your message reads "@agy runs on lt on MacBook Air, which is
  online but hasn't picked this up yet", with **Run here this time**.
  Before, nothing showed.
- **A sent message no longer comes back into the message box.** When a
  turn failed after you'd sent its message, the desktop put the message back
  in the box as if it had never been sent. Once a message is sent it stays
  sent.
- **A written answer to a question shows its words**, instead of "Mike
  answered · 8:46 AM" with nothing after it.
- **Set up Ligus's Upgrade for workspace rules opens Workspace rules**, not
  Settings → Passkeys & keys.
- **Claude Code turns no longer fail when its sign-in needs refreshing.**
  The sandbox now lets Claude Code reach `platform.claude.com`, where its
  sign-in token is refreshed; its telemetry hosts stay blocked.
- **A failed turn always says why.** When a CLI agent exits with an error,
  the reply shows the last lines it printed. If it printed nothing, the
  reply says so and suggests checking its sign-in with Settings → Models →
  Test. The "[error] subprocess error:" prefix is gone.
- **Adding an agent asks for your passkey fewer times, and never in a
  browser by surprise.** On a rules-4 workspace an agent placed on a host
  carries its own source and model, so adding it takes one passkey instead
  of two. Turning on **May run local servers** for agy is counted with the
  others ("Confirm 2 of 2"). When the system passkey dialog can't open,
  Ligus tries it again instead of opening your browser; if it still can't,
  the sheet offers the browser, your recovery key or Cancel.
- **Not me on a passkey hand-off no longer shows an error** when the
  terminal had already closed the request.
- **The passkey sheet for leaving a workspace** no longer says you'll be
  listed as asked to leave; on rules 4 leaving removes you.

### Security

- **A teammate's device can't answer as your chat's Ligus.** `@ligus` runs
  on the devices of the person who started the chat, but before this a
  teammate's device could post a reply as Ligus in your chat, which marked
  your question answered. New workspaces start on **rules 5**, where every
  device refuses such a reply. An Owner upgrades an existing workspace from
  **Settings → Workspace rules** or with `ligus workspace rules upgrade`,
  from rules 3 or 4 straight to 5. Devices on Ligus before 0.6 (`lt` and
  `ligus serve` included) go read-only on a rules-5 workspace until they're
  updated. See [Workspace rules](../features/workspace-rules.md#rules-5).
- **The phone's LAN path is encrypted.** On your home network (or a
  tailnet) the phone now reaches the box over the same end-to-end encrypted
  Noise session it uses through the relay, keyed by the box key it saved
  when you paired it, and sends no token in the clear. Both the box and the
  phone must be on 0.6, and the phone must be paired with remote access. A
  0.5 phone keeps working over the old plain path until it's updated; the
  box logs once per phone which ones still use it.
- Hosts allowed on an access card reach **public addresses only**, checked
  when the card is posted and at every connection. A chat grant ends for
  good on a lockdown or Guarded mode, and answers from older versions never
  count.
- **Passkey names stay off workspace logs.** Names such as "MacBook Touch
  ID" are no longer written to workspace logs.
- **Claude Code turns no longer reach `statsig.anthropic.com`.** It is
  blocked like Claude Code's other telemetry hosts, and a refusal doesn't
  post a chat notice. See
  [What a plain Claude Code turn tries to reach](../concepts/security.md#refused-optional).
- **Dependencies:** curve25519-dalek 5.1.0 and snow 0.10.3
  (RUSTSEC-2026-0620, RUSTSEC-2026-0626).

## 0.5.0

One person on all your devices: link a device with a short code, and one
link brings all your workspaces. Add an agent in one step with its model and
where it runs, and change either from its menu. A turn that can't run says
so, with no silent fallbacks. Set up Ligus shows what's left, the phone sets
up in one flow, and new workspaces start on rules 4.

### Added

- **Link a device by typing a short code.** **Settings → Profile → My
  devices → Add a computer** now shows **Link a device** with a 6-character
  code such as `K7Q-4MX`; the new device types it in its first run (**I
  already use Ligus on another device**), in `lt`'s **Add to my devices**, or
  with `ligus devices request --code K7Q-4MX`, instead of pasting the
  approval address. From there it is the code match as before, and Add a
  computer opens the request when it arrives. A code works once, for 10
  minutes, and the relay sees neither the code nor the address. `ligus
  devices link` shows a code from a terminal. If the relay restarts, the
  desktop posts the same code again and a waiting computer asks again, and
  both say so. This needs a relay with the short code routes (langstroth-relay 0.5.0 or later);
  with an older relay, Add a computer shows the approval address as before.
  See [With a short code](../features/linked-devices.md#short-code).

- **Upgrade an existing workspace to rules 4.** Settings → Workspace rules
  (Owner only) shows what upgrading changes and the readiness list, naming
  each device that will go read-only and its build ("lt on mike-mbp (Mike) is
  on 0.4.1"), then switches with one passkey; there's no going back. On the
  command line: `ligus workspace rules` and `ligus workspace rules upgrade
  [--dry-run]`, with the passkey handed off to your desktop or phone. After
  the switch, agents that still name a runtime can be pinned to what it runs
  (**Pin**), a chat's old copy of an agent no longer shadows the workspace's,
  and an agent whose runtime keeps a model server's address on the workspace
  gets one line with **Move it to this computer**. See
  [Workspace rules](../features/workspace-rules.md).

- **Change model… and Runs on… for each agent.** An agent's ⋯ menu (Tools
  pane, and in `lt`) opens the Add an agent form with just that field: the
  models its source offers where it runs (a gateway's list from its host,
  `auto` included), or your own devices and the hosts that offer its source,
  each with its state and one line on what it means. On rules 4 changing the
  model of your own agent within its source needs no passkey; moves follow
  the placement rules, and shared agents are an Admin's. On rules 3 it goes
  through the agent's runtime, as an Admin's with a passkey. On the command
  line: `ligus agents set <agent> --model M` or `--runs-on here|HOST`. See
  [Changing an agent's model or where it runs](../features/workspace-rules.md#change).

- **Workspace rules 4.** New workspaces now start on rules 4, where every
  device checks what an agent runs and where: placing an agent on a host
  needs that host to exist, be trusted and offer what the agent runs; a
  Contributor places their own agent on their own computer with a passkey,
  and only an Admin places one elsewhere or in a pool; changing an agent's
  model within the same source needs no passkey. **Run here this time** is a
  signed one-turn permission, so the reply counts on every device. Leaving a
  workspace removes you; a box started again after `ligus serve leave` stays
  out and logs how to rejoin, and an Admin lets it back in as the same
  member by approving its new `ligus admit request`. A host record counts only from its own device, and
  members without an account, model server addresses on the log and
  whole-list writes are refused. An existing workspace stays on its rules
  until an Owner switches it; builds before 0.5 open a rules 4 workspace
  read-only. See [Workspace rules 4](../../operate/security/threat-model.md#rules-4).

- **Set up Ligus: one checklist on every surface.** **Settings > Set up
  Ligus** on the desktop (also the empty Home, **⌘K** and the end of the
  first run), `ligus setup` in a terminal, lt's setup screen and the
  phone's Health show the same rows: you, your passkey and recovery key,
  this device's name, your other devices, your phone and push, an
  always-on box (optional) and its update, the agents and where each
  answers, and the workspace with its rules version (**Upgrade** for
  Owners when a newer one is supported). Each line has one next step; what
  you never set up reads grey **Not set up**, never red. **Clean up** lists
  the leftovers (members who asked to leave or were retired, devices
  revoked, idle or never used, former members' hosts, old agent names) with
  one action each, **Remove** (its own passkey) or **Remove from view**
  (this device only), and removes nothing until you confirm. `ligus setup
  --json` carries the checklist under `checklist`, and `ligus setup
  cleanup` lists the leftovers. See [Set up Ligus](../features/set-up-ligus.md).

- **"Update available" for boxes.** When a box or worker runs an older
  release than the latest one, its row in **People** > **Workers & hosts**
  shows one grey line, "0.4.1 → 0.5.0 available · how", and the phone's
  Health shows the same for its box. **how** says to run `ligus-local
  upgrade` on the box (it runs `brew upgrade ligus` for a Homebrew install
  and restarts the box). Ligus never upgrades a box on its own. See
  [Operating it](../../operate/deploy/personal-fleet.md#operating-it).

- **Your phone in one flow.** Scan the desktop's code (the Connect screen
  now reads it as well as the `ligus pair` code), check the name the phone
  suggests ("Ana's iPhone", editable), and choose **Add**: that one
  confirmation also signs the phone's statement that it is yours, so the
  separate "Confirm this phone is Ana's" question no longer follows (it
  stays for phones added with Can't scan? or before 0.5). On builds that can
  push, the phone then asks once about notifications, with a line on why;
  the last screen says what works now. A phone added again under a new name
  is renamed for every device. See
  [Add your phone](../features/phone-app.md#add-this-phone).

- **The phone renames itself.** **Settings → This phone → Rename**, signed
  by the phone's own key through its box, where the workspace's rules let a
  phone name itself (rules version 4); elsewhere the **?** points to My
  devices on your desktop. Boxes add `POST /v1/phone-label/prepare` and
  `/commit`, and `GET /v1/me` says when it is available
  (`capabilities.phoneLabel`). See
  [Renaming the phone](../features/phone-app.md#rename-phone).

- **Admit a box without pasting anything, from setup or the deploy
  script.** `ligus setup box --to ligusaddr1:…` and `deploy/local/ligus-local
  configure --admit-to ligusaddr1:…` send the box's join request to the
  workspace's approval mailbox: the box prints a code, the Admin's desktop or
  phone shows the same one, they approve with a passkey, and the box keeps
  the admission once the approval is on the workspace log. A relay without
  the approval mailbox falls back to the paste and says so. See
  [From the setup flow or the deploy script](../../operate/ops/admitting-a-box.md#setup-box-to).

- **`ligus secrets`: workspace secrets without environment variables.**
  `ligus secrets set NAME -` reads a key from stdin (hidden at a terminal),
  keeps it in the device's secret store and declares it for the workspace
  in `host.toml`; `ligus secrets list` shows each name, the workspaces it's
  declared for and where its value comes from; `ligus secrets rm NAME`
  undoes it. A value on the command line is refused, and no command prints
  one. Hosts now resolve a declared secret from the store when
  `LIGUS_WS_SECRET_<NAME>` isn't set. See
  [Workspace secrets on this device](cli.md#workspace-secrets-on-this-device).

- **Leave a workspace on your own.** **Leave workspace** (right-click it in
  the rail) now tells the others: they see you as **asked to leave** until
  an Admin removes you, and this device stops syncing it. In a rules 4
  workspace leaving removes you straight away, and the dialog and `ligus
  serve leave` say so. One line says so,
  with the reminder that leaving isn't revoking: your other devices keep
  their keys. Your passkey confirms it when your account holds one. The
  founder, the last Owner and a linked computer or phone can't leave this
  way, and the dialog says why and offers removing it from this device only.
  A box leaves with `ligus serve leave --yes`, and `lt` with **Leave
  workspace** in its palette. People shows a member who asked to leave grey,
  with **Remove** for Admins and **Remove from view** for anyone (this
  device only). Builds before 0.5 keep listing the member as before. See
  [Leaving a workspace](../features/invites.md#leaving-a-workspace).
- **Unpairing works both ways.** Forget host on the phone now tells the box
  first: the box stops notifying it, the relay forgets its push
  registration, and your desktop asks "Your phone … forgot box-1. Remove
  the device?" with **Remove** (your passkey) or **Keep the device**.
  `ligus phones revoke` on a box asks the same. Resetting a phone's key now
  names the old key in the new request, so the desktop that adds it offers
  to remove the old one in the same sheet. The phone sends its notification
  settings to every box it's paired with. Boxes drop ended pairings 30 days
  later. See [Notifications](../features/phone-app.md) and
  [Manage phones](../../operate/networking/remote-access.md#manage-phones).
- **Pending, Active, Idle and Revoked devices.** My devices now shows a
  device that was approved but never wrote anything as **pending**, and one
  with nothing signed and no beat for 30 days as **idle**, both grey with
  **Remove**. Workers & hosts shows a host idle for 30 days the same way.
  See [Device states](../features/linked-devices.md#device-states).
- **A phone is named when it's added.** The desktop that adds a phone now
  writes its synced name in the same step: the name the phone chose, or
  **Phone · added 24 Nov**. Every desktop and box shows it, and you can
  rename it in My devices.
- **`lt` follows a rename of itself.** Renaming an `lt` computer in My
  devices on your desktop now changes the name `lt` keeps for itself too,
  live, instead of being reverted the next time it starts.

- **Add an agent in one step.** One sheet, the same in the desktop (⌘K,
  `/setup agent`, the **Tools** pane, the first run), in `lt` and in
  `ligus setup agent`: a name, what answers, its model and where it runs,
  then one button. What answers is one list: the coding CLIs on this
  device and on your hosts with their sign-in state, the model gateways
  and hosted APIs your hosts offer, a model server, or (in the desktop) an
  API key kept on this device. The model comes from that source's own list
  (a gateway's includes `auto` when it has one). Runs on starts on this
  device for a CLI signed in here and on the only host that offers a
  gateway or key, with one line that says what happens. No runtime to add
  first and no separate host step: the agent is written with where it
  runs, and when it also needs a new workspace runtime the sheet says
  **Confirm 1 of 2**. A gateway's runtime now always follows the gateway's
  wire. On the CLI, `--source`, `--model` and `--runs-on` replace
  `--harness` and `--gateway` (both still work). See
  [Add an agent](../getting-started/set-up.md#add-an-agent).

- **Hosts say what they can run, and how ready it is.** Every computer and
  box now lists the coding tools it has (Claude Code, Codex, Copilot, agy,
  aider, pi), its model gateways, and the local model servers and hosted
  providers its operator declared: names and kinds only, never an address,
  account or key. Whether each one is signed in, the models it offers and
  the host's Ligus version travel in the host's own signed, sealed presence
  beat, not on the shared log. `ligus hosts` shows it on a second line per
  host, the desktop's **Workers & hosts** list in one line, and **Add
  runtime** now suggests the models a picked gateway serves. See
  [What a host offers](cli.md#what-a-host-offers).
- **"List this computer's tools".** Your own computers list their tools by
  default so the people you work with can place agents there. **Settings →
  Models → List this computer's tools** turns it off (or `list_tools =
  false` in the data dir's `host.toml`). Workers and boxes always list
  theirs.
- **Confirm a command-line step on your desktop.** A step that needs your
  passkey (defining a workspace runtime for a new agent, say) used to stop
  `ligus setup` with "do it in the desktop app". Now the CLI sends the
  change, drafted exactly as it will be written, to your own desktop and
  waits: "Confirm on your desktop: Define workspace runtime “coder”
  (ClaudeCode, model “sonnet”) (code K7Q4 M9X2)". Your desktop's Inbox
  shows the same change and code (and a notification); **Confirm with
  passkey** writes it, **Not me** writes nothing and offers to revoke the
  device. Only your own devices can ask or answer, and the passkey signs
  that one change. `--no-wait` exits 4 at once; `ligus handoff wait`
  finishes it later. A relay without the approval mailbox keeps the old
  answer. See [Steps that need your passkey](cli.md#handoff) and
  [Passkey hand-off](../features/linked-devices.md#passkey-hand-off).
- **Confirm it on your phone too.** The same request reaches your phone,
  with a notification, when its box acts for you: **Your passkey, asked by
  your device: “laptop”**, what the change does and the code; **Confirm with
  Face ID** or **Not me**. The box shows it only to your own phones, once its
  log says the asking device is yours. See
  [Your passkey, asked by your device](../features/phone-app.md#passkey-handoff).
- **`ligus admit issue`, `ligus devices approve` and `ligus phones certify`
  without recovery words.** Each now sends its one change to your desktop or
  phone and waits (`--timeout`, default 10 minutes), as `ligus setup` does.
  `--recovery-words-file` still works instead.
- **A second desktop links itself to your account.** In the first run,
  **I already use Ligus on another device** asks for the approval address
  from your other device (**My devices → Add a computer**). Both screens
  show the same code, your other device confirms with your passkey, and
  this desktop becomes one more of your devices: the same member, never a
  second one. When the relay can't carry the request, a request code is
  pasted across instead. See
  [From a second desktop](../features/linked-devices.md#desktop).
- **One link brings all your workspaces.** Linking a new desktop or `lt`
  with the approval address now adds it to every workspace your approving
  desktop can add it to, not only the one whose address you copied. The
  desktop asks your passkey once per workspace, with a count ("in “Beta”
  (2 of 3)"); the new computer shows "Linking 3 workspaces…", asks **Link
  this computer as Ana in 3 workspaces?** once, and lists each result. A
  workspace that didn't link shows why, with **Try again** when that can
  help. `ligus devices request --to` still links one workspace per data dir
  and says which others were offered. Older desktops and computers link one
  workspace, as before. See
  [All your workspaces at once](../features/linked-devices.md#all-workspaces).
- **A hint when an invite looks like your own.** Joining with an invite or
  a short code on a device that looks like it belongs to someone already
  using Ligus shows one line: "Looks like you already use Ligus. Link this
  device instead." Joining still works. See
  [The invite guard](../features/onboarding.md#the-invite-guard).
- **Add a model gateway to a box with one command.** Pointing a box's
  agents at your own gateway or local model server used to mean writing a
  JSON file by hand, naming it in the box's env file and restarting. Now
  `ligus gateway add NAME --url URL --api openai` lists it (and `list`,
  `check` and `remove` do the rest). It writes a file in the box's data dir,
  so no environment variable is needed, checks the entry with the same rules
  the box uses, and stores a key only as the path of a file on the box,
  never the key itself. A running box picks up the change within a few
  seconds; `add` prints the command that restarts it so the desktop lists
  the new gateway. See [Model gateways on a box](cli.md#gateways) and
  [Deploying with an LLM gateway](../../operate/deploy/model-gateways.md#outside-kubernetes).
- **The gateway-only choice is said out loud.** A box that lists a gateway
  still sends model traffic only through its gateways and refuses other
  agent turns, as before. `ligus gateway add` now says so in one line and
  offers `--not-exclusive` to let the box also run agents directly; the
  choice is written into the gateway file instead of an env setting you had
  to know about.
- **Upgrade a box in one step.** `deploy/local/ligus-local upgrade --role
  serve --data-dir ~/.ligus-serve` upgrades the `ligus` CLI the way it was
  installed (Homebrew or the release), restarts the box the way it runs,
  checks it reports the new version and runs `verify`. Running it again
  changes nothing. It also lists what the old Hive install left behind
  (`hive-serve` units, `ai.hive.*` LaunchAgents, `~/.local/bin/hive`,
  `~/.hive*` folders) with the command to remove each; it never removes them
  itself. See [Personal fleet](../../operate/deploy/personal-fleet.md#operating-it).
- **`brew services` runs a box.** The `ligus` Homebrew formula now has a
  service: after `ligus-local configure --role serve`, `brew services start
  ligus` keeps `ligus serve` running and `brew services restart ligus`
  restarts it after an upgrade. See [Install with Homebrew](../getting-started/homebrew.md).
- **A turn that can't run says so in the chat.** Your message to an agent
  whose host is offline gets one quiet line under it ("@coder runs on
  build-1, which is offline. It will answer when build-1 is back."), which
  changes after a couple of minutes, and says when the host was removed, the
  host can't run the agent as asked, or a person's computer runs only its
  own person's agents. **Run here this time** runs that one turn on your
  device when the agent is yours and this device can run it; the host that
  comes back doesn't answer it again. A box gives phones the same line
  (`route` on the message). See [When an agent's turn doesn't run](../features/multi-agent.md#turn-outcome).
- **A reply says how it ended and what answered.** A reply that was stopped
  or cut off reads **Canceled**, one that failed **Failed**, with the model
  and host that ran it. A reply is shown where and when it finished.
- **Run other people's agents on this computer.** **Settings → Models**
  has a switch for it, off by default (`run_others_agents` in `host.toml`).
  See [What a host offers](cli.md#what-a-host-offers).

### Changed

- **Two local lists move into the database.** The scratch repositories a
  device created and the folder bound to each workspace are now tables in
  `ligus.db`, one format for the desktop, the CLI and lt. The first start of
  0.5 copies them in once, after a backup, and leaves the old copies as they
  were; an old scratch list that can't be read is kept and named by
  `ligus doctor`, never overwritten. The CLI now reads its connection from
  `workspaces.json`, like lt (its `config.toml` is copied in once and kept).
  See [Operations](../../operate/ops/operations.md#whats-in-a-data-dir).

- **A box keeps the name you gave it.** Renaming a box on a desktop used to
  be undone the next time it started with its `--label`. A box now writes
  its name only when `--label` (or `LIGUS_SERVE_LABEL`) changed since the
  last one it wrote, and its host name only on first start. Its first host
  beat carries its build version and what it offers, and its contact id
  rides the beat instead of a write of its own. A box that ran
  `ligus serve leave` stops beating and writes nothing of its own, also
  after a restart. See [`ligus serve`](cli.md).

- **"Hide from this list" is now "Remove from view"** on revoked devices in
  My devices: still this device only, and the device stays revoked.

- **No silent stand-ins.** An agent whose runtime your device doesn't have,
  or has without its key, used to answer on Claude Code without saying. Its
  turn now reads "can't run here" with the reason, and **Use Claude Code
  instead** (in the line's ⋯ menu) runs that one turn on Claude Code. The
  chat's own default agent keeps its runtime and fallback as before, and its
  reply now names the model that answered.
- **No answering for another device.** When an agent's host or its owner's
  devices didn't pick up a turn within about half a minute, the device it
  was sent from used to answer it itself. Now the turn waits where it
  belongs and the chat says so; only **Run here this time**, on the agent's
  owner's own device, runs it elsewhere.
- **A computer runs only its own person's agents.** An agent someone else
  placed on your computer no longer runs there unless you turn on **Run
  other people's agents on this computer**. Workers and boxes run any agent
  placed on them.
- **A box or worker refuses what it can't run.** An agent whose runtime the
  host doesn't have, or has without its key, is no longer claimed and
  answered with an error: the host says why in its beat and the sender's
  chat shows it. The `runtimes.toml` catch-all (`id = "*"`) stands in only
  for an older agent's runtime id, never for a run spec that names a source
  and model. A chat with Ligus 0.4 peers in it doesn't see these lines on
  those peers.
- **Agent templates are gone; the Add an agent sheet replaces them.**
  Settings no longer lists saved agent templates, and a portable config
  no longer exports or imports agents (an older config's agents are
  skipped, with a note in the import summary). Templates already saved
  stay in `settings.json` untouched; nothing reads them. See
  [Add an agent](../getting-started/set-up.md#add-an-agent).
- **Each phone on a box sees its own.** When several people's phones use
  the same box, unread counts, what's been read, "you" in People, which
  agents you may use and which notifications are yours are now worked out
  for the person each phone belongs to, not for the box. Read positions are
  kept on the box per person, so your phones share them, and an upgrade
  doesn't mark old messages unread. On your network, each phone now uses its
  own token, which the app fetches over the relay. See
  [Who the box acts for](../features/phone-app.md#who-the-box-acts-for).
- **A box or worker uses only the secrets it declared.** A runtime's
  `--secret-ref` name now resolves only when the host's `host.toml` lists it
  for that workspace. Before, any name on the shared log picked
  `LIGUS_WS_SECRET_<name>`, so on a box serving more than one workspace an
  Admin of one could point a runtime at another's key. On first start a box
  with no `host.toml` declares the secrets it already has, so existing
  setups keep working; a later secret needs one line, and the error says
  which. See [What a host offers](cli.md#what-a-host-offers).
- **A phone the box can't tell is someone's gets only the workspace's.**
  A phone paired directly only, added before phones had their own keys, or
  still on an older app on your network sees the workspace's chats and
  proposals but no direct messages, nothing marked as its person's, and
  notifications without message text (none meant for one person). Updating
  the app fixes it for a phone that also has a relay pairing. Before, such a
  phone saw the box's own view, including every direct message the box held.
- **Send to agent to revise is for your desktop for now.** From a phone, the
  box would record it and send the instruction as itself, not as you, so it
  says "Send it back to the agent from your desktop for now." and changes
  nothing, as it already did for notes.
- **The first run asks one question first.** Before it asks for a name,
  the desktop app asks **Is this your first device with Ligus?** Answering
  **I already use Ligus on another device** links this device to your
  account instead of starting a second you; it asks no name and makes or
  joins nothing. lt asks the same question, and `ligus help quickstart` and `ligus status` on a new
  data dir name both answers. See [Onboarding](../features/onboarding.md).
- **An agent records what it runs and where, in one record.** Adding an
  agent writes its name, runtime and host in one signed record, now with its
  run and placement too. Older versions read the same runtime and host, so
  every device routes the agent the same way. The desktop fills these in
  once for agents you already own; nothing changes for them and no passkey
  is asked.
- **An agent can't be placed on a host that can't run it.** Binding an agent
  whose runtime goes through a model gateway to a host that doesn't offer
  that gateway is refused ("build-1 doesn't offer gw-home") instead of
  failing at its first turn. See
  [Runtimes and agents](cli.md#runtimes-and-agents).
- **Your first workspace is made for you, and secured in the first run.**
  **Yes, start here** goes You, Secure, then your agent. Secure makes your
  workspace, then a passkey and your recovery key from one button. It can't
  be closed half-done: **Finish later** asks first and says what stays
  locked. The folder, relay and team come up when you first pick a folder,
  invite someone or join a team, and the theme is in **Settings →
  Appearance**. See [First launch](../getting-started/first-launch.md).
- **Less work after launch, and old reply pieces stay gone.** The desktop
  app cleaned up finished replies' streamed pieces on every launch, holding
  up the app on a large database, and pieces fetched again from the relay
  came back. It now cleans up at most once a day, a minute after launch, and
  a piece it removed is never stored again. A reply streaming on another
  device now updates every two seconds (sooner for long bursts) instead of
  about every second; the finished reply is the same. Messages are answered once by id,
  so one written offline is still answered when it arrives, and one signed
  more than a day ago isn't. The first 0.5 start upgrades `ligus.db` (after
  a backup); Ligus 0.4 then opens it read-only. See
  [Pruned events and answered messages](../../operate/security/index.md#seeds-and-backups).

### Fixed

- **Renaming an agent whose host left the workspace.** When a host's owner
  left, renaming or recoloring one of its agents was refused as a move. The
  agent now keeps naming that host until someone places it again.
- **Linking a device works when you have a profile picture.** The code
  your desktop sends a new device no longer carries your picture, which
  made it too large to send through the relay or paste. The new device
  shows your picture once your workspace has synced. See
  [Linked devices](../features/linked-devices.md).

### Security

- **A host counts only when its own computer registered it.** A member
  could register a host under another person's computer before that
  computer did, and pickers would show it. Pickers, workers and `ligus
  hosts` now ignore any host record the computer it names didn't sign.

### Docs

- The local models page no longer suggests plain `http://` to a gateway on
  another machine: use `https://` (for example `tailscale serve`), or opt in
  with `ligus gateway add … --allow-plaintext`. See
  [Offline setup with local models](../getting-started/offline-local-models.md#on-a-box).

## 0.4.1

Fixes for setting up and running agents: replies read in order, an agent's
question reaches the phone of the person it asks, a chat that refused every
message sends again, agents that run their own helper server (Linux), hosts
picked in Add an agent, and clearer lines when a host is offline or a step
needs your passkey. A phone sees only its own person's direct messages.

### Added

- **`ligus setup` says where to confirm a step that needs your passkey.**
  In a workspace with stricter device rules, adding an agent from the
  command line stopped with "refused" (exit 6) and pointed at `ligus
  doctor`, which can't help. It now stops as a person's step (exit 4) and
  says to do it in the desktop app, or to run it again with
  `--recovery-words-file PATH`, which `ligus setup` now accepts. See
  [Set up](../getting-started/set-up.md).
- **Agents that run their own helper server.** The Google Antigravity CLI
  (`agy`) starts a local language server, which the agent sandbox refused
  (`bind: operation not permitted`). A per-agent **May run local servers**
  switch, off by default and the workspace Owner's, lets it on Linux:
  **Settings → Sandbox** (or the agent row's ⋯ → **Sandbox…**), `ligus agents
  set <agent> --local-servers on`, or `ligus setup agent --harness antigravity
  --local-servers`. With bubblewrap each turn has its own loopback; the
  Landlock tier keeps it off. Not available on macOS yet: the Mac's sandbox
  can't keep a listener loopback-only. agy's failure now says which applies.
  See [Local servers](../concepts/security.md#local-servers).

### Fixed

- **A message that wouldn't send ("this draft is out of date") sends
  again.** After older reply pieces were pulled back from the relay, every
  message to that chat from this computer was refused as out of date, and
  Retry didn't help. A message now links to this computer's newest event in
  the chat, whatever order the relay delivered them in, so it sends the first
  time.
- **An agent whose host is offline says so in the chat.** Writing to an
  agent that runs on another device used to do nothing visible while that
  device was off. The chat now shows one line, for example "@agy runs on
  lt on Ana's MacBook Air, which is offline", once while it stays offline.
- **Devices are never named by a hex id.** A device with no name shows
  what it is and when it was added, such as "Phone · added 24 Nov" or
  "Computer · approved 24 Nov". Its fingerprint is under Details.
- **Errors aren't lost behind other messages.** When several notices
  arrive at once, notes and confirmations make room first, and many
  errors fold into one "N problems" notice whose Show opens the error log.
- **First run points a second computer at what works.** The hint for
  people who already use Ligus now says to link this computer from lt or
  `ligus devices request`; a second desktop app can't link itself yet.
- **Closing a new workspace before it's secured asks first.** The ✕
  during Secure now asks "Finish later?" and says what stays locked until
  you add your passkey and recovery key (Settings → Passkeys & keys).
- **The relay roster line in People can be hidden.** Its ✕ hides it on
  this device for that workspace. It comes back if the relay starts
  refusing this device.
- **The phone says the right pairing command, and push you never turned
  on isn't red.** The phone's pairing screen says `ligus pair` (run on your
  box) instead of `ligus serve --pair`. On Health, a Push row that was
  never set up reads grey "Not set up", or "Not available in this build",
  with a short how behind ?. The box reports it the same way. Red now only
  means something that's on is failing.
- **Add an agent picks where it runs in the same step.** "Runs on" lists
  this device, your always-on boxes (`ligus serve` and workers) and your
  other computers, and saving writes the agent and its host together, so
  there's no separate step afterwards and only one passkey confirmation. For
  a model that goes through a model gateway, it starts on the one box that
  offers that gateway, and says so if you pick a host that doesn't.
- **A model gateway runtime is OpenAI-compatible.** Picking a model gateway
  in Add a runtime switches the kind to OpenAI-compatible and hides the
  Ollama-only settings (its address, keep-loaded and the context size sent
  to Ollama). Type the model the gateway serves.
- **First-run Ollama gets a real model.** Choosing Ollama during first
  setup offers the models installed on this computer (or a field to type
  one), instead of creating the runtime with `gpt-4o`. The first-run error
  note says "press Next", matching the button.
- **A reply written after you answer an agent's question reads after your
  answer.** An agent's reply is stamped with when it was posted (when its
  turn finished), not when the turn started, on the desktop and the phone. On
  the desktop, a question you already answered sits above the reply that
  reports your answer. Replies from devices still on 0.4.0 show right too,
  once the device or box showing them is updated.
- **An agent's question reaches the phone of the person it asks.** A
  question an agent asks a named person never pushed to that person's phone
  when the box had joined as its own member. A box now works out questions,
  mentions and replies to you for each paired phone's person, and sends each
  only to that person's phones.
- **A phone lists only your own direct messages.** A box used to list every
  DM it holds to every paired phone, so someone else's phone could see a DM
  that wasn't theirs. Now a phone sees only the DMs its person is in, and
  none when the box can't tell whose phone it is.
- **Notes on a proposal from the phone are turned off for now.** A note sent
  from the phone was written as the box, not as you. The box now refuses it
  and the phone hides the note field: add notes from your desktop for now.
  Votes and *Send to agent to revise* still work from the phone.
- **The chat says when an agent runs on a host's default runtime.** A worker
  or box without an agent's runtime runs it on its `runtimes.toml` catch-all
  (`id = "*"`), with that entry's model, and used to do so without saying.
  The turn still runs, and the chat now shows, once, "@agent ran on this host's
  default runtime (model) because it doesn't have runtime ...". With no
  catch-all, the turn is refused as before, and the chat now says why.
- **Scratch repositories survive a damaged list.** If the box's list of
  scratch repositories can't be read, it is kept aside instead of being
  replaced by an empty one.
- **Forget host stops that box's notifications, and the box follows your
  notification switches.** Forgetting a host on the phone now tells the box
  to stop pushing to it first (if the box is reachable), and a box sends only
  the kinds of notification the phone's switches allow.

### Docs

- **The box pages say how a box really joins.** Setting up `ligus serve` or
  `ligus worker` no longer tells you to enroll the box with your own invite
  or calls it one of your devices: a box is its own member, and you approve
  it once by comparing a code
  ([Admitting a box](../../operate/ops/admitting-a-box.md)). The box pages
  also cover using a model gateway and upgrading a box, including on a Mac
  that starts it at login
  ([Personal fleet](../../operate/deploy/personal-fleet.md#operating-it)).
- **Smaller corrections.** Homebrew upgrades of the desktop app need
  `--greedy`, since the app updates itself. The first-run wizard has five
  steps. A local model gateway on another machine should use `https://`.
  "Already invited yourself?" says that the linked computer retires your
  earlier member by itself when it safely can. First launch says plainly
  that a computer links from `lt` or `ligus devices request`, not from a
  second desktop app.

### With this release

- **Phone app.** A problem you dismissed stays dismissed until something
  changes, and connection problems clear once the phone reconnects. A
  settled question sits in the chat at the time it was answered, and a
  finished reply moves to its time. Pairing says `ligus pair`; push that was
  never set up reads grey. Forget host turns that box's notifications off
  first, and the note field on proposals is hidden for now.
- **lt.** This computer's name is chosen once and stays the same when the
  network name changes. Setup checks Antigravity's sign-in instead of
  warning. Linking this computer never fails silently: it waits for the
  desktop's approval, says when a step isn't confirmed here yet (with a
  retry), and says when the relay can't be reached.

## 0.4.0

Approve a box or a computer by comparing a short code, profiles and device
names, stricter device rules (rules 3), decision cards from agents
(Claude Code's own prompts included), proposal archiving, scratch
repositories, secrets out of the database and attachments that stay on the
relay while they're used. Upgrade every device, boxes and phones included.

### New

- **Decision cards from agents.** Agents ask with `ligus_ask_person` (the
  person who asked for the turn) or `ligus_ask_room` (anyone at or above a
  role, or a quorum who must agree), with 2 to 5 options or Yes/No and an
  optional reply. Only the people a card names can answer it, every answer
  is signed and bound to the exact card, and **Not now** on a room card is
  only your abstention. The card always says what your answer does: a
  question grants nothing. See
  [Questions to the chat](../addons/ligus-mcp.md#asks).
- **Permission requests are grant cards.** An ACP agent's request shows the
  exact command or file change, the agent's own description labelled as
  such, and Allow once and Deny. A passkey is asked in a lockdown, in dearth
  mode, and for a call outside the agent's sandbox.
- **Approve a box or a computer by comparing a code.** An Admin copies the
  workspace's approval address (`ligus admit address`, or workspace menu →
  **Admit a box…**); a box runs `ligus admit request --to ligusaddr1:…` and a
  computer `ligus devices request --to ligusaddr1:…`. The request reaches the
  Inbox and, for a box, a paired phone; both screens show the same 8-symbol
  code, and the approval takes one passkey. A headless box joins only once the
  approval is on the real workspace log, signed by an Admin's device. A
  mismatch grants nothing. On the phone, a push-started approval asks which of
  three codes the box shows. `ligus approvals list` and `approve` are the
  headless approver; `ligus admit address --reset` cuts off a leaked address.
  Paste and the fingerprint still work, and Kubernetes admissions are
  unchanged. See [Admitting a box](../../operate/ops/admitting-a-box.md#code-match)
  and [Add a computer](../features/linked-devices.md#code-match).

### Added

- **Scratch repositories.** No code yet? **New scratch repo**, the first
  choice in every repository picker (desktop, phone, lt, and the guided
  setup's code folder flow), has the host that runs the chat's agents create
  an empty repository for it. Agents work in it with the chat's branch,
  proposals, approvals and the sandbox as usual; a small **scratch** tag
  marks it. **Keep it as a repo** moves it out of the scratch folder, with an
  optional, confirmed **Publish to GitHub (private)**. Unkept ones are
  removed after 14 quiet days (a setting), with a notice two days before;
  their chats keep their history. On the command line: `ligus repo scratch`
  and `ligus repo keep`. See
  [Scratch repositories](../features/repositories.md#scratch).
- **Archiving proposals.** A settled proposal's row menu has **Archive**
  (for everyone, Contributor+) and every proposal has **Hide for me** (this
  device only). Settled proposals also leave the Review pane on their own
  after the workspace's auto-archive days (7 by default; an Admin sets it,
  or turns it off, in **Settings → Review**), a rule every device applies
  to the time the proposal settled, so nothing is written when one ages
  out. Nothing that still waits on someone is ever archived. **Archived
  proposals** (the Review pane's ⋯, or ⌘K) lists them across the
  workspace, with search and **Restore**. Archived and hidden proposals are
  out of the Inbox, the needs-you counts, the dock badge and agents'
  `ligus_read` (which takes `archived: true` to include them; the tool's
  schema changed for that). The phone gets an `archive` action and
  `GET /v1/proposals?status=archived`; `status=all` now leaves archived
  proposals out. See [Archiving proposals](../features/right-rail.md#archiving-proposals).
- **Your name and picture are one profile.** A rename or a new picture on
  the desktop shows for everyone in every workspace you're in, in past
  messages too; pictures no longer ride every message (16 KB at most, PNG,
  JPEG or WebP). `ligus profile set` does it headless. See
  [Settings → Profile](../features/settings.md#profile).
- **Device names sync.** **Rename…** in My devices, `ligus devices rename`,
  `lt --plain device-rename`; boxes name themselves from `--label`. A
  computer approved but never redeemed says so and offers **Remove**.
- **Claude Code's own permission prompts reach Ligus.** `ligus hook install`
  adds `ligus hook permission` as Claude Code's `PermissionRequest` hook, so a
  Claude Code session you run yourself shows its prompt as a grant card on
  the desktop and your phone. Allow once always needs your passkey (Face ID on
  the phone); no answer leaves the decision to Claude Code's own dialog. The
  desktop app answers the hook; a box and lt don't yet. `ligus asks list`,
  `answer` and `decline` answer questions at a terminal. See
  [Claude Code's permission prompts](../addons/claude-code-hook.md).
- **Linking a computer finishes on the computer.** When it redeems the code,
  the computer accepts your desktop's approval, names itself after its link
  request and, when it was already a separate member here, retires that
  member into you (only when that's safe; otherwise an Admin removes it).
  See [Add a computer](../features/linked-devices.md).
- **Rules v3.** A device certificate counts only when its device accepted
  it, duplicate members retire into their person, model keys are refused on
  the log. A new workspace moves to rules 3 with its founder's first
  passkey. On an older workspace an Owner switches in **Settings → Security
  → Stricter device rules**, with a list of devices whose approval would
  stop counting, and a passkey; there is no way back. Devices on Ligus 0.3
  are read-only on a rules 3 workspace. See
  [Rules v3](../../operate/security/index.md#rules-v3).
- **Look-alike names are tagged.** A name that looks like another
  account's, an agent's or Ligus shows as Name#abcd wherever a chat
  renders, prompts to agents included.
- **Attachments stay on the relay while they're used.** The sharer's devices
  and Admins' desktops renew a live attachment on the relay about every ten
  days, up to the relay's maximum age (a year by default). A file the relay
  no longer has says **This file expired on the relay**. A relay without
  renewals keeps files for its retention, as before. See
  [How long files stay on the relay](../features/attachments.md#how-long-files-stay-on-the-relay).
- **Secrets out of the database.** Invite and admission seeds live only in
  the OS secret store; old copies are moved there and removed from
  `ligus.db` once their invite or admission is closed. Sync progress is kept
  per relay and workspace. `ligus.db` records its layout version: a database
  written by a newer Ligus opens read-only (the CLI exits 3), and
  `ligus doctor` reports the version and lists database backups. See
  [Invite seeds, backups and the database version](../../operate/security/index.md#seeds-and-backups).
- **Phones state their person.** The phone app asks once to confirm *this
  phone is Ana's in Hive Lab*; that signed statement settles a phone
  another member also certified.

### Changed

- Every question card is plain text: no Markdown and no clickable links.
- Members on 0.3 can't answer the new cards until they update: their
  answers are kept but not counted.
- An open proposal that an earlier version dismissed shows in Review again:
  nothing that still waits on someone is archived. Reject it, or hide it
  for yourself.
- The relay's own member roster is deprecated for Ligus workspaces: every
  device enforces the signed roster.

### Upgrading

- **Upgrade every device**: desktops, `ligus` CLIs and lt, `ligus serve`
  and worker boxes, and phones. A 0.3 device is read-only on a rules 3
  workspace, and can't answer the new cards.
- **Relays.** Approval by code and attachment renewal need the new
  `langstroth-relay` release. On an older relay, `ligus admit request --to`
  and `ligus devices request --to` stop with exit 3 and name the paste
  command to use instead, and the desktop keeps the paste and fingerprint
  path; attachments expire at the relay's retention, as before.
- **Going back to 0.3** still opens the data (0.4 keeps the old tables
  written too), but invites issued by 0.4 must be issued again there. From
  0.4 on, a build that finds a newer database opens it read-only.

## 0.3.1

A security release: permission requests from agents, devices that act only
for their own account, and model keys that never sit in the workspace. Also
easier linking of a computer and a calmer relay claim. Upgrade every member.

### Security

- **"Allow" always means once.** Ligus picks only an ACP agent's one-time
  option. An agent that offers only a permission for the rest of its
  session gets it only when a person explicitly says yes to a question
  that says so; otherwise it is refused, even for a call your tier allows.
  See [ACP permissions](../addons/acp.md#permissions).
- **Only the host can ask for permission.** A permission request counts
  only from the device that runs the agent's turn. One that any other
  member or box posts shows as a plain question, attributed to them, and
  grants nothing; the host waits only on the request it posted.
- **Only the asker closes a question; only the right people grant.** A
  question closes only from the agent or its host. A permission request is
  granted only by the host's own person or the agent's owner, from one of
  their own devices. Other closes and answers stay in the chat and change
  nothing. See [Questions to the chat](../addons/ligus-mcp.md#asks).
- **Devices act only for the account they chose.** A device key is public,
  so any member could certify someone else's device for their own account.
  That could stop a `ligus serve` box, break a phone, block linking a
  computer, borrow a person on their private agents, inherit a removed
  member's history, or keep a removed member's device getting new keys.
  Now a device acts only for accounts it signed as itself and that
  certified it; a foreign certificate blocks and redirects nothing, and is
  shown quietly (`ligus devices list`, Add a computer). See
  [Add a computer](../features/linked-devices.md).
- **Model API keys are never stored in the workspace.** `ligus add-runtime
  --secret` is gone (it's a usage error): give a workspace runtime a key with
  `--secret-ref <NAME>` and set `LIGUS_WS_SECRET_<NAME>` on each worker. A
  key an older version stored in the workspace is never used, shown or
  exported; such a runtime reads as "stored key (unused)", runs only if it
  can run keyless, and `ligus doctor` warns about it (`runtimes.inline-key`).
  Every member's device received that key, so rotate it with the provider and
  move the runtime to `--secret-ref`. See
  [Headless agents](../../operate/concepts/headless-agents.md).

### Changed

- **Linking a computer without retyping codes.** On the desktop, Add a
  computer's last step has one main button, **Copy for lt**, which copies
  the grant alone, and shows This desktop's fingerprint large with its own
  copy button. On the computer, paste it in lt, or run `ligus devices
  redeem` (or `lt --plain link-redeem`) with nothing after it: it reads a
  hidden paste or the clipboard and asks *Is that your desktop? [y/N]*.
  `ligus devices request` prints only the request on stdout (`| pbcopy`
  copies exactly it), with `--copy` and `--json`. A link waiting for the
  desktop's code shows in `ligus status`, and expired requests are cleaned
  up. See [Add a computer](../features/linked-devices.md#how-it-works).

- **Linking a computer is easier to find.** ⌘K **Add a computer to my
  devices…** (type link, computer, device, lt or terminal) and ⌘K **My
  devices**; Profile has a **My devices** link at the top. In People, a
  member that looks like you on another computer says so, and its row menu
  opens Add a computer for it, with removing that member offered once it's
  added. In lt, Settings and People say when the terminal is its own member,
  and **D** links it. See
  [Already invited yourself?](../features/linked-devices.md#already-invited-yourself).
- **Revoked devices are out of the way.** My devices folds them into a
  collapsed **Revoked (N)** group, one line each, with the cleanup report
  behind **Details** and **Hide from this list** (it stays revoked). One whose
  cleanup isn't finished stays in view with **Retry now**. See
  [Revoked devices](../features/linked-devices.md#revoked-devices).

### Fixed

- **Claiming a workspace on the relay.** The People pane offered
  **Claim ownership** to every device, and a device whose relay token names
  no account got "the relay refused (HTTP 401)". It now offers the claim
  only when this device's token names an account; on a self-hosted relay
  without one it offers **Add a relay token**, and on the community relay
  (no sign-in) or a relay with membership off it offers nothing. The
  warning is one calm line, with what the relay checks and what Ligus
  enforces anyway behind **?**, a claim asks first, and a refused claim
  says what's missing and how to fix it. A workspace that is claimed but
  hides its roster from you no longer reads as "anyone can write". See
  [Claiming a workspace](../../operate/ops/server-side-membership.md#claiming-a-workspace).
- **Refusals say why.** A device signing as someone who is no longer a
  member (for example an lt left open while the computer was linked to
  your devices) is told to link the computer again or ask for an invite,
  and a role that's too low is told which role it needs, instead of "role
  Viewer cannot perform messageAppended".

### Upgrading

- **Upgrade every member.** The permission-request rules apply on each
  member's own device: a 0.3.0 device still shows a forged permission
  request as a real one and honours someone else's close (hosts already
  check who granted a permission, so it can't grant one by mistake). 0.3.0
  and 0.3.1 devices sync normally.
- **Rotate a model key stored in the workspace.** If `ligus runtimes`
  shows "stored key (unused)", rotate that key with the provider and set it
  on each worker with `--secret-ref`.

## 0.3.0

A calmer desktop, guided setup for everything you connect (on the desktop,
the CLI and lt), adding a second computer to your own devices, custom
themes, and security fixes for agent tools.

### New

- **A calmer desktop.** List rows are one line: who or what, then one
  muted status. A row's actions are in its menu (right-click the row, or
  click **⋯**), each pane shows one main action, and the longer
  explanations sit behind **?** instead of under every pane. Settings
  follows the same pattern. See [Settings](../features/settings.md).
- **Guided setup on the command line.** `ligus setup` lists seven flows
  and what each has done on this device: set up an agent, connect a tool
  (an MCP server), add a code folder, add a box, add a phone, invite a
  person and set up a relay. `ligus setup <flow>` runs one: it checks first,
  writes only when every check passed, can be run again safely, and stops
  with exit 4 at a step only a person can do (approving a box with a
  passkey, pairing a phone, creating an invite). Every prompt is a flag,
  `--json` prints one `ligus.checks.v1` report and `--dry-run` writes
  nothing. Secrets are read only from stdin or an owner-only file. The
  earlier `ligus setup [--apply]` is now `ligus setup runtimes [--apply]`.
  See [Set up](../getting-started/set-up.md) and `ligus help setup`.
- **Guided setup in the desktop.** ⌘K lists **Set up an agent**,
  **Connect a tool**, **Add a code folder**, **Add a box**, **Add a
  phone**, **Invite a person** and **Set up a relay**; `/setup` in the
  composer does the same. Each opens one wizard, one step per screen, that
  checks before it changes anything and shows a failure's fix right under
  it. An empty list of runtimes, MCP servers or hosts offers its flow.
- **Guided setup in lt.** `u` (or the palette) lists the same seven
  flows, each a popup one step per screen, and `lt setup <flow>` runs one
  from a script with the same flags, `--json` and exit codes.
- **Choose which agents may use a tool.** A tool (MCP server) can be
  limited to some agents. The choice is kept on the device that runs the
  server, never in a file a commit could change, and a turn of the
  default agent gets only tools every agent may use.
- **Add a computer to your devices.** Use Ligus on a second computer (`lt`,
  or the `ligus` CLI) as yourself, not as a second member with your name:
  **Settings → Profile → My devices → Add a computer** on the desktop, one
  passkey confirmation, and a grant sealed to that computer. `lt` has **Add
  to my devices** on first run and **Link this computer to my devices** in
  the palette; the CLI has `ligus devices request`, `redeem`, `approve` and
  `list` (`ligus help devices`). Already invited yourself? Linking offers to
  remove the duplicate member; their messages keep their name. See
  [Add a computer](../features/linked-devices.md).
- **Custom themes.** Settings → Appearance → **Import a theme…** reads a
  theme file (TOML or JSON) that sets colours for light, dark or both, on
  top of one of the six palettes; **Export current theme** saves the theme
  in use as a starting file. The same file works in lt. Colours only, each
  checked strictly; hard-to-read pairs are flagged, not refused. Imported
  themes stay on this device. See [Themes](../features/themes.md).

### Fixes

- **@hive still reaches the default agent.** Messages, scripts and older
  phones that mention `@hive` are answered by the default agent again, and
  its replies from the Hive builds show as Ligus. Nothing stored is
  rewritten. New agents can't be named `ligus`, `hive`, `primary` or a
  look-alike of them, on the desktop or with `ligus add-agent`.
- **My devices no longer points at `ligus serve enroll`.** That command was
  removed in 0.1; a box that still names you as its owner now shows how to
  admit it (`ligus admit request`, then workspace menu → Admit a box).
- **`ligus app` on macOS opens the installed app.** It asked Launch
  Services by bundle id, which picks the highest `CFBundleVersion` it has
  seen, so an old test build on a mounted disk image could open instead of
  `/Applications/Ligus.app`. It now looks in a fixed order (`LIGUS_APP`,
  `/Applications`, `~/Applications`, then Spotlight, never a disk image or
  an App Translocation copy unless `LIGUS_APP` names it) and opens that
  bundle by path. It notes on stderr when the app and the CLI are different
  versions, says so when Ligus is already running from another path
  instead of switching to it, and `--json` reports the path and version.
  See [Opening the desktop app](cli.md#opening-the-desktop-app).
- **The keychain stops asking (macOS).** A release of Ligus that finds its
  keychain items saved by a different Ligus build (a test or development
  build) no longer prompts again and again. It reads the keychain's unlock
  password once per launch instead of on every use, and after you allow it
  once it re-creates the unlock item, and the items inside the Ligus
  keychain, so they trust the release; nothing asks again. The `ligus` CLI
  and development builds never rewrite an item's access.
- **Clearer keychain errors.** When macOS doesn't let Ligus read its
  unlock password (you chose Deny or Cancel, or there's no desktop session
  to ask in, as over SSH), Ligus says so and what to do (choose **Always
  Allow**), instead of reporting the password as missing. The desktop
  shows this with a **Try again** button. `ligus doctor` reports it as
  `secrets.keychain-access`, without prompting. See
  [The Ligus keychain on macOS](../../operate/security/runbooks.md#mac-keychain).

### Security

- **Tool restrictions apply to Claude Code turns.** A tool limited to some
  agents is left out of the tools Claude Code is given for any other agent.
  If the file that holds those limits can't be read, no tools are offered.
- **Tokens go only to their own server.** A saved relay access token is
  sent only to the relay it was saved for, and a tool's token only to the
  server it was saved for. Relay and tool URLs must use https (plain http
  only for this machine) and can't carry a user name or token, and tool
  errors no longer show the URL.

### Upgrading

- **`ligus setup --apply` is now `ligus setup runtimes --apply`.** The old
  spelling still works in 0.3.0 and is removed in the next release; update
  scripts that use it.

## 0.2.1

A security release: a chat's history is now kept per workspace, so a
member of another workspace you share can't hide, re-home or disturb your
chats. Upgrade every member of a workspace.

### Security

- **A chat's history belongs to its workspace.** Chat ids aren't
  namespaced by workspace, so someone in another workspace you share (an
  ex-member, a DM peer) who knew a chat's id could sign events under it
  and, on your device, decide which workspace the chat belonged to, blank
  it, or make your next message unreadable on other devices. Each chat's
  log is now kept per workspace; their events form a separate chat in
  their own workspace, visible only there. This fixes the 0.2.0 known
  issue.
- **Event ids are unique per workspace.** An event id planted first in
  another workspace no longer keeps the genuine event out of its chat.
- **Checks use the chat's own workspace.** The check a box runs before it
  applies code and the agent access gates read the chat in its own
  workspace. See [Agent access](../features/agent-access.md).
- **Chat lists and notifications carry the workspace.** The chat list,
  the Inbox and notifications know each chat's workspace, and the command
  palette opens a chat in it. Deleting a chat removes only that
  workspace's copy.
- **Secret redaction fails closed.** If the fast matcher can't be built,
  every registered secret is still masked, one at a time, instead of none.
- **Upgrade every member.** Each device protects its own copy of a chat;
  upgrade every desktop and `ligus serve` box in the workspace.

### Upgrading

- **A one-time database upgrade.** The first launch of 0.2.1 (the desktop,
  `ligus serve` or a worker) upgrades the local database once. It can take
  a few seconds on a large history and needs about 2.5 times the
  database's size in free disk space. If there isn't enough, Ligus says
  how much to free ("free N GB ...") and changes nothing. A temporary
  backup is kept beside the database and removed after the next clean
  launch.

## 0.2.0

A calmer desktop (an Inbox for what needs you, a quiet status bar, focus
mode and quieter notifications), a model picker in every chat, the system
passkey sheet on macOS, one set of CLI conventions, a more reliable event
store, and security fixes. Upgrade every member of a workspace.

### Desktop

- **An Inbox for everything that needs you.** One list, most urgent first:
  an agent's question (answer it right there), proposals waiting on your
  vote or ready to apply, a failed run, changed sandbox grants, invites and
  device requests. Things that only report what happened stay out of it.
  See [Inbox](../features/inbox.md).
- **Badges count only what needs you.** The Inbox, the dock icon and the
  tray show the same number; unread messages keep their dot in the sidebar.
- **A quiet status bar, and one banner at most.** Sync, agents working,
  queued work, errors and an available update sit at the foot of the
  window. Only a lockdown or dearth mode gets a banner across the top, one
  at a time. See
  [The status bar and the one banner](../features/inbox.md#the-status-bar-and-the-one-banner).
- **Focus mode.** **⌘.** (or "Focus mode" in the ⌘K palette) hides
  everything but the chat and the message box; press it again to bring
  everything back. See [Settings](../features/settings.md).
- **Quiet notifications.** The desktop notifies you only about mentions,
  an agent's question, runs you asked for, your vote and agents of yours
  that someone else used. Nothing shows while the window is in front, and
  a burst becomes one notification ("3 chats finished"). See
  [Desktop notifications](../features/mentions-and-notifications.md#desktop-notifications).
- **Density.** **Settings → Appearance → Density**: Compact, Comfortable
  (the default) or Spacious. Text is quieter without fading, and each
  heading level has one style. See [Appearance](../features/settings.md#appearance).
- **Tooltips and menus.** Themed tooltips appear on hover and on keyboard
  focus, with the shortcut as a chip, and menus work from the keyboard.
- **Chat rows show their state** (Working, Queued, Needs you, Done,
  Failed) and where the chat runs; the command palette is better and
  **⌘/** opens a shortcuts sheet. Destructive actions ask more clearly.
- **One colour source** for the desktop, the phone app and `lt`, checked
  for contrast in CI.
- **Implement is hidden on a rejected proposal**, even when it still has
  its quorum of approvals.
- **Pick the model while you chat.** The route pill under the composer
  opens a second step for each runtime: **Default**, the models its harness
  offers (Claude Code, Codex, Copilot CLI, Antigravity, Ollama and
  OpenAI-compatible servers), and **Other…**. The choice is kept per chat
  on this computer and shows in the line under the chat title, and each
  reply is labelled with the model it ran with. A model your account can't
  use is reported in one line with **Pick another model** instead of a
  failed reply. Settings offers the same lists. See
  [Picking the model for a chat](../getting-started/configuring-a-runtime.md#pick-a-model).

### Passkeys

- **The system passkey sheet on macOS.** For workspaces that use the
  `ligus.ai` passkey relying party (the default), the desktop asks with
  macOS's own passkey dialog (Touch ID, iCloud Keychain, an iPhone nearby)
  instead of opening your browser. The browser stays available from the
  sheet. See [Native passkeys](../../operate/security/native-passkeys.md).

### CLI

- **`ligus doctor` runs every check** and prints one `ligus.checks.v1`
  report (`--json` for the machine form), shared with the deploy scripts.
  See [CLI conventions](../../operate/reference/cli-conventions.md#checks-v1).
- **One exit-code table, 0 to 7**, for `ligus` and the deploy scripts:
  done, failed, usage, a fixable precondition, a person must act, not
  found, refused by workspace rules, offline. `--legacy-exit-codes` keeps
  the old codes for this one release. See
  [Exit codes](../../operate/reference/cli-conventions.md#exit-codes).
- **Errors say what, why and how to fix it**, and with `--json` an error is
  one `ligus.error.v1` object. See
  [Errors](../../operate/reference/cli-conventions.md#errors).
- **Common flags everywhere:** `--flag=value`, `-o`, `-q`, `--color`,
  `--dry-run` (a command that can't preview refuses it instead of running)
  and `ligus send --wait`. Colour only on a terminal. See
  [Common flags](../../operate/reference/cli-conventions.md#flags).
- **One help layout** across `ligus` and the deploy scripts, and
  `ligus help --json` for agents and completion scripts. zsh and fish
  completions for `ligus-local` and `ligus-k8s`. See the
  [CLI reference](cli.md).

### Reliability

- **No lost writes when the phone, the desktop and sync write at once.**
  A message or vote written while sync was storing events in the same chat
  could be refused ("UNIQUE constraint failed"), and a box's sync could
  fail with "database is locked", most often on Windows. Every write now
  takes the database's write lock up front and waits its turn, and a
  passkey or phone-signed action that raced another write asks again
  instead of failing.
- **Safer cleanup.** Purging a workspace keeps one that gained an event
  after its backup was taken, and a second cleanup in the same second no
  longer deletes the first one's backup.
- **Faster secret redaction.** Registering many secrets no longer stalls
  replies; the CLI's test suite runs about seven times faster.

### Security

- **A proposal comment is by the member who signs it.** Any member could
  post a comment on a proposal that showed as someone else's (the Owner's,
  for example), and **Send to agent to revise** forwarded it to the agent as
  part of the change request. Now a comment whose named author isn't its
  signer is refused, its role is the signer's real role, only verified
  comments are forwarded to an agent, and an edit to a proposal can no
  longer replace or rewrite its comment thread.
- **Upgrade every member.** The check runs on each member's own device. In a
  workspace that still has 0.1.x members, those older clients can still show
  a forged comment under someone else's name and forward it to an agent when
  their user asks for a revision. Upgrade every member's desktop (and any
  `ligus serve` box) to this release.
- **The phone sees its own vote.** A box showed a phone the box's own role
  and vote on a proposal instead of the phone owner's.
- **Avatar colours are checked.** A synced avatar colour that isn't a
  colour is ignored, and security alerts rank first.
- **`ligus doctor`'s relay probe** has a timeout and redacts what it
  prints; durations are capped, and `--dry-run` on a command that can't
  preview is refused.
- **Model listing runs only the harness's own binary**, asks each endpoint
  separately and refuses model ids that start with a dash. The deploy
  scripts never echo an unknown argument's value.
- **url 2.5.9**, and sign-in links open only `http` and `https`.

### Known issue

- A member of another workspace you share who knows a chat's id can disturb
  that chat on one device. Fixed in 0.2.1.

## 0.1.1

A patch release: add your phone by scanning the desktop's code, Face ID
before every phone action that counts, a faster desktop launch, clearer
buttons and proposals, and security and membership fixes.

### Phone

- **Add a phone by scanning the desktop's code.** On the desktop,
  **Settings → Profile → My devices → Add a phone → Show code**; on the
  phone, **Settings → This phone → Add to my devices** and scan. The phone's
  request reaches the desktop through your `ligus serve` box; you compare
  the fingerprint and approve with your passkey, and the phone pairs. A
  brand-new phone that isn't paired yet works too: through the relay the box
  gives it a provisional connection that reaches only the add-a-phone
  routes. Pasting the phone's code stays as **Can't scan?**. The QR's
  one-time secret keeps the box and the relay from swapping in another key,
  and a 5-second hold and a tripwire alert catch a second phone answering the
  same code. See [Add your phone](../features/phone-app.md#add-this-phone),
  [Adding a phone by QR code](../concepts/security.md#add-phone-qr) and the
  [`/v1/phone-enroll/*` routes](../../operate/reference/serve-api.md#phone-enroll).
- **Clearer pairing errors.** When the relay refuses the box's control
  connection, `ligus serve` now logs the relay's reason (for example
  `rate_limited: too many attempts`) instead of only "expected challenge".
  A `4029` waits at least a minute and says that the relay counts failed
  attempts per IP address (per /64 on IPv6), so a phone retrying a used-up
  pairing link from the same network counts too. After **Add this phone**
  and `ligus phones certify`, the desktop and the CLI say what to do next
  (let the box sync, tap Retry on the phone, or scan a new `ligus pair`
  link), and the panel marks the phone's name as the phone's own claim. See
  [Troubleshooting](../help/troubleshooting.md#the-phone-cant-connect).
- **My devices remembers the phone's name.** The desktop that added a phone
  (by QR code or with **Can't scan?**) lists it under the name the phone gave
  itself instead of "Device" and the start of its id. The name is kept only
  on that desktop; your other desktops still show "Device xxxxxxxx". See
  [Add your phone](../features/phone-app.md#add-this-phone).
- **One My devices row per phone.** Re-adding a phone you already hold
  updates its name instead of leaving an old row next to the new one, and
  each phone says which box it's paired with and when it was last seen
  ("Paired with home-server · seen 2 min ago"). Revoking a phone names it in
  the prompt and says that it can't come back with its current key: on the
  phone, **Reset this phone's key**, then **Add to my devices**. See
  [Revoking a phone](../features/phone-app.md#revoked-phone).
- **The phone shows the workspace's name**, not the box's label. An Owner's
  or Admin's desktop writes the name to the workspace once, when it opens
  the workspace. See
  [The workspace's name](../features/phone-app.md#workspace-name).
- **Face ID before every phone action that counts.** Votes, answers to an
  agent's questions, apply requests and withdrawals, lockdown clears and box
  admissions ask for Face ID (or Touch ID, or your passcode) every time,
  and the prompt names what you are approving. Cancel, and nothing is
  signed. Chat messages, from the composer or a notification reply, don't
  ask. See [Phone-signed actions](../features/phone-app.md#phone-signed-actions).
- **Vote on an offered file from the phone.** A proposal that offers a file
  now carries the file's reference, so the phone shows its name, type, size
  and hash and ties your vote to them instead of refusing to vote. See the
  [serve API reference](../../operate/reference/serve-api.md).
- **Resetting the phone's key ends its pairings.** **Reset this phone's
  key** also replaces the keys the phone paired with, so pair it again with
  a new `ligus pair` link. See
  [Revoking a phone](../features/phone-app.md#revoked-phone).

### Security

- **A box removed from the relay roster loses access to new traffic.**
  Removing a box under **People → Team members (server-enforced)** used to take it off
  the relay only: its service member stayed on the workspace roster, so the
  key rotation that follows sealed the new key to it and it kept reading new
  messages. Now the desktop that bootstrapped the box (**People → Remote
  agents**) removes the box's member from the workspace first (or closes its
  admission if it never joined), then rotates, so the box is left out. The
  bootstrap command now carries the box's admission, so generating it asks
  for your passkey. A relay entry the desktop can't match to a workspace
  member says so instead of reporting success. See
  [Remove a box](../../operate/security/runbooks.md#remove-box).
- **Relay refusals stop membership changes.** Removing a member, changing a
  role or revoking an invite used to carry on (editing the roster and
  rotating the key) when the relay refused, for example because you aren't
  an Admin or would remove the last Owner. Now the desktop stops and shows
  the relay's reason. New boxes get a relay identity (`ligus-box:<id>`) that
  can't be mistaken for a person's account.
- **Only an Admin names the workspace.** A Contributor or a Viewer can't set
  or take over the name the phone shows.
- **My devices believes only your own boxes.** A phone's name and "paired
  with" line come only from boxes signed by your own devices. Those reports
  are dated, tied to the workspace and limited in size, and a box reports
  only your phones, not a teammate's.
- **Adding a phone by QR code: tighter checks.** The box takes a desktop's
  answer only for requests made to that desktop; every phone that answers a
  code is visible at once, so the 5-second hold catches a second phone; and
  the desktop looks once more right before it approves, refusing with
  "Two phones answered this code" if another phone is there. See
  ["Another phone answered this code"](../features/phone-app.md#another-phone).

### Desktop

- **Faster launch.** The desktop no longer walks your whole workspace folder
  before its window opens; a folder of about 500,000 files had held the
  launch for about 12 seconds. Switching workspaces is quicker for the same
  reason, and the agent sandbox check runs in the background.
  `LIGUS_LOG=startup=debug` logs how long each startup step takes.
- **Buttons look and feel like buttons.** Buttons, links, menu items and
  tabs show a pointer and a gentle hover and press, with a clear focus
  ring; disabled ones show that they are.
- **Markdown in proposals.** Proposal bodies, workflow proposal
  descriptions, refinement notes, alternatives, rationales and agents'
  questions render Markdown, with the same link and image safety as chat.
- **Your own vote shows.** Once you've voted, the proposal card says
  "You approved" or "You rejected" with a link to change it. When the
  quorum is met, Implement is the main action.
- **Copying a code block leaves off the final newline**, so pasting a
  command into a terminal no longer runs it at once.
- **Settings sections fail on their own.** A Settings section that hits an
  error shows a small card with **Try again** instead of replacing the whole
  app.
- **Admit a box from the workspace menu.** **Admit a box…** is in the
  workspace menu (the workspace name at the top of the sidebar) and the
  command palette, not only on the rail's right-click menu. See
  [Admitting a box](../../operate/ops/admitting-a-box.md).
- **The command palette reaches every pane and every Settings section.**
- **Warnings have their own colour.** An amber-orange, apart from the honey
  accent, in light and dark.
- **Readability fixes.** **Save access**, the active Settings button and the
  Create/Join tabs now meet contrast, and menus opened from the sidebar are
  readable again.
- **The tour describes the Diff tab correctly.** It shows the chat checkout's
  uncommitted changes; proposals are in the **Review** pane.

### CLI

- **The CLI documents itself.** `ligus help` lists every command and a set
  of task guides (`ligus help box`, `phone`, `remote`, `worker`,
  `kubernetes`, `repos`, `agents`, `security`, `env`, `troubleshooting`, and
  `agents-guide` for coding agents). `ligus <command> --help` prints the
  command's purpose, flags with defaults, environment variables, examples and
  exit codes. Help prints to stdout and exits 0 (it was stderr and 2), and
  never opens the data dir; a usage error now exits 2. New: `ligus status`
  summarises the data dir, workspace, relay, admission and serve state, and
  `--json` works on `status`, `whoami`, `chats`, `runtimes`, `agents`,
  `hosts`, `repos list`, `remote status` and `phones list`. See the
  [CLI reference](cli.md#help).
- **`ligus app`** opens the desktop app and returns at once, detached from
  the terminal. See the [CLI reference](cli.md).
- **`ligus-local verify` finds the systemd unit by itself.** On Linux, when
  `ligus-local start --systemd` installed the user unit for that data dir,
  `verify` (and `status`) checks it with `systemctl --user is-active`
  without `--systemd`, as it already finds a LaunchAgent on macOS. See the
  [CLI reference](cli.md).

### Docs

- **Who can use your agents.** A new page on agent access: Only me or
  everyone in the workspace, daily turn limits and the spending cap, the
  refusal replies, notify-on-use and usage. See
  [Who can use your agents](../features/agent-access.md).
- **Fixes.** UI labels (**Workspace → Agent roster**, **Settings → Profile →
  Privacy**), and what is actually published for Kubernetes: the relay and
  langstroth-auth charts and the relay image pull anonymously from
  `ghcr.io/langstroth-ai`; the ligus chart and image aren't published. See
  [Kubernetes](../../operate/deploy/kubernetes.md).
- **Revoking your own device needs no Admin.** The runbook said it did; any
  member can revoke a device their own account holds. See
  [Revoke one of your devices](../../operate/security/runbooks.md#revoke-device).

### Release

- **Homebrew tap updates no longer race.** The formula and the cask are
  pushed to the tap one after the other, and a rejected push rebases and
  retries, so a release no longer leaves the tap half updated.
- **The Homebrew cask says the app updates itself** (`auto_updates true`).
  `brew upgrade` leaves Ligus to its own updater instead of offering an
  upgrade it already did; `brew upgrade --cask --greedy ligus-app` still
  moves the cask on.

## 0.1.0

The first release of Ligus (short for *ligustica*): the desktop app, the
phone app and the `ligus` CLI, with the Langstroth platform behind them (the
relay, langstroth-auth and the Helm charts). The CLI is `ligus`, settings are
`LIGUS_*` environment variables, workspace configuration is
`ligus.config.toml` and per-repository state lives in `.ligus/`.

### Workspaces and sync

- **Local-first, end-to-end-encrypted workspaces.** Each device keeps its own
  copy of a workspace as a signed event log. Devices sync through a
  content-blind relay, or directly peer to peer, and the relay only ever
  stores ciphertext. See [Workspaces & chats](../concepts/workspaces.md).
- **A community relay to start with.** Onboarding, **Add workspace → Create**
  (when no relay is set) and **Settings → Team sync** offer
  `relay.langstroth.ai`, a free, best-effort relay, next to your own relay
  and no relay. It is used only when you pick it. See
  [The community relay](../../operate/networking/community-relay.md) and
  [Self-hosting a relay](../../operate/networking/self-host.md).
- **Every device judges history the same way.** One authorization engine
  judges each event at its position on the workspace config log: votes count
  at the voter's role when cast, for the exact content they name; later
  promotions and demotions never rewrite earlier verdicts. Every author must
  be a member at the event's position, and joining needs an Admin's
  single-use invite. See [Authorization](../concepts/security.md#authz-at-position).
- **Events that can't be judged yet never stop sync.** An event signed by a
  device whose certificate or admission hasn't arrived waits aside on the
  device (bounded, counted under Settings → Team sync and in `ligus doctor`)
  and applies once it does. A key someone else registers under a member's
  account is refused and attributed to whoever signed it. See
  [held events](../../operate/security/threat-model.md#held-events) and
  [account keys](../../operate/security/threat-model.md#account-keys).
- **Only the person you invite can use the invite.** An invite (to a
  workspace or a DM) carries a redeem key whose secret is only in the code,
  so another member who sees the invite on the workspace log can't redeem it
  in that person's place. See [Invites & joining](../features/invites.md).
- **A DM invite waits for their device.** Opening a DM with someone whose
  contact id your device doesn't know yet holds the invite, sealed to your
  device's key, and delivers it once their contact id arrives (for up to 7
  days), with the link as a fallback. See
  [People, contacts & DMs](../features/collaborators.md#when-their-device-isnt-reachable-yet).
- **Passkeys for admin changes.** Membership and role changes, device
  revocation, key rotation, guards, zones, workflow definitions, agent hosts
  and human-gated approvals need a passkey (Touch ID, Windows Hello, a phone,
  a security key), verified on every device. Register passkeys and a recovery
  key when you create a workspace (or in **Settings → Passkeys & keys**). See
  [Passkey presence](../concepts/security.md#passkeys).
- **Signed key rotations on every host.** Rotating the workspace key is a
  signed event on the workspace log, sealed to keys each device published
  itself; `ligus serve`, `ligus worker` and the CLI follow rotations too.
- **Secrets in the OS secret store.** Keys and tokens live in a dedicated
  macOS keychain, the Secret Service or `systemd-creds`. See
  [Key storage](../concepts/identity.md#key-storage).
- **Organization sign-in.** `ligus auth login` and Settings → Team sync sign
  in through [langstroth-auth](../../operate/deploy/ligus-auth.md) with your
  identity provider (setups for [Pocket ID](../../operate/deploy/ligus-auth-pocket-id.md)
  and [Dex](../../operate/deploy/ligus-auth-dex.md)) and keep a short-lived relay
  token fresh.

### Agents and runtimes

- **Bring your own runtime.** Hosted APIs (Anthropic, OpenAI, OpenRouter,
  Gemini), local models (Ollama, MLX and any OpenAI-compatible server) and
  CLI agents (Claude Code, Codex, Copilot CLI, Antigravity, aider, pi). See
  [Configuring a runtime](../getting-started/configuring-a-runtime.md),
  [Offline setup with local models](../getting-started/offline-local-models.md)
  and the [runtime matrix](runtime-matrix.md), which is run before every
  release.
- **Subscription CLIs over ACP.** Copilot CLI, Antigravity and Codex (and
  Claude Code with an API key) run over the
  [Agent Client Protocol](../addons/acp.md); their permission requests follow
  your tier or come to you as a question. Headless adapters are the fallback.
- **Typed tools for agents.** Agents file proposals, hand off, leave marks,
  read the workspace and ask you questions through the
  [Ligus tools](../addons/ligus-mcp.md). A question pauses the agent's turn
  until someone answers, from the desktop or the phone. Agents sign with
  their own keys and can only propose.
- **One agent-turn engine on every host.** The desktop, `ligus worker`,
  `ligus serve` and the [`lt` terminal app](https://github.com/langstroth-ai/ligus-term)
  run agent turns through the same engine, with the same repository gate and
  sandbox policy. See
  [One turn engine on every host](../concepts/agents.md#one-turn-engine-on-every-host).
- **You decide who can use your agents.** A personal agent is "Only me"
  until its owner opens it to everyone; a shared agent is everyone's unless
  an Admin restricts it. Every person behind a turn must be allowed, through
  hand-offs, cascades and workflows too, and the offline fallback never runs
  someone else's agent on the sender's device. Owners set daily budgets
  (turns per member, an estimated-spend cap), see per-member usage, can be
  notified when someone else uses an agent, and keep their plan window for
  their own requests. `@ligus` in a shared chat answers only the person
  whose device runs it, unless they open it in Settings. The `@mention` autocomplete greys out agents you can't
  use, and a model gateway can count per member through the pseudonymous
  `X-Ligus-Member` header. See
  [Who can use an agent](../concepts/agents.md#who-can-use-an-agent).
- **One answer per turn, from a device that has the code.** When several
  devices could answer a turn, they agree through signed claims; a host with
  a checkout of the chat's repository goes first, and a holder that goes
  quiet is replaced. See
  [Which device answers](../features/repositories.md#which-device-answers).
- **Multi-agent chats, workflows and proposal sets.**
  [Multi-agent collaboration](../features/multi-agent.md),
  [agentic workflows](../features/workflows.md) that agents author as
  reviewable proposals (the Workflows pane lists and runs them),
  [proposal sets](../features/proposal-sets.md) for weighing alternatives,
  [Flow](../features/flow.md) for hand-offs, routing and the task board, and
  [scheduled agents](../features/scheduling.md).
- **Workspace memory and task state.** Shared notes agents and people read
  and propose changes to, and live task state per chat. See
  [Workspace memory](../features/memory.md).
- **Review shows exactly what Implement does.** Each proposal shows its kind,
  author and signature, config impact and gates; Implement previews the exact
  command or instruction, agent, runtime, sandbox and network.

### Code

- **Workspace repositories.** A workspace names the repositories it works on;
  each device keeps its own checkouts, and hosts report which ones they have
  (never where). A chat picks its repository; chat branches start from a
  pinned base, applied proposals replay on every host, and an apply never
  half-applies. Shared repository and host aliases are names only. See
  [Workspace repositories](../features/repositories.md) and
  [Git integration](../features/git.md).
- **Code hosts.** GitHub (and GitHub Enterprise Server), GitLab, Forgejo,
  Gitea and Codeberg, with draft pull or merge requests opened from a chat
  branch, and fork-aware pull requests opened upstream. See
  [Code hosts](../features/code-hosts.md) and
  [Linked accounts](../features/linked-identities.md).
- **Sharing files.** Attachments in chats, checked before you save them (and
  run through your own scanner if you set one up). See
  [Sharing files](../features/attachments.md).

### Security

- **Agent processes run in an OS sandbox.** Seatbelt on macOS; bubblewrap +
  Landlock + seccomp on Linux, or a Landlock + seccomp tier where bubblewrap
  can't create a user namespace. No reads of Ligus's data dir or credential
  dirs, writes only in the worktree, and the network only through a per-turn
  egress proxy. A host without a sandbox runs no local agent turns. See
  [The OS sandbox](../concepts/security.md#os-sandbox) and
  [The Linux agent sandbox](../../operate/ops/linux-sandbox.md).
- **Your home dir is off limits to agents; the shell is the Owner's.** Every
  agent process runs with a home of its own for the turn. An Admin grants
  extra paths in **Settings → Sandbox** with a passkey, and a shell is used
  only in turns the workspace Owner starts unless an Owner grants it.
  `ligus doctor --sandbox` shows the effective policy. See
  [Your home dir is default-deny](../concepts/security.md#home-default-deny),
  [Grants on this device](../concepts/security.md#grants-on-this-device) and
  [The shell is the Owner's](../concepts/security.md#owner-only-shell).
- **One author gate on every host.** A turn runs at the role of the humans
  who started it: a write-capable turn needs an Admin's message and a
  read-only one a Contributor's; agent replies with no human behind them run
  read-only. See [The author gate](../concepts/security.md#author-gate).
- **Claude Code turns get only what the turn needs.** Ligus starts Claude
  Code without your own settings, hooks, plugins, skills and MCP servers, and
  without cloud routines or background features; turn your own setup back on
  per workspace in **Settings → Guards → Your own agent setup**. See
  [What a Claude Code turn can and can't do](../concepts/security.md#claude-code-turn).
- **Egress presets.** Opt-in sets of hosts for a chat's egress allow-list
  (`package-registries`, `claude-connectors`). See
  [Egress presets](../concepts/security.md#egress-presets).
- **Trust this workspace.** Runtimes and MCP servers a repository supplies
  stay inert until you enable them on your device (`ligus trust`). See
  [Trust this workspace](../concepts/security.md#workspace-trust).
- **Workspace guards.** Settings → Guards collects
  [dearth mode](../features/guards.md#dearth-mode),
  [chat lockdown](../features/guards.md#chat-lockdown),
  [plan-window throttles](../features/guards.md#plan-windows-staggered-throttles)
  and [hygiene](../features/guards.md#hygiene), on top of
  [one sandbox envelope for every runtime](../concepts/security.md#the-sandbox-envelope-around-every-agent-turn).
- **Telemetry stays on your device.** Turn measurements are device-local
  facts (`ligus facts export --jsonl`); only a bounded daily outcome summary
  syncs. See [Telemetry](../concepts/security.md#facts).

### Phone and always-on hosts

- **Ligus on your phone.** An iOS app that pairs with your own `ligus serve`
  box, directly or through a relay tunnel. What you do as yourself from the
  phone (post, approve or reject, answer an agent's question, clear a
  lockdown, ask a host to apply) is signed by the phone's own key, with your
  passkey where the rules need it. See
  [Ligus on your phone](../features/phone-app.md),
  [Remote access for your phone](../../operate/networking/remote-access.md) and
  [Phone actions](../../operate/reference/serve-api.md#phone-actions).
- **serve and worker boxes are their own members.** A `ligus serve` or
  `ligus worker` box joins as its own **service member**, never as a
  person's device: at most Contributor, its votes never count as a person's
  approval, and it admits no one. An Admin admits a box once with a passkey
  (desktop, phone, or `ligus admit issue`). See
  [Admitting a box](../../operate/ops/admitting-a-box.md) and
  [Running ligus serve](../../operate/ops/serve-box.md).
- **Apply on a host.** **Apply on ‹host›** (phone and desktop) asks one named
  host to apply an approved proposal; only that host applies it, once. There
  is no auto-apply. See [Apply on a host](../../operate/ops/serve-box.md#apply-on-a-host).
- **Repos from the phone.** `ligus serve` lists the host's checkouts, clones
  on demand, switches a chat's repo, pulls, and opens a pull request from the
  chat branch. See [Repos on the home host](../../operate/ops/serve-repos.md).
- **Typing indicators**, sealed under the workspace key so the relay doesn't
  see who is typing where. See [Serve API: typing](../../operate/reference/serve-api.md#typing).
- **Host dashboard.** A configurable status page for a box. See
  [Host dashboard](../features/dashboard.md).

### Install and deploy

- **Start at login on macOS (optional).** `deploy/local/ligus-local start
  --launchd` installs a per-user LaunchAgent for a `serve` or `worker` box, so
  it starts when you log in and is restarted if it exits; `stop --launchd`
  removes it and `status` shows whether it is installed and running. The
  plist runs `ligus` without a shell and carries no secrets. See
  [Start at login on macOS](../../operate/deploy/personal-fleet.md#start-at-login-on-macos).
- **Homebrew.** Formula `ligus`, cask `ligus-app`, tap `langstroth-ai/ligus`;
  or the `install.sh` one-liner for the CLI, which checks the release's
  SHA-256 file. See [Install with Homebrew](../getting-started/homebrew.md).
- **Deployment guides** for each supported shape, from a
  [solo laptop](../../operate/deploy/solo.md) to a
  [personal fleet](../../operate/deploy/personal-fleet.md), a
  [team on a relay](../../operate/ops/deployment.md) and
  [Kubernetes (preview)](../../operate/deploy/kubernetes.md) with Helm charts
  and a container image for the `ligus` binary (`deploy/container`). See
  [Choose a deployment](../../operate/deploy/index.md).
- **Security and operations docs.** A [security model](../../operate/security/index.md),
  [threat model](../../operate/security/threat-model.md),
  [runbooks](../../operate/security/runbooks.md),
  [operations](../../operate/ops/operations.md), and references for the
  [CLI](cli.md), [environment variables](../../operate/reference/env-vars.md),
  [serve API](../../operate/reference/serve-api.md) and [settings](settings.md).
