# Security & trust

Ligus is end-to-end encrypted and the relay is content-blind. This page states
the guarantees you can rely on when a workspace syncs through a relay. A
local-only workspace (no relay) puts nothing on the wire and is unaffected by
everything below.

## E2EE is mandatory for relay sync

Ligus **refuses to push plaintext to a relay**. A workspace configured for sync
but with no workspace key does not sync — the app surfaces a **Sync error**
telling you to configure a key. The relay therefore only ever holds sealed
(E2EE) bodies; there is no "encrypt later" mode that leaks cleartext in the
meantime. The rule holds inbound too: a device that holds the workspace key
never applies an unsealed body from the relay, so a relay can't inject
events into an encrypted workspace. (Plaintext history a workspace left on a
relay before it had a key therefore doesn't appear on devices that fetch it
later.)

## The workspace key never transits the relay

The key is exchanged **out-of-band**:

- The `hivews1:` invite code carries the key *inside the code itself*, so share
  the code over a channel you trust — paste it directly to the joiner. See the
  [invite code format](../../operate/reference/invite-payload.md).
- [Inviting a co-member](../features/invites.md#invite-someone-you-already-share-a-workspace-with)
  seals the code to their verified devices instead, so nothing sensitive is
  copy-pasted; the relay only stores the sealed drop.

The old relay-brokered "short code" that published the key to the relay's
pairing store has been **removed**; the relay is never a party to key exchange.

## Quantum-safe key delivery {#quantum-safe-key-delivery}

When the workspace key is rotated, or a box, computer or DM gets it, Ligus
seals a copy to each receiving device, and the relay keeps those sealed copies.
Someone who records them today could try to open them years from now with a
quantum computer ("harvest now, decrypt later"). So each device also has a
post-quantum key (ML-KEM-768, FIPS 203), and Ligus seals with both: X25519 and
ML-KEM together. A sealed copy stays closed as long as either one holds.

- Devices on this version publish their post-quantum key on their own, and
  new keys are sealed to them with both from then on. A device on an older
  Ligus still gets the X25519-only seal: **Settings → Profile → My devices**
  marks your own such devices "update for quantum-safe keys", and Admins see
  everyone's in **Settings → Passkeys & keys**.
- An Admin can turn on **Require quantum-safe key delivery** there. It waits
  until every device that receives the key has a post-quantum key (the
  section lists the ones that don't). Then it **rotates the workspace key**
  and records the setting, each confirmed with your passkey: protection
  starts with a key that was never sealed the old way. Stopped after the
  first confirmation, the key has rotated and nothing is required yet.
- While it is on, devices on an older Ligus get no new keys and can't be
  admitted or linked until they update; a rotation an older Ligus seals the
  old way is refused by every current device. An invite to someone you share
  a workspace with reaches their drop box only for their devices with a
  post-quantum key; otherwise you hand them the link yourself.
- **The phone.** Its session with your box is keyed with a pre-shared key
  from pairing as well as X25519, so a recording of it stays closed too
  (both the box and the phone app on this version; already-paired phones
  need no re-pairing). That key is as safe as the pairing code, so scan the
  QR code on the spot rather than sending the pairing link over a chat or a
  remote terminal. While the setting is on, a box gives invites, codes and
  code-host tokens only to a phone whose session uses it, and asks an older
  phone app to update.
- Messages sent before that rotation stay exactly as protected as before; no
  setting can change what was already recorded.
- Once a device runs this version, don't roll it back: an older Ligus can't
  open the new seals, so it stops receiving new keys until it is updated
  again.

The design, the exact construction and its tests are in
[`docs/design/hybrid-key-seal.md`](https://github.com/langstroth-ai/ligus/blob/main/docs/design/hybrid-key-seal.md).

## The relay is content-blind

Every envelope is sealed with ChaCha20-Poly1305 *before* it leaves the device;
the relay stores and forwards ciphertext only. It cannot read your traffic, and
because it never holds the key it cannot help you recover a lost one.

## Authorization is enforced on ingest, not just at authoring

Governance is re-checked when a synced event is **projected**, not only when it
is authored. A membership change, a `MemberRoleChanged`, or a workspace-config
change from an author who lacked the required role is **dropped during
projection** — deterministically, on every device, so convergence is preserved.

A malicious member therefore cannot forge a validly-signed
`MemberRoleChanged{ self: Viewer → Owner }` to seize the workspace: the
signature verifies, but the author's role at that point did not permit the
change, so every peer drops it. Membership is workspace-wide (via the config
log) and roles are **Owner / Admin / Contributor / Viewer**.

### One engine, judged at each event's position {#authz-at-position}

Every event a device folds, and every event it authors, goes through the
same authorization engine, so authoring and folding can't disagree:

- **Roles as of the event.** Each chat event stamps the position of the
  workspace config log its author had seen. Proposal-set steps, votes and
  applies are judged against the roster **at that position**, never today's:
  demoting an Admin later doesn't undo their decisions, and promoting
  someone later doesn't validate steps they took before. An event whose
  position hasn't synced to this device yet **waits** (it is kept, left out
  of the chat, and blocks side effects on the proposal it touches) and is
  decided once it can be.
- **Members only.** Every author must be a workspace member at the event's
  position. Joining needs a single-use invite an Admin issued; a removed
  account also needs an Admin to re-add it.
- **Votes that mean something.** A vote counts only from the voter it
  names, at their role then (the role a vote claims is ignored), and only
  for the content digest it names; editing a proposal's patch voids earlier
  votes. Proposal status is derived from counted votes, and *Applied* comes
  only from a human member's apply event for the approved content. A vote
  from a `ligus serve` or `ligus worker` box (a service member) counts at
  its role but never as a person's approval (see
  [Phone and serve approvals](../../operate/security/index.md#roles)).
- **Agents.** An agent can sign with its own key, certified by the host it
  is bound to and retired when it moves; such events are judged by a capped
  Agent tier that never votes, applies or administers.
- **Clocks that can't run ahead.** Every event names the newest event of its
  log its author held, and its order number (its lamport) must be exactly one
  past it. An event held back after it was written (by its author, or by a
  box holding a phone's action) therefore sorts where it was written, never
  after events written later, and a made-up clock is refused on every
  device (see [the threat model](../../operate/security/threat-model.md#lamport-bounds)
  for what an author can still choose).
- **Versioned rules.** The rules are versioned on the config log; a version
  this build doesn't know makes the workspace read-only on this device.
- **Bytes as received.** Envelopes are verified, stored and re-sent as the
  bytes received, so an event from a newer build keeps fields this build
  doesn't know and still verifies everywhere.
- **No environment.** Nothing that decides which events fold reads the
  environment; `LIGUS_IDENTITY_MODE` is ignored.

The workspace **founder is pinned via the invite**: the invite carries the
founding identity and a fingerprint of the founder's account key, a joining
device pins both, and projection only accepts the real founder's seed as the
base snapshot. So a malicious keyholder can't forge a competing base, or a
second key for the founder, to hijack or fork the workspace out from under
everyone else. Trust rosters are kept per workspace: a removal in one
workspace doesn't touch devices in another.

### Proposal comments are by their signer {#comment-authorship}

Since 0.2.0 a comment on a proposal counts only when the member it names as
its author is the member who signed it; any other is refused. It shows the
signer's real role, not one the comment claims, and **Send to agent to
revise** forwards only verified comments to the agent. A proposal's comment
thread only grows: an edit to the proposal keeps the thread, and an edit
that changes an existing comment is refused.

This check runs on each member's own device. A member still on 0.1.x can
see a forged comment under someone else's name and forward it to an agent,
so **upgrade every member** of a workspace (each desktop and any
`ligus serve` box) to 0.2.0 or later.

## The sandbox envelope around every agent turn

The workspace, not each runtime, decides how far an agent turn may reach, and
the same rules apply whether the turn runs on Claude Code, Codex, aider, pi or
an API model calling MCP tools:

- **Isolated worktree.** An agent that can edit files runs in its own git
  worktree, and its changes come back as a proposal for review. While the
  envelope is tightened (Guarded mode, a chat lockdown), a turn that can't get
  a worktree is refused instead of running in place.
- **Filesystem allow-list.** Agents never write into `.git`, `.ligus`,
  `.claude`, `.vscode` or the workspace config files. Ligus's built-in file
  tools and the OS sandbox (below) both read this list from the envelope.
- **Egress policy.** Normally *open*, which does **not** mean the whole
  internet: an agent reaches the network only through its turn's [egress
  proxy](#os-sandbox), which allows its model provider, the chat's MCP
  servers, any [network presets](#egress-presets) you switched on, and the
  [links you sent](#linked-hosts) in the message that started the turn.
  Everything else is blocked, and the chat says so. Tightened, it is either
  *allow-listed MCP servers only* or *closed*. Ligus enforces it per runtime: Claude Code loses its web and shell
  tools and every MCP server outside the list; Codex runs with network access
  off; API models only see allowed MCP servers and never `run_command`.
  Runtimes Ligus can't confine from outside (aider, pi, Hermes, Antigravity,
  Copilot) are **refused** while egress is restricted, with a note in the chat.
- **Secret redaction.** API keys, tokens, private keys and Ligus invite codes
  in an agent's reply are masked before the reply is written to the log, so
  they never reach other members or the relay. Ligus's **own** secrets are
  masked by exact value as `[ligus-secret]`: the serve token, relay `hrt1`
  tokens, phone pairing credentials, device and workspace key seeds, and
  every key or token in this device's settings. That covers streamed
  replies and proposal titles, bodies and diffs.
- **No repository code run by Ligus.** Ligus's own git calls (worktrees,
  diffs, apply, the hygiene sweep) never run the repository's hooks or
  fsmonitor, and Claude Code loads no settings, hooks or plugins from the
  repository in any Ligus turn (nor your own, unless you
  [opt in](#claude-code-turn)).
- **An allow-listed environment.** Agent CLIs, MCP servers, `run_command`
  and pre-flight tests start with an empty environment plus an allow-list:
  `PATH`, `HOME`, `USER`, `LOGNAME`, `SHELL`, `LANG`, `LC_*`, `TZ`, `TERM`,
  `TMPDIR`, the CA variables, `XDG_*` on Linux, the CLIs' own config-dir
  variables when you set them, the proxy variables Ligus sets, git
  attribution, and **one** provider key: the one you configured for that
  runtime in Ligus. A key in Ligus's own environment (`ANTHROPIC_API_KEY`,
  `OPENAI_API_KEY`, …) is no longer inherited; Ligus still uses it for its
  own API calls. Claude Code therefore uses its subscription login unless
  you give its runtime a key in Ligus.
- **No remote images in chat.** Markdown images from remote URLs render as
  links, so a reply can't send data to a server just by being displayed.

On Kubernetes the same envelope becomes the turn executor's pod spec and
NetworkPolicy.

## The OS sandbox around agent processes {#os-sandbox}

Every process Ligus starts for a turn (a CLI agent, a stdio MCP server,
`run_command`, a pre-flight test) runs inside an OS sandbox planned from the
envelope, the runtime and the author gate. The plan is the same on the
desktop, `ligus serve`, `ligus worker` and `ligus agent`.

On Linux this is the strongest of [three tiers](../../operate/ops/linux-sandbox.md):
bubblewrap + Landlock + seccomp where bubblewrap can create a user
namespace; Landlock + seccomp without namespaces where it can't (Ubuntu
24.04, whose AppArmor restricts user namespaces); none, with write-capable
turns refused, where neither is available. The table shows the first.

| | macOS (Seatbelt, `sandbox-exec`) | Linux (bubblewrap + Landlock + seccomp) |
|---|---|---|
| Your home dir | **denied** (reads and writes) except what [the home allow-list](#home-default-deny) lets back in | an empty tmpfs over it, with the allow-list bound back in read-only |
| Writes | the turn's worktree (only when the turn may write), its scratch dir and per-turn home, signed read-write grants | the same, as bind mounts on a read-only `/`; Landlock limits writes to them again |
| Never readable | Ligus's data dir (keys, `settings.json`, the database, `serve.token`), a `--token-file` elsewhere, `~/.ssh`, `~/.gnupg`, `~/.aws`, `~/.config/gcloud`, `~/.kube`, `~/.docker/config.json`, `~/.netrc`, `~/.git-credentials`, forge CLI logins (`~/.config/gh`, `glab-cli`, `tea`, `hub`), even inside a granted dir | the same (tmpfs over them, mounted after every bind so a grant of a parent dir can't bring them back), plus `$XDG_RUNTIME_DIR`, so the D-Bus session bus and Secret Service are out of reach |
| Read-only inside the worktree | `.git`, the protected dirs, `ligus.config.toml`, `.envrc`, matched by name at any depth and in any case (`sub/.claude/`, `.CLAUDE/`) | the same names at the top level (a missing one is pinned by an empty read-only directory); Linux file systems are case-sensitive, so `.CLAUDE/` is a different directory no CLI reads. Nested names are not pinned, but Ligus's own file tools and ACP `fs/*` refuse them |
| Network | denied except the turn's egress proxy on loopback | a fresh network namespace; the only way out is the egress proxy through a socket |
| Other | | seccomp denies `ptrace`, `process_vm_*`, `mount`, `bpf`, `keyctl`, kernel-module and `kexec` calls, new user namespaces, and new unix sockets (`socket(AF_UNIX)`), so `docker.sock`, an ssh-agent or a desktop service can't be reached; `socketpair` still works, and the Ligus MCP server is reached through a loopback forwarder inside the sandbox. Known host sockets (`docker.sock`, `podman.sock`, `containerd.sock`, `$SSH_AUTH_SOCK`) are also masked. `LIGUS_SANDBOX_UNIX_SOCKETS=allow` on the device lifts the unix-socket filter (the masks stay) for tools that need sockets of their own |

- **cwd and HOME.** An agent never runs in your home directory, in `/` or in
  Ligus's data dir, and `HOME` is never your real home (see
  [below](#home-default-deny)); a turn without a worktree gets a fresh scratch dir
  (`$TMPDIR/ligus-turn-…`, mode 0700). Claude Code's own scratch
  (`CLAUDE_CODE_TMPDIR`) points there too, because it can't write
  `/tmp/claude-<uid>` inside the sandbox. The dir is removed when the turn
  ends or is cancelled; one a killed turn or a killed host left behind is
  swept at startup and every ten minutes, once no running process owns it
  and it is older than the longest turn (`LIGUS_TURN_TIMEOUT_SECS` plus ten
  minutes).
- **Egress proxy.** Each turn gets its own HTTP `CONNECT` proxy on
  `127.0.0.1`, with a random credential in the child's `HTTPS_PROXY`. It
  allows exactly the runtime's model endpoints (Claude Code:
  `api.anthropic.com`, `platform.claude.com` (where its sign-in token is
  refreshed), `console.anthropic.com`, `claude.ai`, and no telemetry or
  feature-flag host; Codex:
  `api.openai.com`, `chatgpt.com`, `auth.openai.com`; Copilot:
  `api.githubcopilot.com`, `github.com`, `api.github.com`; Antigravity: the
  Google endpoints; an API runtime: its base URL) plus the hosts of the MCP
  servers this chat may reach. Under Guarded mode only the allow-listed MCP
  servers' hosts are added; under a chat lockdown only the model endpoints
  remain. The `CONNECT` host and the TLS server name (SNI) must both match;
  there is no TLS interception, except for the three GitHub hosts when you
  turned on [your GitHub login](../features/code-hosts.md#github-login) for
  agents on this device. Every refused endpoint is recorded as a
  content-free decision and logged (host and port). A refused endpoint that
  may have mattered shows as a system note in the chat naming it; [known
  optional hosts](#refused-optional) are blocked quietly. A tool that ignores `HTTPS_PROXY`
  simply has no network. To let agents reach more hosts on your device under
  the normal envelope, send the link in your message ([links you
  send](#linked-hosts)), switch on an [egress preset](#egress-presets), or
  set `LIGUS_SANDBOX_EGRESS_ALLOW`.
- **Keychain (macOS).** Copilot and Antigravity keep read access to the
  login keychain files, because their sign-ins live there. Claude Code's
  keychain sign-in is copied into its turn home as a credentials file and
  Codex signs in from `auth.json`, so those turns (and any turn that runs on
  a key configured in Ligus) lose the keychain: anything that can run
  `/usr/bin/security` reads every item that trusts it without a prompt.
  That holds for Copilot and Antigravity turns too: the profile can't pick
  items, so a turn with a shell (an Owner's) can read every item whose
  access list trusts `/usr/bin/security` (the gh token go-keyring stores,
  Claude Code's own item, other CLIs' logins), not only its own sign-in.
  Every other agent process can't read the keychain files. Ligus's own
  secrets are protected by their access list and by the data-dir deny, not
  by the keychain allowance: the login-keychain item that unlocks them
  trusts only the Ligus binary, so a read through `security` from a turn
  makes macOS ask you (answer **Deny** to a keychain prompt you didn't
  expect), and the keychain it unlocks lives in Ligus's data dir, which no
  turn can read.
  `ligus doctor --sandbox` and Settings → Sandbox show the keychain as
  denied for a CLI that is signed in by file.
- **Codex** runs its commands inside Ligus's sandbox instead of its own
  (Seatbelt and bubblewrap sandboxes can't nest).
- **No sandbox, no local agents.** Where no sandbox is available
  (Windows, a Linux host with neither bubblewrap and user namespaces nor
  Landlock 6.7+, `LIGUS_SANDBOX=off`), Ligus spawns nothing on a model's
  behalf: every CLI agent turn (read-only ones too), `run_command`, an
  approved proposal's command, a pre-flight test and a stdio MCP server is
  refused, with a note naming the platform and how to get a sandbox. An
  HTTP/API model still answers, as plain chat: it gets no built-in file
  tools, no `run_command` and no stdio MCP servers (the Ligus chat tools,
  which touch no local files, stay). `ligus doctor` says which tier a host
  uses and why.
- **The Landlock tier (Linux without user namespaces)** enforces the same
  reads, writes and egress allow-list without namespaces, with known gaps:
  TCP is limited by port rather than address, other processes are visible,
  and nothing can be created at the worktree's top level. See
  [The Linux agent sandbox](../../operate/ops/linux-sandbox.md), including the
  [AppArmor profile](../../operate/ops/linux-sandbox.md#apparmor-profile) that
  restores bubblewrap on Ubuntu 24.04 (`ligus doctor --sandbox` prints it for
  the host).
- **Why the macOS profile is default-allow.** The Seatbelt profile allows
  by default and then denies what matters: every file write outside the
  turn's paths, reads of Ligus's data and your credential dirs, all network
  except the proxy and the Ligus MCP socket, LaunchServices and RunningBoard
  (no app launches, not even suspended ones), XPC services bundled in an
  app the agent could write (launchd would start them outside the profile),
  signals to processes outside the sandbox, preference writes through
  `cfprefsd`, Shortcuts, Apple Events and the pasteboard. A default-deny profile would also have to allow, by name,
  every Mach service, sysctl, IOKit class and file the agent CLIs and the
  tools they run need: `securityd` and `trustd` (the subscription logins and
  TLS), `opendirectoryd`, `notifyd`, `logd`, `cfprefsd`, POSIX shared memory
  for Node, ttys, and the toolchains agents call (`cargo`, `npm`, `python`,
  `go`, `git`). Those differ per CLI and per macOS release, and a missing one
  fails a turn in ways that look like CLI bugs. That is too much risk for
  0.1, so it stays a planned change. What default-allow leaves open:
  agents can look up other Mach/XPC services (one that acts on their behalf
  runs outside the profile), read files outside the denied dirs, and run any
  program, all as your user and still under the write, read and network
  rules above.
- **One control among several.** The sandbox does not replace the author
  gate, the MCP role gate, review of proposals or the human gate, and it is
  not a boundary against kernel bugs.

### Your home dir is default-deny {#home-default-deny}

Every process Ligus starts for a turn (a CLI agent, `run_command`, an
approved command, a pre-flight test, a stdio MCP server) runs with your home
dir unreadable and unwritable, on Seatbelt, bubblewrap and Landlock alike.
Only these come back:

- **the turn's worktree** (writable when the turn may write; `.git` and the
  protected config stay read-only), even when it sits under your home;
- **the turn's scratch dir and its own home**
  (`$TMPDIR/ligus-turns-<uid>/ligus-turn-…/home`). `HOME`,
  `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `XDG_STATE_HOME` and
  `XDG_CACHE_HOME` point there, so `~/.npm`, `~/.cache/pip`,
  `~/.cargo/registry` and the like are the turn's own and disappear with it.
  A CLI agent's turn home also holds copies of the config and sign-in files
  it needs to start; the turn home of any other process is empty but for
  a `.gitconfig` with your git identity;
- **read-only, the allow-list below**, plus the read-only paths of the
  [signed grants](#sandbox-grants);
- **read-write, the read-write paths of the signed grants** and
  `LIGUS_SANDBOX_WRITE_ALLOW` on that device.

Directories on the way to an allowed path keep their metadata readable on
macOS (so `stat`, `getcwd` and `realpath` work), but they can't be listed.

**Other turns' scratch dirs stay out.** Every turn dir is made in one
private dir (`$TMPDIR/ligus-turns-<uid>`, mode 0700, refused if someone
else made it first), and each executor denies that dir but the turn's own:
a concurrent turn's home holds its CLI's sign-in (a Copilot `hosts.json`
is a GitHub token), which another turn could otherwise read from the
shared temp dir. On bubblewrap the dir is an empty tmpfs, so a turn that
starts later isn't visible either; on Landlock rules name inodes, so a dir
made later is outside every rule.

**The real home, whatever `HOME` says.** Ligus also looks your home up in
the password database (`getpwuid_r`). When `HOME` is unset, that home is
the one denied; when `HOME` names another dir, both are: the password
database's home is a hard deny, with its credential dirs, and a worktree
inside it stays reachable the way one inside a data dir does.

**A protected path that is a symbolic link refuses the turn.** The
executors keep `.git`, the protected dirs (`.ligus`, `.claude`, `.vscode`,
...), `ligus.config.toml` and `.envrc` read-only by naming or binding what
they resolve to, so a link out of the worktree (committed to a repository,
`.envrc -> ../../.ssh`) would bring its target into the turn, and the
link itself could be replaced. A turn that may write such a checkout is
refused with a note naming the path; replace the link with the file or dir
itself.

**The git identity.** Ligus reads `user.name` and `user.email` from your
global git config (on the host, outside the sandbox) and writes only those
two values into the turn home's `.gitconfig`. The rest of your git config
can name credential helpers, URL rewrites that embed tokens, and includes of
other files, so it is never copied and `~/.gitconfig` is not readable.

**Toolchain roots.** A per-turn home would hide toolchains from their own
shims (rustup looks for `$HOME/.rustup`), so these variables point at your
real, read-only dirs when they exist (a value you set yourself is kept):
`RUSTUP_HOME` (`~/.rustup`), `PYENV_ROOT` (`~/.pyenv`), `VOLTA_HOME`
(`~/.volta`), `NVM_DIR` (`~/.nvm`), `ASDF_DATA_DIR` (`~/.asdf`),
`MISE_DATA_DIR` (`~/.local/share/mise`), `UV_PYTHON_INSTALL_DIR`
(`~/.local/share/uv/python`), `SDKMAN_DIR` (`~/.sdkman`) and `PNPM_HOME`
(`~/Library/pnpm` on macOS, `~/.local/share/pnpm` on Linux). `CARGO_HOME`
is not among them: cargo's default, `$HOME/.cargo`, is then the turn's own,
so downloads and the registry cache are the turn's.

#### The allow-list (read-only) {#home-allow-list}

Each entry is read-only, is added only when it exists, and never includes
a credential dir. Install dirs only: binaries, libraries and version files.

| Path under `~` | Who gets it | Why it is safe to read |
|---|---|---|
| `.cargo/bin` | every process | rustup proxies and cargo-installed tools; binaries only (`~/.cargo` holds registry credentials and stays denied) |
| `.rustup` | every process | Rust toolchains and the default-toolchain setting; no credentials |
| `.local/bin` | every process | user-level launchers (pipx, `uv tool`, `pip --user`, the Claude Code installer) |
| `.local/share/claude` | every process | Claude Code's native install (the versions `~/.local/bin/claude` points to) |
| `.claude/local` | every process | Claude Code's local npm install |
| `.nvm/versions` | every process | nvm's Node versions and their global packages (codex, copilot, pi) |
| `.volta` | every process | Volta's Node toolchains and shims |
| `.local/share/fnm`, `.fnm` | every process | fnm's Node versions |
| `.npm-global` | every process | a user npm prefix for global packages |
| `.bun/bin`, `.deno/bin` | every process | Bun, Deno |
| `.pyenv` | every process | pyenv's Python versions, shims and version file |
| `.local/share/uv/python` | every process | Python builds uv manages (a venv links to its interpreter) |
| `.local/share/uv/tools` | every process | tools installed with `uv tool` (aider) |
| `.local/pipx/venvs`, `.local/share/pipx/venvs` | every process | pipx's app venvs (aider) |
| `.asdf`, `.local/share/mise` | every process | asdf's and mise's installs and shims |
| `.sdkman/candidates` | every process | SDKMAN's JDKs and build tools |
| `Library/pnpm`, `.local/share/pnpm` | every process | pnpm's home (macOS, Linux) |
| `go/bin` | every process | Go tools installed with `go install` |
| every `PATH` entry under your home | every process | you put its binaries on `PATH`; the home itself and anything in or above a credential dir are left out |
| the program's own install dir | that process | when the program (or the `PATH` launcher that links to it) lives under your home: the directory it resolves to, or the prefix above it when that is a `bin` (Codex's standalone install under `~/.codex/packages/…`, a venv, an npm package). Never the home itself and never a dir directly in it: `cargo` in `~/.cargo/bin` gets `~/.cargo/bin`, not `~/.cargo` (which holds `credentials.toml`), and a launcher in `~/.local/bin` gets that dir, not `~/.local` |
| `Library/Keychains`, `Library/Preferences/com.apple.security*.plist` (macOS) | Claude Code, Codex, Copilot, Antigravity | the login keychain their sign-in may live in; taken away again when the turn's sign-in is a file (Claude Code, Codex) or a key configured in Ligus |
| `.claude/plugins`, `skills`, `agents`, `commands` | Claude Code, with the workspace's opt-in to your own setup | your own Claude Code setup, linked into the turn home read-only |
| `LIGUS_SANDBOX_READ_ALLOW` | every process on that device | your device-local choice; the only way to open a credential dir such as `~/.aws` |

Deliberately **not** on it: `~/.cargo` itself (`credentials.toml`,
`config.toml` can carry registry tokens), `~/.gitconfig`, `~/.npmrc`,
`~/.config/*` (tool configs and logins), the CLIs' real config dirs (the
turn home holds the copies they need), your documents, other repositories
and other workspaces' worktrees, and every credential dir in the table
above.

The Landlock tier keeps its limit inside the worktree: nothing can be
created directly in the worktree's top-level directory.

#### Signed grants: more paths, chosen by the workspace {#sandbox-grants}

When agents need more (a dataset, a shared cache, a scratch dir), an Admin
grants it in **Settings → Sandbox**. Grants are a signed event on the
workspace config log (`WorkspaceSandboxSet`, the whole set each time), so
every device judges them the same way:

- **Paths** for every agent or for one agent, read-only or read-write: an
  Admin's change, confirmed with a passkey. Each path is `~/…` (under the
  home of whichever host runs the agent) or absolute, normalized, at most
  256 bytes, never `~` or `/` itself; at most 32 paths per list and 64 agents.
- **An agent's shell grant** ([below](#owner-only-shell)): the Owner's,
  confirmed with a passkey. An Admin's set that turns any agent's shell on
  or off is refused.
- **An agent's local-servers switch** ([below](#local-servers)): the
  Owner's, confirmed with a passkey, like the shell.
- **Never an agent's.** Agents can't hold presence, so no agent, and no
  phone key, sets grants.
- **A grant never opens Ligus's data dir, a secret file or a credential
  dir**, even one naming it or a dir above it: those stay denied inside it.
  Credential files beside tool config count too: a grant of `~/.cargo`,
  `~/.m2` or `~/.gradle` reads what else is there but never
  `credentials.toml`, `settings.xml` or `gradle.properties`, and `~/.npmrc`,
  `~/.yarnrc.yml`, `~/.pypirc`, `~/.gem/credentials`, `~/.azure`, `~/.oci`,
  `~/.config/op`, `~/.password-store`, `~/.vault-token`, `~/.pgpass` and
  `~/.my.cnf` are hard denies.
  Every path that opens part of the home (a grant, an allow-list entry, a
  `PATH` dir) is judged where it resolves, too: one that is a symlink to
  your home, to a dir above it or into a denied path opens nothing, and a
  grant of a dir above your home (`/home`, `/Users`) opens nothing in it.
- **A read-write grant never makes writable what runs as you outside the
  sandbox**: a `PATH` or toolchain dir (a planted `git` there would run
  unconfined the next time you type it), `~/bin`, `~/.bin` and
  `~/Applications`, your shell startup files (`.zshrc`, `.bashrc`,
  `.profile`, `.bash_aliases`, `.zsh`, oh-my-zsh, starship, fish and
  nushell config), login items and autostart entries
  (`~/Library/LaunchAgents`, `~/.config/autostart`, `~/.config/systemd`),
  interpreter startup and user site dirs (`~/.local/lib` and
  `~/Library/Python`, where a `.pth` file runs on every Python start;
  `.pythonrc`, `.ipython`, `.irbrc`, `.gem`), package caches a build
  compiles or installs from (all of `~/.cargo`, whose
  `registry/src/*/build.rs` runs on your next build; `~/.m2`, `~/.gradle`,
  `~/go/pkg`, `~/.deno`, `~/.bun`), tool plugins (`~/.docker/cli-plugins`,
  gh extensions, Terraform providers), the config of tools that run
  commands from it (`~/.gitconfig`, `~/.config/git`, the dirs your global
  `core.hooksPath` and `init.templateDir` name, `~/.npmrc`, pip and yarn
  config, `~/.cargo/config.toml`'s `build.rustc-wrapper`), editors and
  terminals (VS Code, Cursor and Zed tasks and extensions, vim, emacs,
  kitty, WezTerm, Ghostty), macOS automation (`~/Library/Services`,
  `~/Library/Scripts`, `~/Library/Preferences`), and install prefixes you
  may own outside the home (`/opt/homebrew`, `/usr/local`, `/opt/local`,
  `/Applications`). A grant that names one of them, or a dir that holds one
  (`~/.config`, `~/Library`), is applied read-only. Cron tables, systemd timers
  started over D-Bus, and launchd jobs aren't files under your home, so a
  grant doesn't reach them; the sandbox's own rules do (on macOS launchd
  refuses job submissions from a sandboxed process and Apple Events are
  denied; on Linux unix sockets are filtered and `crontab` runs without
  its privileges under no-new-privs). A read-write grant of a project dir is
  still code you will run: an agent can change its `.git/hooks`,
  `.git/config`, `.envrc`, `.vscode/tasks.json`, `Makefile` or `build.rs`,
  which run when you next work there. Grant a repository read-write only
  when you would review what lands in it.
- **Paths are compared without case on macOS and Windows**, whose file
  systems ignore it, so `~/.SSH` or `~/Library/launchagents` is judged as
  `~/.ssh` and `~/Library/LaunchAgents` even before the dir exists.
- **Judged when planned, checked again when bound.** A path is judged
  where it resolves when the turn's plan is made, and the plan keeps the
  resolved path. The Linux executors drop an entry that resolves elsewhere
  by the time they bind it (a grant swapped for a symlink in between, by
  an agent with write access beside it), and the Landlock tier opens each
  path without following a final symlink and keeps it only if the open
  descriptor still names that path. Seatbelt names paths in a profile the
  kernel resolves on every access, with the hard denies last. What is left:
  on the bubblewrap tier, the moments between the last check and
  bubblewrap's own mount.
  `LIGUS_SANDBOX_READ_ALLOW` and `LIGUS_SANDBOX_WRITE_ALLOW` stay
  device-local, and only the read list may open a credential dir.

#### Grants on this device {#grants-on-this-device}

A grant opens paths, and an agent's shell, on the computer of every member
whose device runs that agent, so each device decides whether it applies
them: **Settings → Sandbox → Apply workspace sandbox grants on this
device**.

- **On by default for the workspace Owner's own devices** (and in the
  device-local workspace): the Owner grants the shell and stands behind the
  grants.
- **Off by default for every other member's device**, including an Admin's
  who saved the grants: their turns run with the default allow-list and the
  Owner-only shell until the device's user turns it on. A device that
  doesn't apply them shows the policy without them, so what the effective
  policy lists is what runs there.
- **A headless host** (`ligus worker`, `serve`, `agent`) uses
  `LIGUS_SANDBOX_GRANTS=apply` or `ignore`; unset, only a host whose user is
  the workspace Owner applies them. `ligus doctor` prints the decision and
  why, `ligus doctor --sandbox` lists the grants and whether they are in
  force here.
- **A change waits in the Inbox.** When the signed grants differ from what
  this device's user last saw, the [Inbox](../features/inbox.md) says so (and
  whether this device applies them) until they review it in Settings →
  Sandbox or dismiss it. Your own
  change needs no notice.

#### See the effective policy {#effective-policy}

Settings → Sandbox shows, per runtime the workspace's agents use (or for one
agent), every path an agent turn may read or write on this device with the
reason, what is denied, the shell rule, and the grants in force. On a box:

```sh
ligus doctor --sandbox [--runtime claude|codex|copilot|agy|aider|pi|hermes|commands] [--agent <agent id>]
```

prints the same lines, the signed grants for its workspace and whether this
host applies them. Both are built from the plan the executors enforce.

#### Local servers: an agent's own helper server {#local-servers}

Some agent CLIs start a server on this machine and talk to it: the Google
Antigravity CLI (`agy`) runs its language server on `127.0.0.1:0`. The
sandbox refuses listening sockets by default, so such a turn fails with
"agy needs to run a local helper server" (on macOS: "agy needs a local
helper server, which the macOS sandbox can't allow safely yet"), followed by
the CLI's own words (`listen tcp 127.0.0.1:0: bind: operation not
permitted`).

**May run local servers** is a per-agent switch, off by default, in
**Settings → Sandbox** (pick the agent; the agent row's ⋯ menu →
**Sandbox…** opens it there), `ligus agents set <agent> --local-servers on`,
or `ligus setup agent … --local-servers` (offered for agy only). It is a
signed grant, so only the workspace Owner turns it on or off, with a
passkey in a shared workspace, and it applies where the grants apply
([below](#grants-on-this-device)). It reaches only that agent's own CLI and
what it starts; Ligus's `run_command`, pre-flight tests and MCP servers
never get it, and a chat whose egress is closed (a lockdown) runs the agent
without it. Older devices (0.4.0) ignore it, so their turns run without it.

What it allows depends on the sandbox:

| | With the switch on |
|---|---|
| Linux, bubblewrap | Nothing changes: every turn has its own network namespace with a loopback of its own, where agy's server already works. That loopback can't reach this machine's servers. |
| Linux, Landlock tier | It stays off: without a network namespace there's nothing to contain a listener, so agy can't run here (`ligus doctor --sandbox` says why bubblewrap doesn't work on this host). |
| macOS (Seatbelt) | **Not available yet.** The switch is stored but has no effect: agy fails with "agy needs a local helper server, which the macOS sandbox can't allow safely yet". Run agy agents on a Linux host with bubblewrap, or use another harness. Setup no longer places an agy agent on a Mac ([Where agy can run](../addons/byo-agents.md#where-agy-runs)). |

Why macOS is held: Seatbelt's `localhost` means *this machine* (each of its
addresses, not just loopback), and its rules can't hold a listening socket
to one address. A listener the agent opened could take every address and
accept connections from other machines, a way past the egress proxy.

`ligus doctor` lists the agents that have it on, and `ligus doctor
--sandbox` and Settings → Sandbox show what it means on this host. Turn it
on only for an agent that needs it.

### What a plain Claude Code turn tries to reach {#refused-optional}

A Claude Code turn (2.1.x) with nothing switched on tries two hosts that
aren't on its allow-list. Both are blocked on purpose, and neither affects
the turn or the Ligus tools (checked live under Seatbelt, with and without a
bound code folder):

| Host | What it is | Matters? |
|---|---|---|
| `http-intake.logs.us5.datadoghq.com` | Claude Code's telemetry log intake | No. Telemetry stays blocked. |
| `mcp-proxy.anthropic.com` | the proxy behind your claude.ai MCP connectors (Drive, Gmail, ...) | Only if you want those connectors in Ligus turns: switch on the `claude-connectors` preset below. |

Ligus treats these, and other known telemetry and error-reporting hosts
(Datadog, Sentry, Statsig, including Claude Code's
`statsig.anthropic.com`), as *known optional*: they're recorded and
logged but don't post a chat notice. When a turn is refused anything else,
the notice names it, says how to allow it, and lists the optional ones
apart as not affecting the turn.

### Egress presets {#egress-presets}

A preset is a named, opt-in set of hosts added to a chat's egress
allow-list. Every preset is **off by default**.

| Preset | Adds (port 443 only) | For |
|---|---|---|
| `github` | `github.com`, `api.github.com`, `codeload.github.com`, `objects.githubusercontent.com`, `raw.githubusercontent.com`, `release-assets.githubusercontent.com` | reading GitHub: READMEs, source, issues and releases of public repositories, `git clone` of a public repository. Read-only in practice, because the agent has no GitHub credentials; to let agents push or open pull requests as you, turn on [your GitHub login](../features/code-hosts.md#github-login) instead |
| `package-registries` | npm: `registry.npmjs.org`; crates.io: `crates.io`, `static.crates.io`, `index.crates.io`; PyPI: `pypi.org`, `files.pythonhosted.org`; and every host of the `github` preset | agents, `run_command` and pre-flight tests that install dependencies (`npm install`, `cargo build`, `pip install`, git dependencies). It keeps GitHub because git dependencies need it, so it works as it did before the `github` preset existed |
| `claude-connectors` | `mcp-proxy.anthropic.com` | Claude Code turns only. Lets Claude Code use your claude.ai MCP connectors inside Ligus turns. **This lets the agent reach every service you connected there** (Google Drive, Gmail, and so on) with your access, so switch it on only for chats where you want that. Claude Code loads connectors only without its strict MCP mode, so with this preset on your own Claude Code MCP servers load too ([details](#claude-code-turn)). Claude Code's telemetry hosts stay blocked |

Where to switch them on:

- **Per workspace:** **Settings → Guards → Network presets**, the
  *This workspace* switch. Stored on this device as
  `egress_presets_by_workspace` in `settings.json`.
- **Per chat:** in the same panel, with that chat open behind Settings:
  *Workspace setting*, *On for this chat* or *Off for this chat*. A chat's
  own choice wins over the workspace's. Stored as `egress_presets_by_chat`.
- **For every turn on a host** (desktop, `ligus serve`, `ligus worker`,
  `ligus agent`): `LIGUS_SANDBOX_EGRESS_PRESETS=package-registries` (comma-
  separated names). This is how a headless worker or serve box opts in.

Presets are **device-local**: they change where agents on this device may
connect, so they are never synced, and neither a teammate nor a committed
config file can switch one on for you. Turns that run on another device
follow that device's settings.

A preset never loosens a guard. It applies only while the chat's egress is
open: under [Guarded mode](#guarded-mode-a-tighter-entrance-on-demand) the
chat keeps only its allow-listed MCP servers, and under a chat
[lockdown](#self-medication-a-chat-that-shows-infection-locks-itself-down)
only the model endpoints. **Settings → Guards** shows *ignored* on the chat
while that is the case. Preset hosts go through the same proxy as
everything else: exact host and port match, and the TLS server name must
equal the `CONNECT` host.

### Links you send {#linked-hosts}

When your own message contains a link, the turn it starts may open it, with
no extra click:

- The turn's egress allow-list gains exactly the hosts of the `http://` and
  `https://` links in your message, on port 443, plus each host's `www.`
  twin (`amazon.com` and `www.amazon.com`), so the usual redirect between
  them works. At most 8 hosts per message.
- Claude Code's web fetch is pre-approved for those hosts.
- The chat shows one quiet line, for example *Allowed amazon.com for this
  turn (you linked it)*.

It stays narrow:

- **This turn only.** The next turn needs the link again (or a preset).
- **Only your own message counts.** Links in an agent's reply, a hand-off,
  a workflow stage, or someone else's earlier message never widen a turn.
  A teammate's links widen only the turns their own messages start.
- **Public addresses only.** A linked host that resolves to this machine,
  your LAN, a tailnet (`100.64.0.0/10`), link-local or cloud metadata
  addresses is refused. Links to IP addresses, `localhost`, single-label
  names and private suffixes (`.local`, `.internal`, `.lan`, `.home.arpa`
  and similar) are never allowed this way, and neither are known telemetry
  hosts or links that carry a user name or password.
- **Redirects:** followed only within the linked host and its `www.` twin.
  A redirect to any other host is blocked (the chat names it); send that
  link too if you want the agent to follow it.
- **Never under a guard.** Under Guarded mode or a chat lockdown, links
  widen nothing.
- The agent gets the hosts, not more: it can't add hosts of its own, and
  links it finds on a page stay blocked.

Open-ended browsing stays off: for that, switch on a preset or set
`LIGUS_SANDBOX_EGRESS_ALLOW`.

### Agents asking for access {#access-requests}

When the sandbox blocks something an agent needs, the agent can ask for it
with the `ligus_request_access` tool: one narrow grant, with a reason of at
most 140 characters. Ligus on the machine that runs the turn checks the
request, and only then shows the person who started the turn an **access
card**. The agent can't grant itself anything: it has no way to write a
grant, and every check below runs in Ligus, not in the agent.

**What an agent can ask for**, and what happens:

| Request | Result |
|---|---|
| `{"host": "docs.rs"}`: an exact public host | A card. Allowed, the host is reachable on port 443 through the turn's egress proxy, **public addresses only** |
| `{"preset": "github"}` or `{"preset": "package-registries"}` | A card listing every host of the [preset](#egress-presets). Allowed, those hosts are reachable, public addresses only |
| `{"github": "read"}` | The same as the `github` preset |
| `{"web": "search"}`, `{"web": "fetch"}` | Already allowed for Claude Code whenever the chat's network is open (web fetch works for every host the turn may reach, so ask for the host); refused for runtimes without those tools |
| `{"github": "login-read"}` | Already allowed when [your GitHub login](../features/code-hosts.md#github-login) is on for the turn; otherwise refused, pointing at that switch or at `{"github": "read"}`. A login is never lent to someone else's turn |
| `{"mcp": "<server id>"}` | Already allowed when the chat may reach that server; otherwise refused (servers are allowed in Settings) |
| `{"shell": true}` | Already allowed in a turn the workspace Owner started; otherwise refused: [the shell is the Owner's](#owner-only-shell) |
| `{"path": "~/datasets", "mode": "read"}` | Refused: paths outside the repository are an Admin's [signed sandbox grant](#home-default-deny), with a passkey, not a card |
| `{"preset": "claude-connectors"}` | Refused: it changes how Claude Code starts, so it stays a switch in Settings → Guards → Network presets |

**Never requestable**, whatever the reason given (checked by Ligus before
it posts, and again by every reader that draws a card, so a forged card
shows as a plain question):

- IP addresses, wildcards (`*.example.com`), ports other than 443,
  single-label names, `localhost` and private suffixes (`.local`,
  `.internal`, `.lan`, `.home.arpa`, `.ts.net` and similar), and any name
  that resolves to this machine, your LAN, a tailnet (`100.64.0.0/10`),
  unique-local IPv6, link-local or a cloud metadata address. The name is
  resolved before the card is posted and again at every connection.
- Telemetry and error-reporting hosts, and `mcp-proxy.anthropic.com` on its
  own (only the `claude-connectors` preset reaches it).
- Sites anyone can post to and read from: paste and file-drop sites, GitHub
  gists, tunnels (ngrok, Cloudflare quick tunnels, localtunnel and similar),
  webhook catchers and interaction loggers, URL shorteners and dynamic DNS.
  You can still send such a link yourself ([links you send](#linked-hosts)).
- Host names that mix scripts in one label (a Cyrillic `а` in `аmazon.com`).
  A name in one other script is shown in its `xn--` form.
- Turning the sandbox off, changing guards, workspace-wide presets, roles,
  keys or secrets: there is no such request.

**Refused before any card**, with a plain sentence the agent passes on:

| Answer | When |
|---|---|
| `not_requestable` | the request names something on the never list |
| `forbidden_now` | the chat is locked down, the workspace is in Guarded mode, or the chat's network is restricted |
| `not_grantable_here` | the turn runs on someone else's machine that doesn't accept grants (below), or the request is one the table above refuses |
| `no_approver` | no person started the turn (an automatic pickup, an agent-only chain) |
| `already_allowed` | the turn can already reach it |
| `declined_recently` | the person said Not now to the same thing in this chat in the last 24 hours |
| `too_many_open` | the turn already has a request open, the chat has too many open questions, or the person already had 5 access cards in the last hour from this machine |

A request counts as a question against the turn's and the cascade's
[question budgets](../addons/ligus-mcp.md#budgets) (3 and 6 by default);
one refused before a card was posted gives the question back.

**The card** goes to the person at the root of the turn (whoever sent the
message the turn answers, through any agent hand-offs; for a workflow
stage, whoever started the run), and only to them. It reads, in Ligus's
words from the request itself: *@coder needs access*, the machine that will
apply it, then each grant (*Reach docs.rs*, with the registrable domain in
bold so `www.amazon.com.evil.net` reads as **evil.net**), any risk line
(*@coder found this address; you didn't link it*; a preset's full host
list), and only then the agent's reason, quoted and attributed (*@coder
says: "…"*), never as a link. The buttons are Ligus's: **Allow for this
turn**, **Allow for this chat**, **Not now**.

- **Desktop:** Allow is a 2-second hold, or your passkey for a host the agent
  found itself (one you didn't link earlier in the chat). The Inbox shows
  one row, *@coder needs access*, that opens the card in its chat.
- **Phone:** Face ID every time, then the passkey where the card needs it.
- **CLI:** never. `ligus asks answer` refuses access cards (exit 4), so an
  agent running as you can't allow itself anything.

**Scopes.**

- **This turn:** until the turn ends.
- **This chat:** later turns of **the same agent, on the same machine, that
  you alone are behind** (a turn a teammate's message starts never uses
  your grant), for 7 days at most on that machine's clock. It ends for good
  when you revoke it, the machine's person drops it, the chat is archived,
  you leave the workspace or drop below Contributor, the device you allowed
  it from is revoked, or the chat is locked down or the workspace goes into
  Guarded mode (clearing the lockdown doesn't bring it back).
- There is no workspace scope on a card. Workspace-wide access stays in
  Settings ([presets](#egress-presets), an Admin's signed sandbox grants);
  an Admin's or Owner's card has a small *Allow for the whole workspace…*
  link that opens Settings → Guards.

**Where it applies.** Your answer is signed by your device; the machine
that runs the turn applies it, from its own copy of the chat, and keeps no
other record of it. A machine applies grants only from its own person
(your desktop for your turns), unless its person switches on **Accept
access grants from people using my agents** (Settings → Guards, this
device only). A `ligus serve` or `ligus worker` box that is its own member
has no person of its own: it applies grants only with
`LIGUS_ACCESS_GRANTS=accept`. Either way, never the shell, a path or a
credential. If the answer couldn't take effect there, no card is posted.

**It works at once.** The turn keeps running while it waits. An allowed host
joins the turn's proxy allow-list and the next connection to it goes
through, in the same process. Claude Code's web fetch on it works too:
Ligus answers Claude Code's permission prompts for the turn
(`--permission-prompt-tool`) and allows only a fetch of a host the turn may
reach; every other prompt is denied, as before. A revoke (or a drop) takes
the host away within a second: the next connection is refused and open
ones to it close.

**Mixed versions.** Ligus 0.5 shows an access card as a plain question
whose fallback text asks you to update. An answer from 0.5 never counts
(it lacks the field 0.6 writes once it has drawn the card), and the agent's
chat says *An answer from an older Ligus wasn't counted*.

**Seeing and revoking what you gave.** The settled card stays in the chat
as one line everyone sees, *Ana allowed @coder to reach docs.rs for this
chat*, with **Revoke** for you. **Settings → Guards → Access you've given
agents** lists your grants (with Revoke) and, apart, the grants this device
applies for other people (with *Stop on this device*). On a box, the phone
lists them through `GET /v1/access-grants` and stops one there with
`DELETE /v1/access-grants/{id}`; the CLI has
[`ligus access`](../reference/cli.md#access).

What stays true: an allowed public host is a way out for anything the turn
can read. Grants are narrow, public-only and short-lived to keep that small,
not to remove it.

### What a Claude Code turn can and can't do inside Ligus {#claude-code-turn}

Ligus runs Claude Code with your Claude login, but not with your personal
Claude Code setup. Claude Code has features that act outside a turn or
outside the machine: cloud routines that run on Anthropic's servers under
your account and connectors, scheduled tasks, background monitors, push
notifications, messages to your other Claude Code sessions, and your own
plugins, hooks, skills and MCP servers. A turn confined to its worktree and
egress allow-list could otherwise use them to start work that the sandbox
never sees. So every Claude Code turn Ligus starts (desktop, `ligus serve`,
`ligus worker`, `ligus agent`) gets only what the turn needs:

| Feature | In a Ligus turn | How |
|---|---|---|
| Read, edit, write, search files; in-process sub-agents | **Yes**, at the chat's permission tier | `--tools` allow-list. Sub-agents run in the same process, sandbox and tool set. |
| Shell (`Bash`) | At the *Edits + shell* tier and up, while egress is open, in a turn the workspace Owner started (or with an Owner's grant to the agent) | `--tools`; denied under Guarded mode or a lockdown, and [for other members' turns](#owner-only-shell) |
| Ligus's own tools (`mcp__ligus__*`) | **Yes**, pre-approved | `--allowedTools mcp__ligus`. Ligus authorizes each call itself. |
| The chat's MCP servers (Settings → MCP, filtered by the envelope) | **Yes**; pre-approved when the author may write | `--strict-mcp-config` with only those servers, `--allowedTools mcp__<id>` |
| Web search (`WebSearch`) | **Yes**, pre-approved, while the chat's egress is open | Web search runs on Anthropic's side, so the egress proxy never sees it; Ligus follows the chat's egress policy instead and removes it when egress is restricted. |
| Web fetch (`WebFetch`) | For exactly the hosts the turn's sandbox lets through, while the chat's egress is open: [links you sent](#linked-hosts), your network presets' hosts, your `LIGUS_SANDBOX_EGRESS_ALLOW` hosts on port 443, and GitHub with [your GitHub login](../features/code-hosts.md#github-login) | `--allowedTools WebFetch(domain:<host>)` for each. Any other domain prompts, and Ligus answers the prompt (`--permission-prompt-tool`): allowed only for a host an [access card](#access-requests) granted while the turn runs, refused otherwise. The egress proxy would block it anyway. |
| Cloud routines and remote triggers (`RemoteTrigger`) | **No** | `--disallowedTools`, denied again in the turn home's settings |
| Scheduled tasks and wake-ups (`CronCreate`, `CronList`, `CronDelete`, `ScheduleWakeup`) | **No** | `--disallowedTools`, `CLAUDE_CODE_DISABLE_CRON=1` |
| Background tasks and monitors (`Monitor`, `TaskStop`, background shells) | **No** | `--disallowedTools`, `CLAUDE_CODE_DISABLE_BACKGROUND_TASKS=1` |
| Push notifications (`PushNotification`) | **No** | `--disallowedTools` |
| Messaging other Claude Code sessions (`SendMessage`, `ListAgents`) | **No** | `--disallowedTools`; the OS sandbox also refuses their local sockets |
| Multi-agent workflows (`Workflow`), design sync (`DesignSync`) | **No** | `--disallowedTools`, `CLAUDE_CODE_DISABLE_WORKFLOWS=1` |
| Worktree switching (`EnterWorktree`, `ExitWorktree`) | **No**: Ligus owns the turn's directory | `--disallowedTools` |
| Your MCP servers (`~/.claude.json`), the repo's `.mcp.json`, plugin MCP servers | **No** | `--strict-mcp-config` |
| claude.ai connectors | **No**, unless the chat turns on the `claude-connectors` [preset](#egress-presets) | `--strict-mcp-config`, `ENABLE_CLAUDEAI_MCP_SERVERS=false`, and the egress proxy refuses `mcp-proxy.anthropic.com` |
| Your settings, hooks, plugins, skills, slash commands | **No**, unless the workspace opts in (below) | `--setting-sources ""`, `disableAllHooks`, `--disable-slash-commands` |
| The repository's `.claude/settings*.json` (hooks, permission rules) | **No**, even with the opt-in | never a setting source |
| Any tool a newer Claude Code adds | **No** until Ligus lists it | `--tools` is an allow-list |

The tools and env above also hold for a `claude` the agent starts from its
own shell: the turn's copy of your user settings denies the same tools, and
the env variables are inherited. Your Claude login keeps working: Claude
Code reads it from your keychain (macOS) or its credentials file, not from
settings.

**Opting your own setup back in.** **Settings → Guards → Your own agent
setup**, *Use my Claude Code settings, plugins and skills in this
workspace*. With it on, that workspace's Claude Code turns load your user
settings (`--setting-sources user`; never the repository's), run your
hooks, and get your plugins and skills (your `~/.claude/plugins`, `skills`,
`agents` and `commands` folders are linked read-only into the turn's
home). Hooks and plugins then run inside the turn's OS sandbox, under its
write, read and egress rules. The opt-in is off by default, stored on this
device only (`cli_user_config_workspaces` in `settings.json`), and ignored
while a chat is locked down or Guarded mode is on. It never
brings back the tools in the *No* rows above, and MCP stays strict (use
Settings → MCP to give a chat a server). The same switch lets Codex turns
load your `~/.codex/config.toml` (below). Turns on `ligus serve`,
`ligus worker` and `ligus agent` don't have the switch yet and always run
without your setup.

**What this does not stop.** At the *Edits + shell* tier and above the
agent runs commands as you, inside the sandbox, and your Claude login is
reachable from there (it has to be, for Claude Code to run). A command that
starts a fresh `claude` with its own flags (for example
`claude -p --setting-sources ""`) gets Claude Code's full tool set back,
cloud routines included, and the egress proxy can't tell those calls from
model calls because both go to `api.anthropic.com`. Cron, background tasks
and workflows stay off through the inherited env. Treat the shell tiers as
handing the agent your Claude account, and use the read-only or *Accept
edits* tier for chats whose input you don't trust.

**The other subscription CLIs.**

| Runtime | What Ligus does | Still loads |
|---|---|---|
| Codex (`codex exec`) | `--ignore-user-config` unless the workspace opted in: your `config.toml` MCP servers, `notify` program and web search settings stay out; the sign-in still loads. Under restricted egress also `network_access=false` and no MCP servers. | Codex over ACP (`codex-acp`) is not covered yet. |
| Copilot (`copilot -p`, `copilot --acp`) | `--disable-builtin-mcps` (the built-in GitHub MCP server acts on GitHub with your sign-in), `--allow-tool=ligus` so Ligus's tools aren't refused in `-p` mode | your `~/.copilot/mcp-config.json` servers, plugins and skills (Copilot has no strict MCP switch). Refused while egress is restricted. |
| Antigravity (`agy`) | `--disable-slash-commands` | your MCP servers and plugins (no strict switch). Refused while egress is restricted. |
| Any CLI over ACP | Ligus's own tool calls are pre-approved; every other permission request follows the chat's tier | |

## Sandbox defaults {#sandbox-defaults}

These defaults are deliberate and stay on in 0.1.

**Agents can't commit inside a turn.** `.git` is read-only to every agent
process, at every tier and on every host. An agent edits files in its
worktree; Ligus captures the diff as a proposal, and the commit happens
when the proposal is applied.
*Why:* a commit is history a reviewer didn't approve, and write access to
`.git` would also let an agent plant hooks or rewrite config that runs
later, outside the sandbox. Keeping every change as a reviewable diff is
what makes the review gate and the human gate mean something.

**No OS sandbox, no local agents.** Where Ligus can't confine an agent
process (`LIGUS_SANDBOX=off`, Windows, Linux without bubblewrap and user
namespaces or Landlock), every CLI agent turn is refused before it starts,
at any tier, with a note in the chat that names the platform and the fix:
on Linux, install bubblewrap with unprivileged user namespaces enabled, or
run Linux 6.7+ for the Landlock tier; on macOS, Seatbelt is built in (check
`LIGUS_SANDBOX` isn't `off`). **Windows isn't supported for agent turns**
that run local programs: run CLI agents on a macOS or Linux host (a `ligus
worker` or `ligus serve` box) and chat from Windows. Commands
(`run_command`, an approved proposal's command), pre-flight tests and stdio
MCP servers are refused the same way. HTTP/API models still answer, without
local tools.
*Why:* without the sandbox nothing stops a CLI from reading everything your
user account can: Ligus's database (`ligus.db` isn't encrypted at rest), its
keys and tokens, your SSH keys. A read-only tier only stops writes, so
refusing write-capable turns alone left every read-only turn able to read
the data dir. Refusing is safer than running the agent with your full user
rights and hoping its own permission prompts hold.

**On workers, always-writing CLIs need an Admin author.** Codex, aider, pi
and Hermes have no read-only tier, so on a worker (and on every other host)
they run only for a message whose author was an Admin or Owner when they
posted it; for anyone below, the turn is refused with a note
([the author gate](#author-gate)). `LIGUS_MCP_MIN_ROLE` can lower the floor;
Ligus warns at startup when it does.
*Why:* a worker runs turns on its owner's keys, subscriptions and machine
for whoever writes in the chat. A Contributor's message shouldn't be able
to drive a tool that always edits files and runs commands there; Claude
Code, Copilot and Antigravity drop to read-only instead, but these CLIs
can't.

## Who can drive a turn: the author gate {#author-gate}

A turn runs on the host's keys and files on behalf of whoever wrote the
message that triggered it. Every host (desktop, `ligus serve`, `ligus
worker`, `ligus agent`) applies the same gate to every runtime:

- The floor is **Admin** for a turn that can write (a raised permission tier,
  or a CLI that always edits: Codex, aider, pi, Hermes) and **Contributor**
  for a read-only one. `LIGUS_MCP_MIN_ROLE` overrides it; a value below the
  default logs a warning at startup.
- At or above the floor the turn runs as configured. Below it, an API model
  gets no tools, Claude Code, Antigravity and Copilot run at their read-only
  tier (and the OS sandbox mounts the worktree read-only), and Codex, aider,
  pi and Hermes are refused with a note in the chat. An author that can't be
  resolved is below every floor. On the desktop, your own messages always
  clear it (your own messages, not an agent's reply your device signed,
  and not a task the board posts for you by automatic pickup; see below).
- The author's role is the one they held **when they posted the message**
  (the roster at the message's position), so a promotion after the fact
  doesn't widen an old message's reach.
- **An agent never lends a turn authority.** When the trigger is an
  agent's message (a hand-off, an @mention cascade, the primary agent
  mentioning another), it has no role of its own: Ligus follows the
  message's reply link back through every agent hop to the human who
  started the chain, and the turn runs at the **lowest** role of the humans
  behind it. This holds whichever key signed the agent's message (the
  agent's own key, or the host's when the agent has none: the device-local
  workspace, a host without an agent vault, a key that couldn't be
  certified). A peer device's agent message is also capped at that device's
  own member's role, so pointing a reply link at an Owner's message borrows
  nothing. A chain with no human behind it runs read-only.
- **Workflow stages run at the initiator's role.** A stage prompt is posted
  by whichever device drives the run (after a restart or a lease takeover
  that can be another member's device), so it is judged at the lower of the
  poster's role and the role of the member who started the run (read from
  the signed record that created it). The approver of the workflow
  definition isn't part of it: approval reviews what the stages say, and
  the person who starts a run is the one whose authority it uses.
- **The stamped member must be the signer.** A message's actor stamp names
  a member, and a member's actor id is their account id. The gate counts
  that member's role only when the stamp names their account and the
  device that signed the event is certified for that account and not
  revoked at the stamped position; anything else gets no role. Ingest
  enforces the same binding first: an event whose stamp names a known
  account (by its account field or by its actor id) that the signing device
  isn't certified for is held and never applied, so a Contributor can't
  post as the Owner or promote themselves with a `MemberRoleChanged`
  stamped with the Owner's id. It is held rather than refused for good
  because a device can be certified for more than one account, and that
  account may certify it later (or another device may already hold the
  certificate): a verdict that refused it for good would depend on which
  events arrived first.
- **One workspace per chain.** Every event on the chain is judged against
  the chat's own workspace. An event in the chat's log stamped with another
  workspace (even one where its author is Owner and this device also holds
  the config log) makes the chain resolve to no role, and so does a workflow
  run whose first record names another workspace.
- **Automatic board pickup has no author.** With auto pickup on, the task
  the board posts (a proposal's or a failed stage's title, written by
  whoever filed it) is posted as the runtime's effect, not as you: it has no
  human behind it and runs below every floor. Picking an item up yourself
  still posts it as your message, at your role.
- One shared function (`ChatService::trigger_author_role`) decides this on
  the desktop, `ligus worker`, `ligus serve` and `ligus agent`.

The author gate decides what a turn may do. Whether the author may use the
agent at all is its owner's choice, checked first; see
[Who can use your agents](../features/agent-access.md).

## The shell is the Owner's {#owner-only-shell}

A shell (`run_command`, a CLI's Bash or shell tool, an ACP `execute`
request) runs anything the sandbox lets it. So it is on only when **every
person behind the turn is the workspace Owner** (followed through the same
chain as the author gate), or, in the device-local workspace, the device
owner. For agents acting for any other member it is off, unless an Owner
granted that agent the shell in Settings → Sandbox (signed, with a passkey).
A person who can't be resolved means no shell, and so does a CLI Ligus
starts outside any turn (the chat summarizer and compaction, a chat title,
a runtime's Test button): their prompts carry other members' words and no
Owner stands behind them. Such a CLI runs read-only with only its model's
endpoint (`TurnPolicy::outside_turn`), on every path: Claude Code without
Bash, an ACP session with `execute` denied, and Copilot, Antigravity and
pi with their shell switched off by flag. Codex, aider and Hermes have no
switch, so they keep theirs, confined the same way. The summarizer and the
titler run in their own scratch dir, not your checkout: a title syncs to
every member, so it must not be able to carry a file from it.

**An MCP server that offers a shell is a shell.** A tool named `bash`,
`shell`, `exec`, `run_command`, `terminal`, `powershell` or the like runs
commands as much as `run_command` does. So a turn without the shell gets
no such tool: an HTTP model's tool list leaves them out, and a CLI agent
(Claude Code's MCP config, an ACP session's servers) gets only servers this
device has seen list their tools with none of them a shell. A server not
checked yet is listed first, before the turn starts, and left out if it
can't be. Settings → MCP flags a server that offers a shell ("Owner turns
only") and checks a server's tools on request. Names are a heuristic: a
server can call a shell something else, so allow-list only servers whose
tools you know.

It is a second gate next to the author gate, and stricter on purpose: your
own message on your own device always clears the tool floor, but in a
shared workspace the shell gate uses your workspace role at the message, so
an Admin's own message runs without a shell unless the agent has the grant.

Without the shell, each runtime still runs where it can:

| Runtime | Without the shell |
|---|---|
| Claude Code | Bash is taken off its tool list and denied; the permission tier is capped at accepting edits |
| Copilot | `--deny-tool=shell` (deny rules beat allow rules); tier capped at read and write |
| Antigravity | `--mode accept-edits` instead of `auto` or the bypass |
| pi | `--exclude-tools bash` |
| an ACP session (any CLI) | `execute` permission requests are denied outright, never escalated: a person answering the prompt can't widen the gate |
| HTTP models | no `run_command` |
| Codex, aider, Hermes | they run shell commands with no way to turn them off, so the turn is refused with a note |

One function decides this on every host (`author_gate::shell_allowed`,
from `ChatService::trigger_shell_role` and the grants in force): the
desktop, `ligus worker`, `ligus serve` and `ligus agent` (which has no agent
id to carry a grant, so only the Owner's turns get a shell there).

## Trust this workspace {#workspace-trust}

A repository can ship runtimes and MCP servers (`ligus.config.toml`,
`.ligus/runtimes.json`, `.ligus/mcp-servers.json`): commands Ligus would run
and endpoints it would send prompts to. They load **inert**. The
[Inbox](../features/inbox.md) shows *"This workspace wants to run N
commands"*; **Review**
lists each exact command line and the file it came from, and you enable
items one by one or **Trust this workspace** for all current ones.

- The decision lives only on this device (a table in its database), keyed by
  the repository (its path and first commit) and a digest of each item's
  command, arguments and URL. A changed command is a new item and is inert
  again.
- Items you add in Settings are trusted as you save them.
- Headless hosts use `ligus trust list | enable <digest> | enable-all`.
- The pre-flight test command comes only from `LIGUS_PREFLIGHT_TEST` on your
  device, never from the repository's git config.

## Telemetry stays on your device {#facts}

Per-turn measurements (which agent answered, task class, tool calls, test
results, waits, touched-file keys, route stops) are **facts** on the device
that ran the turn, not events in the signed log. Each host syncs one bounded
summary per agent per day (turn, error and test counts per task class,
proposal outcomes), which is what other devices score from. Routing
decisions stay in the log, because other devices follow them. External
observability tools read facts with `ligus facts export --jsonl` (schema
`ligus.facts.v1`: ids, enums, numbers and timestamps only; any string that
isn't an id or looks like a secret is exported as `redacted`).

The export is the one supported way for another tool to watch Ligus: it
never needs to open the database or decrypt the log. Each line is
`{"schema","seq","timeUnixMs","kind","attributes"}`, and it carries:

- **Measurements** (`turn`, `touch`, `progress`, `edgeWait`, `routeStop`,
  `toolCall`): the facts above, from this device only.
- **Guard signals** (`guardSignal`): this device's lease heartbeats and
  receipts, boundary decisions, tool selection, hygiene catches, worktree
  states and throttles, one `ligus.signal.<field>` attribute per field.
- **State facts**, observed from this device's projection of the signed log
  for every chat whose log changed since the last export: `reply` (agent and
  assistant replies: ids, role, kind, runtime, trigger, claim, streaming,
  tool-call count, output size in bytes), `proposal` (kind, the status
  Ligus's fold derived, vote, change-request and comment counts, diff line
  and file counts, version chain), `workflowRun` and `workflowStage` (status,
  attempts, dependencies), `agent` and `host` (the roster, from the
  workspace config log) and `lease`. A chat is also observed again when its
  fold changed without a row in its own log: another copy under one of its
  event ids arrived (the fold decides which copies count), or the workspace's config log
  gained a trust event (membership, revocation, rules, agents).
  `timeUnixMs` is when the export looked; `seq` is the event-log row it
  looked at, shared by every state line of one export.

Titles, bodies, names, prompts, diffs and paths never appear, and neither
do identifiers an author chose: a workflow stage is named by its position
in the definition (`s0`, `s1`, …) rather than its slug, a task class is one
of the classes Ligus assigns or `other`, and MCP server names and phone ids
in guard signals are hashed (`ligus.signal.server_hash`,
`ligus.signal.source_hash`). Device ids are exported as a short hash;
workspaces as `ligus.workspace.id_hash`. These hashes are unkeyed, so they
are pseudonyms for correlation, not secrets: anyone who can guess a value
can confirm it. Sizes (`ligus.turn.output_bytes`, diff line counts) are
exact. The
last line has kind `cursor`; pass its `ligus.cursor` value as the next
`--since` to read only what is new (`--since` also takes unix milliseconds,
which observes every chat again). Readers should reject lines whose
`schema` they don't know and ignore kinds they don't.

<a id="dearth-mode-a-tighter-entrance-on-demand"></a>

## Guarded mode: a tighter entrance on demand {#guarded-mode-a-tighter-entrance-on-demand}

An Admin can put the workspace in [Guarded mode](../features/guards.md#guarded-mode)
when it is under pressure. New members then need two different Admins, a
newly certified device needs an Admin of another account to approve it before
its certificate counts, agents keep only allow-listed MCP servers, and changes
to protected paths need a human member's own approval. The switch, the join
approvals and the votes that satisfy a human gate are all re-checked on
ingest: a vote counts toward a human gate only when the voter it names is the
person who signed it, and an approval carried inside a proposal snapshot never
counts.

While Guarded mode is on, every device holds, in every identity mode, the
events of a device still waiting for its second approval and any event no
certified device vouches for. Held events aren't dropped: sync waits on
them and judges them again, so they apply once the device is approved. The
protected-path gate
reads the paths in the proposal's diff itself, not the list the author
declared, and matches them case-insensitively; a human approval stops
counting if the patch changes afterwards.

Residual: outside Guarded mode, the default identity mode still accepts events
from a device with no certificate.

## Self-medication: a chat that shows infection locks itself down

When an agent turn reads a prompt-injection marker in a tool result, adds a
credential to a diff, or changes CI configuration nobody asked about, Ligus
[locks that chat down](../features/guards.md#chat-lockdown): no network or
MCP access for its agents and a human approval on every proposal, until a
human member clears it. The lock is an event on the workspace config log, so
every device applies it; clearing it is re-checked on ingest (a non-member,
Viewer or agent account can't), and a clear lifts only the locks it names,
the ones its author saw.

## Passkeys: proving you were there {#passkeys}

A device signature proves which device made an event, not that you were at
it. So the changes that decide who can do what in a workspace also need a
**passkey** from you:

- **Creating a workspace** asks for a passkey and gives you a **recovery
  key** (24 words). Keep the recovery key somewhere safe and register a
  second passkey in **Settings → Passkeys & keys**; see
  [Lost a passkey](../../operate/security/runbooks.md#lost-passkey)
  if you lose one.
- **What asks for it:** adding or removing people and changing roles,
  approving joins, revoking a device, rotating keys, guard changes such as
  Guarded mode or clearing a lockdown, workflow definitions, changing an
  agent's host or runtime, and votes on proposals a person has to decide.
- **Any passkey works:** Touch ID and iCloud Keychain, Windows Hello, Google
  Password Manager, a phone over QR, a YubiKey. The desktop asks through
  the system passkey dialog on macOS and Windows (Windows Hello) for
  workspaces that use the default `ligus.ai` relying party, and through
  your browser otherwise, including on Linux
  ([Native passkeys](../../operate/security/native-passkeys.md));
  the iPhone app asks directly.
- **Agents never count as you.** An agent's output can't vote, approve or
  administer, whatever it says.

### The recovery key {#recovery-key}

The **recovery key** is 24 words that stand in for a lost passkey: with it,
you confirm in the same sheet and register a new passkey. Without it, someone
who loses every passkey can't make those changes again. Ligus shows it once,
when you create your first workspace; see it again or make a new one in
**Settings → Passkeys & keys**. See
[Recovery key](../../operate/security/runbooks.md#recovery-key).

Every device checks these assertions itself, offline. The full list of
events, what exactly is signed and how it is verified are in
[Passkey presence](../../operate/security/index.md#presence) in
Operating Langstroth.

## Adding a phone by QR code {#add-phone-qr}

Since 0.1.1 you add a phone by showing a QR code on your desktop and scanning
it with the Ligus app ([Add your phone](../features/phone-app.md#add-this-phone)).
The phone's request travels back to the desktop through your `ligus serve`
box and the relay, so it matters what those two can and can't do.

**The QR's secret keeps the box and the relay out of the key path.** The QR
holds a one-time 32-byte secret that only travels optically, from the
screen to the phone's camera. The phone proves it read the QR with a MAC
keyed from that secret, and signs the request with its own device key. The
box and the relay never see the secret, so neither can swap in another key,
replay an old request into a new code, or make the desktop accept a request
it made up. The box can check the phone's signature but can't certify a
phone: the desktop certifies it with your passkey, through the same rules
as every other device. The relay sees only that someone in the workspace is
adding a phone, and when.

**The fingerprint comparison is still the check that matters most.** Anyone
who sees the QR in its 5 minutes, over your shoulder, in a screen share or
in a photo, holds the secret too, and could answer it from their own phone
if they can reach a box of the workspace. Ligus makes that hard to miss:

- **Show code.** The desktop draws the QR only when you choose **Show
  code**, hides it when the window loses focus ("The code is hidden while
  Ligus isn't in front. It's still valid."), and asks the system not to capture the window
  while it shows (best effort: not every capture path honours it, and a
  camera pointed at the screen always works).
- **The hold.** **Add this phone** stays disabled for 5 seconds after a
  request arrives ("Listening for other phones…"). If a second phone
  answers before you approve, nothing is added: the desktop says "Two
  phones answered this code. Someone else may have seen it. Nothing was
  added." and offers **Show a new code**.
- **The tripwire.** After you approve, the desktop keeps listening until
  the code expires. If another phone answers, it raises an alert, "Another
  phone answered this code", naming the phone you added and its
  fingerprint and the other phone's, with **Revoke *label*** (your passkey
  confirms it) and **It's mine**; the
  other phone, if it is yours, says another phone was added with the code.
- **One use, 5 minutes.** A code is locked to the first phone that answers
  it and expires after 5 minutes.
- **Only boxes relay.** The desktop accepts a request only when a box (a
  service member's certified device) signed it, not when another member's
  device did.

What this doesn't stop, stated plainly:

- **Approving without comparing.** Someone who photographs the QR and
  answers first, while you approve without comparing the fingerprint and
  never scan with your own phone, adds their phone as yours, and the
  tripwire never fires because your phone never answers. The extra phone is
  listed in **My devices**, and your real phone is still refused when it
  pairs, which sends you back to the panel. Compare the fingerprint every
  time.
- **A box operator who saw the QR.** Someone who runs the only box your
  phone can reach and also has the secret can hold back your phone's
  request and send their own; only the fingerprint comparison catches that.
- **Scanning someone else's code.** If a co-member gets you to scan the QR
  on *their* desktop, past the name, role and other-account warnings, your
  phone is added to their account. They gain no access to your data, but
  your phone is locked out of that workspace until you
  [reset its device key](../features/phone-app.md#revoked-phone).
- **The paste fallback.** Can't scan? takes the phone's `ligusphone1:` code,
  which isn't secret. Anyone in the workspace who has it can certify it for
  their own account, which also locks your phone out until you reset its
  device key. The QR flow is immune to this (it needs a fresh signature by
  the phone over the code it scanned); a fix for paste is a known follow-up.
- **Availability.** The relay, or any member, can overwrite the presence
  slots the request travels in. Forged content fails the checks, so this
  only stops the flow; use Can't scan?.

See [the threat model](../../operate/security/threat-model.md#add-phone-qr)
for the attacker's view.

## What this page does not cover

The full [security model](../../operate/security/index.md), the
[threat model and known limitations](../../operate/security/threat-model.md), and the
[incident runbooks](../../operate/security/runbooks.md) have their own section.

Private key seeds live in the OS secret store: on macOS a dedicated
keychain file inside the data dir, on a Linux desktop the Secret Service
(through `secret-tool`), on a headless Linux box `systemd-creds`; owner-only
files are a stated fallback only where no store works. See
[Identity & devices](identity.md#key-storage) for what protects them and
[Self-hosting a relay](../../operate/networking/self-host.md) for connection-level access
control.
