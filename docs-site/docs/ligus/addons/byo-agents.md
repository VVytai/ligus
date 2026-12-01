# Bring-your-own agents

Ligus doesn't ship hardcoded agent personas. Instead, a CLI agent you
trust can become a workspace participant. Built-in support covers
**aider**, **pi**, **Claude Code**, **Codex**, the subscription CLIs
**Google Antigravity** (`agy`) and **GitHub Copilot** (`copilot`), and
**Hermes**, a generic provider for any stdin-driven CLI.

## Why BYO?

Aider, pi, Claude Code — these projects each maintain
state-of-the-art code-editing agents. Recreating that work inside
Ligus would mean staying current with a fast-moving field of agent
design. Instead, Ligus treats them as runtimes: they generate the
replies, Ligus hosts the conversation, presence, and sync.

## Installing an agent

Pick whichever you like:

=== "aider"

    ```bash
    pip install aider-chat
    which aider
    # → /usr/local/bin/aider
    ```

=== "pi"

    Install the **pi** CLI (an OpenAI-compatible coding-agent backend)
    per its own instructions, then confirm the binary is on your PATH:

    ```bash
    which pi
    # → /usr/local/bin/pi
    ```

=== "Claude Code"

    Already supported as `provider = "claude-code"`. Install:

    ```bash
    npm install -g @anthropic-ai/claude-code
    which claude
    # → /usr/local/bin/claude
    ```

The CLI agents Ligus spawns are `aider`, `pi`, `claude-code`, `codex`,
`antigravity`, `copilot`, and `hermes` (a generic stdin-in, stdout-out
provider: set the executable and flags on the runtime). An
OpenAI-compatible custom HTTP endpoint uses `provider = "custom"`, which
talks over HTTP rather than spawning a binary. To give a different CLI
first-class streaming, extend the per-provider dispatch in
`crates/ligus-runtime/src/provider/dispatch.rs`.

## Subscription CLIs: Google Antigravity and GitHub Copilot

Use a **Google AI Pro / Ultra** or **GitHub Copilot** subscription the same
way Claude Code uses a Claude subscription: Ligus runs the vendor's official CLI
headless and streams its reply, text and tool steps included. The login stays
in the CLI's own config / OS keychain — Ligus never reads, copies or syncs it,
so these runtimes are keyless.

Copilot CLI, Antigravity and Codex (and Claude Code with an API key) run over
the Agent Client Protocol when it's available, with their permission
requests answered by your tier or by a person; see
[Subscription CLIs over ACP](acp.md). Each turn runs with a throwaway CLI
home, so nothing an agent writes into the CLI's config outlives the turn.

| | Google Antigravity CLI | GitHub Copilot CLI |
|---|---|---|
| Binary | `agy` | `copilot` |
| Install | `curl -fsSL https://antigravity.google/cli/install.sh \| bash` | `brew install --cask copilot-cli` or `npm install -g @github/copilot` |
| Sign in (in a terminal on the host) | run `agy` once → Sign in with Google | `copilot login` (headless hosts: `COPILOT_GITHUB_TOKEN` = a fine-grained token with *Copilot Requests*) |
| Models | `agy models` | `--model` ids from the CLI's `/model` picker; blank = the CLI default |

**Gemini CLI no longer serves Google AI Pro / Ultra sign-ins** (it stopped
serving individual Google accounts on 2026-06-18; API-key and Code Assist
Standard/Enterprise use is unaffected). Ligus detects a `gemini` binary only to
point you at `agy`.

**Detect and add.** *Settings → Models → LLM providers → Subscription CLIs*
lists each CLI with its version and sign-in state, the exact login command when
it isn't signed in, and a one-click **Add runtime** (optionally with a model).
Copilot's sign-in is read from its config (`loggedInUsers`) or the presence of
its token env vars; Antigravity keeps its Google sign-in in the keychain, so
**Check Google sign-in** runs `agy models` (read-only, no quota) to confirm it.
Detection never signs in or out.

**Permissions follow Ligus's Claude Code setting** (*Settings → Permissions*),
mapped to each CLI's own flags; headless, anything not granted is denied
rather than prompted:

| Ligus tier | `agy` | `copilot` |
|---|---|---|
| default (read-only) | no flags — edits and commands need approval, which headless mode denies | `--allow-tool=read --deny-tool=write --deny-tool=shell` |
| accept edits | `--mode accept-edits` | `--allow-tool=read --allow-tool=write --deny-tool=shell` |
| run commands | `--mode auto` (edits + safe, reversible commands in the sandbox; risky ones still denied) | `--allow-tool=read --allow-tool=write --allow-tool=shell` |
| bypass | `--dangerously-skip-permissions` | `--allow-all-tools` (paths and URLs still verified; never `--yolo`) |

As with Claude Code, a raised tier makes the turn run in an isolated git
worktree and come back as a review-gated proposal.

**Errors are specific.** A missing login says which command to run; a usage
limit (Google AI quota, Copilot premium requests / AI credits) says so instead
of failing silently. Copilot bills premium models at several requests per turn
— set a cheaper model on the runtime if that matters.

### Where agy can run {#where-agy-runs}

agy listens on 127.0.0.1 for its own helper server. Inside the agent
sandbox that is safe only where each turn gets a private network
namespace, so **agy runs only on a Linux host with the bubblewrap
sandbox, or on a Mac with its [Linux sandbox](../../operate/ops/mac-linux-sandbox.md)
on**:

| Host | agy |
|---|---|
| Linux, bubblewrap tier | runs (turn on [May run local servers](../concepts/security.md#local-servers) for the agent) |
| Linux, Landlock tier only (no bubblewrap) | can't run: get bubblewrap there (below) |
| macOS, Linux sandbox on | runs, in a per-turn Linux VM with bubblewrap inside |
| macOS otherwise | can't run: the Mac's own sandbox can't keep a listener private to the turn; turn on its Linux sandbox (Settings → Sandbox, or `ligus sandbox vm enable`) |
| Windows | can't run: there's no agent sandbox |

Setup checks this wherever you place an agent: **Add an agent**, the
agent's **⋯ → Runs on…**, `ligus setup agent`, `ligus agents set
--runs-on`, lt and the setup tools. A place agy can't run is shown dimmed,
with why ("agy needs the Mac's Linux sandbox"), and picking it is refused
with the fix: on a Mac, turn on its Linux sandbox; else place it on a Linux
host with bubblewrap, or pick another harness. A Mac reports the Linux
sandbox in its signed beat once it's on and ready.
When nowhere listed can run it, the picker says so. A host on an older
build that hasn't reported its sandbox can still be picked, with a
warning that agy needs bubblewrap there.

An agy agent placed on such a host before this check shows one quiet line
in the Tools pane, **Can't run where it's placed.**, with the reason
behind the **?** and **Move it…**. The host itself turns its turns down
before running them, and the chat says why.

**Getting bubblewrap on a Linux host.** `ligus doctor --sandbox` and the
setup checks name the fix for that host when it runs on the Landlock tier.
Usually: install bubblewrap (`bwrap`), and on Ubuntu 24.04 and later add the
[AppArmor profile for bwrap](../../operate/ops/linux-sandbox.md#apparmor-profile)
(Ubuntu blocks unprivileged user namespaces without one). Then restart
Ligus there; the next `ligus doctor` says `agent sandbox: bwrap`.

**On `ligus serve` / `ligus worker` hosts.** Install and sign in to the CLI on
that host. The host then lists it, with its sign-in state, and **Add an
agent** offers it under **What answers** ("GitHub Copilot CLI · signed in ·
build-1"). On the command line: `ligus setup agent --name coder --source
copilot --model M --runs-on build-1`. On the host, `ligus setup runtimes`
lists what it can reach, and `--apply` defines keyless workspace runtimes
by hand. The worker's tier is
`LIGUS_WORKER_PERMISSION_MODE` (`acceptEdits`, `runCommands`,
`bypassPermissions`; read-only when unset).

## Configuring as a runtime

For an `@agent` you don't need this: **Add an agent** sets up the runtime
for you ([below](#adding-it-as-an-agent)). By hand, use **Settings → Models
& runtimes → Add a runtime**, or TOML:

```toml
[[runtimes]]
id = "aider"
name = "Aider"
provider = "aider"
kind = "local"
endpoint = "/usr/local/bin/aider"
preferred_model = "gpt-4o"
supports_tools = true
```

```toml
[[runtimes]]
id = "claude"
name = "Claude Code"
provider = "claude-code"
kind = "local"
endpoint = "/usr/local/bin/claude"
preferred_model = ""
```

The provider determines how Ligus talks to the binary:

| Provider     | Prompt delivery     | Default flags                                  |
|--------------|---------------------|------------------------------------------------|
| `aider`       | stdin                              | interactive CLI; prompt piped in              |
| `pi`          | positional arg (`-p … "<prompt>"`) | `-p --no-session --offline --mode text`; adds `--provider`/`--model` and a temp Ollama provider config when an Ollama base URL is set |
| `claude-code` | stdin, stream-json                 | `-p --output-format stream-json --include-partial-messages` |
| `antigravity` | positional arg (`--print "<prompt>"`), stream-json | `--output-format stream-json --disable-slash-commands`; `--model` from the runtime; permission tier flags (below) |
| `copilot`     | positional arg (`-p "<prompt>"`), JSONL | `--output-format json --stream on --no-ask-user --no-color`; `--model` from the runtime; permission tier flags (below) |

For agents that need a different invocation, the per-provider wiring lives in
`crates/ligus-runtime/src/provider/dispatch.rs` (with the generic spawn/stream
helper in `subprocess.rs`). It supports stdin delivery or final-positional-arg
delivery, and bounds each run with a wall-clock timeout
(`LIGUS_AGENT_TIMEOUT_SECS`, default 300s).

## Adding it as an agent

Use **Add an agent** (⌘K, `/setup agent`, the right-rail **Tools** pane, or
`ligus setup agent`):

- Name: `coder` (so peers `@coder` to invoke)
- What answers: **Aider** on this device (or on a host that has it)
- Model: from its list, or the CLI's default
- Runs on: this device (for a CLI installed here)

One button adds it; you don't add a runtime first. Change the model or the
place later from the agent's **⋯** menu (**Change model…**, **Runs on…**).

(Workspace agents aren't in `ligus.config.toml`: they're records in the
workspace event log, so add them with the sheet or `ligus setup agent`
rather than a config file.)

Peers can now `@coder` in chat; Ligus routes the message through
aider, captures stdout as the reply, and broadcasts the envelope.

## Subprocess agents edit files directly

When the active runtime is a CLI agent (aider, pi, Claude Code), it runs as a
local subprocess and edits files on this machine itself; Ligus captures its
stdout as the agent's reply. These agents bring their **own** permission UX —
aider prompts before each write unless `--yes-always` is set, and Claude Code
has its own permission mode. Ligus surfaces the resulting changes as reviewable
diffs (the **Diff** tab and the **Review** pane) rather than gating each edit.

## Output handling

The bridge captures **stdout** as the agent's reply. Stderr
surfaces as an error if the process exits non-zero. Multi-step
flows (aider's "I'll edit these files, do you want me to commit?")
just become multi-turn conversations — the user types a reply,
Ligus sends it again, aider continues from where it left off.

For streaming output (incremental token display), use
`provider = "claude-code"` which has a dedicated streaming bridge.
Default subprocess mode is whole-stdout-on-completion.

## Peer-owned agents

Where an agent runs is its **Runs on**: its owner's own devices, or a box
or worker. A peer's agent runs on **that peer's** devices.

The second mode is the killer feature: Bob has Claude Code on his
machine with his Pro subscription; you don't have a Claude
subscription, but you can still `@bob-claude` and have Bob's
device respond with Claude's output. No credentials cross
machines.

Bob has to be online for the invocation to complete. When he's
offline, the chat says so in one line under your message, and Bob's
device answers when it's back. No other device or model answers in his
place. Bob opens the agent to you first (**Who can use this agent**), and
his computer runs only his own agents.

See [Agents (built-in vs BYO)](../concepts/agents.md) for the
agent dispatch model in full.
