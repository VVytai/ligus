# Agentic workflows

Workflows turn a chat's agents into a **pipeline**: a set of stages wired
into a DAG, where each stage is either an **agent turn** or a **human
approval gate**. Stages with no unmet dependencies run **in parallel**;
gates pause the run until enough people approve.

Everything a workflow produces lives in the chat itself — stage prompts and
replies are ordinary messages, gates are ordinary proposals in the Review
pane — and the workflow definitions and run records sync **end-to-end
encrypted** with the workspace, so teammates watch a run progress live and
can vote its gates from their own devices.

Agents write workflows; people approve, run and pause them. There is no
hand-built editor: you describe the pipeline you want in the chat, an
agent drafts the definition, and it arrives in the **Review** pane as a
proposal. Approving it adds the workflow to the chat's **Workflows** pane.

## Getting a workflow

Ask any agent in the chat, for example *"build me a workflow that triages
new issues, drafts fixes, and holds them for my approval"*. The agent
replies with a definition, and Ligus:

1. **Checks it**: stage ids, dependencies (no cycles), template references
   that point upstream, agent names that exist in the chat's roster, gate
   rules. If something is wrong, the agent is told why. Local-model agents
   using Ligus's built-in tools get the error inside the same turn (through
   the `propose_workflow` tool) and fix it before replying; other runtimes
   see the error as a note in the chat and fix it on their next turn.
2. **Files it as a proposal** in the **Review** pane: *Add workflow "…"*,
   with the stages listed in the order they run, who runs each one, its
   prompt, and how each gate decides.
3. **Adds it when approved.** On the desktop, the vote that approves it
   (the one that completes the quorum) also adds the definition to the
   **Workflows** pane, with no separate Implement step. If the vote that
   approves it comes from a phone, the proposal shows as approved and
   **Implement** on a desktop adds it. The authoring agent's own vote never
   counts. Reject
   it, or add a change request and **Send to agent to revise**, and the
   agent files a new version.

Approving a workflow doesn't run anything. A run only starts when someone
presses **Run**. Agents get planning authority, never execution authority.

Workflow proposals show up on the phone too (as a decision with the
stages as its text), and you can approve one there (with your passkey).
A phone's approval doesn't add the workflow by itself: once it is
approved, **Implement** on a desktop adds it. See
[Ligus on your phone](phone-app.md).

## The Workflows pane

Open **Workflows** in the right rail. For each workflow you get:

- the name, description and a **paused** badge when it's paused;
- **show stages**: each stage in order, the agent that runs it (or the
  primary runtime), what it runs after, its prompt template, and for a
  gate its approval count and what a rejection does;
- **Run**: asks for the run input (the workflow's *input label*) and
  starts it;
- **Pause / Resume**: a paused workflow stays listed but can't be started.
  Runs already going are unaffected;
- **⋯ → Delete workflow…**: removes the definition for everyone in the
  chat. Ligus asks first and says what goes (the workflow and its stages);
  runs already going finish and past runs stay in the history. For a few
  seconds afterwards the card reads *Deleted "…"* with **Undo**; nothing is
  sent until that passes (or you close the pane);
- **Ask an agent to change this**: type what should change. Ligus posts a
  message to the chat with your request and the current definition, the
  agent answers with a revision, and the revision arrives in the Review
  pane as *Revise workflow "…"*. Approving it replaces the old definition
  in place (same workflow, new stages). Runs already started keep the
  version they started with.

Below the definitions, **Runs** shows every run with a chip per stage
(see [Running](#running)).

## Stages, dependencies and templates

- **Agent stages** run one turn of an agent from the chat's roster, or of
  the chat's primary runtime when no agent is named. Any runtime works:
  Claude Code, Codex, aider, pi, local models, and the Antigravity and
  Copilot subscription CLIs ([Bring-your-own agents](../addons/byo-agents.md)).
  A stage whose agent lives on another member's device or a worker runs
  there.
- **Prompt templates**: `{{input}}` is the run input;
  `{{nodes.<id>.output}}` is the full output of an upstream stage.
- **Gate stages** create a proposal when reached: a title and body, a
  required approval count (quorum), and a rejection policy: halt the run,
  or retry from an earlier stage.
- **Dependencies** (`after`) make the DAG. Stages whose dependencies are
  done run in parallel. A dependency without a template reference is still
  useful as pure ordering: gates have no output, stages that both edit the
  working tree need serializing, and a cheap check can short-circuit an
  expensive stage (a failed dependency skips everything downstream).

## Loops (iterate until good)

Workflows are DAGs, but a **gate that routes back** gives you a controlled loop.
Set a review gate's rejection policy to **route to an earlier stage** instead of
_halt_: rejecting then re-runs that stage (and everything after it) and pauses at
the gate again, so you can cycle **fix → recheck** as many times as you need, and
**approve** to move on. Because a person (or a quorum) decides each gate, the loop
can't run away on its own — that approval is the exit.

Author loops well: keep the loop body small (the stage to redo plus maybe one
after it), and have the redo stage read the reviewer's notes
(`{{nodes.review.output}}`) so each pass acts on the feedback rather than
retrying blind. Prefer one loop per workflow and keep the rest linear.

`@ligus` knows this pattern: ask it to *"draft, have the reviewer critique,
and loop until I approve"* and it proposes the gate-routes-back workflow.

## The definition format

What an agent writes (in a `[[workflow: {…}]]` reply directive, or as the
input of the `propose_workflow` tool) looks like this:

```text
[[workflow: {
  "name": "Bugfix with review",
  "inputLabel": "Which bug?",
  "stages": [
    {"id": "repro",  "prompt": "Reproduce and diagnose: {{input}}"},
    {"id": "fix",    "agent": "Coder",
     "prompt": "Fix the bug given this diagnosis:\n{{nodes.repro.output}}",
     "after": ["repro"]},
    {"id": "review", "kind": "gate", "title": "Ship fix for: {{input}}",
     "body": "{{nodes.fix.output}}", "approvals": 1,
     "onReject": {"retryFrom": "fix"}, "after": ["fix"]}
  ]
}]]
```

Stages address agents by their **roster name** (omit `agent` for the
primary runtime), `after` declares dependencies, and `onReject` is
`"halt"` or `{"retryFrom": "<stage id>"}`. A revision adds
`"revises": "<workflow id or name>"` and carries the whole new definition.
You never need to write this yourself, but it's what you're approving.

## Recipes

Some shapes that work well. Describe one to an agent and it proposes the
definition:

**Cost-tiered fixing.** A free local model does the wide, cheap work; the
expensive frontier model only runs on what survives.

| Stage | Kind | Runs after | Notes |
|---|---|---|---|
| `triage` | agent (local Ollama) | — | "Rank these failures by likely root cause: {{input}}" |
| `fix` | agent (Claude) | `triage` | Works from `{{nodes.triage.output}}` |
| `ship` | gate | `fix` | 1 approval, reject retries `fix` |

**Cross-vendor adversarial review.** The reviewer is a *different* model
family than the author, so they don't share blind spots — something
single-vendor tools can't express.

| Stage | Kind | Runs after | Notes |
|---|---|---|---|
| `draft` | agent (Claude) | — | Implements `{{input}}` |
| `attack` | agent (another vendor/model) | `draft` | "Find what's wrong with: {{nodes.draft.output}}. Be adversarial." |
| `repair` | agent (Claude) | `attack` | Fixes what the attack found |
| `gate` | gate | `repair` | Human ships it |

**Spec fan-out with a team gate.** Three independent drafts, a judge, and
a quorum of two teammates before anything counts as decided — run it in a
shared workspace and both approvals can come from different devices.

| Stage | Kind | Runs after | Notes |
|---|---|---|---|
| `draft-1..3` | agents | — | Parallel: "Propose an API design (variant N): {{input}}" |
| `judge` | agent | all three | Compares, declares a winner |
| `adopt` | gate | `judge` | `approvals: 2` — real team sign-off |

**Docs pipeline.** Draft → fact-check against the vaults loaded in the
session → editorial gate; rejection reroutes to the draft stage with the
checker's notes already in the transcript.

## Running

Hit **Run**, give it an input, and watch the run card: one chip per stage,
colored by state; click a chip for its output, error and attempts. Stage turns stream into
the transcript under a `[Workflow · name → stage]` header. Awaiting gates
show approve/reject right on the card (they're also in the Review pane).
Cancel stops a run between stages; **Resume** restarts a run that was
interrupted (say, by an app restart); finished stages keep their outputs.
Gate approvals also reach your phone as a push notification when a
`ligus serve` host is set up ([Ligus on your phone](phone-app.md)).

<figure class="ligus-clip">
<video class="ligus-clip-light" autoplay loop muted playsinline preload="metadata" poster="../../images/clips/workflows-light.webp" aria-label="Run a workflow: its agent stages run one after another, then its sign-off gate waits; approve it and the run succeeds (demo data)">
<source src="../../images/clips/workflows-light.webm" type="video/webm">
<source src="../../images/clips/workflows-light.mp4" type="video/mp4">
<img src="../../images/clips/workflows-light.webp" alt="Run a workflow: its agent stages run one after another, then its sign-off gate waits; approve it and the run succeeds (demo data)">
</video>
<video class="ligus-clip-dark" autoplay loop muted playsinline preload="metadata" poster="../../images/clips/workflows-dark.webp" aria-label="Run a workflow: its agent stages run one after another, then its sign-off gate waits; approve it and the run succeeds (demo data)">
<source src="../../images/clips/workflows-dark.webm" type="video/webm">
<source src="../../images/clips/workflows-dark.mp4" type="video/mp4">
<img src="../../images/clips/workflows-dark.webp" alt="Run a workflow: its agent stages run one after another, then its sign-off gate waits; approve it and the run succeeds (demo data)">
</video>
<figcaption>Run a workflow: its agent stages run one after another, then its sign-off gate waits; approve it and the run succeeds. (Demo data.)</figcaption>
</figure>

### Which device drives a run

Exactly one device drives a run at a time, and it holds the run's
**coordinator lease** to do so. Starting a run claims the lease; while the
run is going, that device renews it with a signed heartbeat every 15
seconds on the relay's presence channel (end-to-end encrypted, never part of
the chat log). The run card shows who drives it: *Driven by this device*,
or the other device's name. When the driver's heartbeat is late or has
stopped, the line becomes a labelled notice (*Heartbeat late* or *No
heartbeat*) that says how long ago it last checked in. On the driving
device the notice has a **Hand over to** picker of the workspace's other
online devices.

- **Crash recovery.** If the driving device quits or crashes, its heartbeat
  stops. After one lease (60 seconds) with no heartbeat, a device of the
  person who started the run picks it up; any other member's device waits
  for a second lease first, so usually only one device steps in. A device
  that restarts resumes its own runs straight away.
- **Hand over.** The driving device can pass a run on purpose with **Hand
  over** on the run card (say, before closing a laptop). The run goes to
  another online device of the workspace (the one you pick, or any online
  one), which takes it within one heartbeat; nobody else can grab it in
  between.
- **Two drivers at once.** Each lease carries an *epoch* number that only
  goes up. If two devices both decide to take over at the same moment,
  every device agrees on one winner, and anything the other writes under
  the older epoch is ignored everywhere. The card shows *competing claims
  fenced* when that happened. A claim can raise the epoch only by a bounded
  step, so nobody can jump it to the maximum and freeze the run, and a
  heartbeat stamped more than 2 minutes in the future is ignored rather than
  keeping a dead driver's lease alive. **Resume** refuses while another device's
  heartbeat is still arriving.
- A heartbeat is signed with the driving device's key, so another member
  can't keep a dead device's lease alive and block recovery. In a
  workspace without account keys the card marks the holder *unverified*.

A stage that feeds the next records a hand-off card, and the wait of each
stage sent to another host is measured. With **Take queued stages when idle**
on (Settings → Flow), a stage that waits over a minute for a busy or offline
host can run on an idle device that has the agent's runtime. See
[Flow](flow.md#backpressure-the-review-queue).

## Current limits

- Only a person starts a run; there is no schedule or event trigger for
  workflows (use [Scheduled agents](scheduling.md) for timed single
  turns).
- Definitions belong to the chat they're created in.
- Parallel stages share the chat transcript, so siblings can see each
  other's prompts in context.
