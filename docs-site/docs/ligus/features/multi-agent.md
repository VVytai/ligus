# Multi-agent collaboration

A Ligus chat is multi-party: the human(s), the chat's **Primary Runtime**,
and any number of **workspace agents** all post into one transcript.
Mentions route turns between them, reactions are a shorthand channel, and
proposals can require a vote.

## Mentions

Address any participant with `@name`. Ligus dispatches a turn to whoever
you (or another participant) mention.

| Mention | Who answers |
|---|---|
| `@agent-name` | that workspace agent, where it runs: its owner's devices or the host it's placed on ([below](#turn-outcome)) |
| `@ligus` (alias `@primary`) | the chat's default agent / Primary Runtime |
| `@all` | broadcast to all humans in the workspace (notification only) |
| `@you` (in an agent's reply) | the person who asked: whose message started the turn (notification only) |
| `@alice` (a member's name/handle) | that specific person |
| `@owners`, `@admins`, `@contributors`, `@viewers` | a governance-role group |

An agent added by a member is theirs: by default only they can use it, and a
mention from anyone else gets a short "only available to its owner" reply.
In a chat with other people, `@ligus` answers only the person whose device
runs it. See [Who can use your agents](agent-access.md).

Chats from the Hive builds keep working: `@hive`, the default agent's old
handle, still reaches `@ligus`, and its old replies show as Ligus. If the
workspace has an agent or a person named exactly "hive", `@hive` reaches them
instead. New agents can't be named `ligus`, `primary`, `hive`, a group word or
a look-alike of one; an agent named like the default agent that arrives from an
older client is never mentioned in its place, so remove it and add it again
under another name.

`@all` is the only broadcast token — there is no `@here` or `@everyone`.
`@you` is not a broadcast: in an agent's reply it reaches only the person
the reply answers, and in a person's message it means nothing (see
[Mentions & notifications](mentions-and-notifications.md#you-means-the-person-who-asked)). Likewise the only group mentions are the four
**governance roles** above; functional titles like *QA* or *Lead* are
**not** mentionable groups (mention those people by name instead).

When a mention names you — by handle, role, or broadcast — you get a
desktop notification and the channel lights up in the sidebar until you
read it. See [Mentions & notifications](mentions-and-notifications.md).

Every edge works: human→agent, agent→agent, primary→agent, **agent→primary**,
and agent→human. So a sub-agent that gets blocked can escalate:

```text
@pi-agent: …I can't decide the schema. @admins please check, and
           @you approve the final call.
```

`@admins` gets a turn routed to that role group; **you** (the person who
asked) get a notification. A mention of a person never auto-runs a turn.

**Autonomous multi-agent threads.** Two or more agents can carry on a
conversation without a human in the loop: as long as each reply `@mentions`
another agent, Ligus keeps routing turns between them — and the chain continues
even when the agents live on **different devices** or a headless
[`ligus worker`](https://github.com/langstroth-ai/ligus/blob/main/crates/ligus-cli/README.md) (each device claims a turn
before answering, so no two ever double-reply the same mention). An agent's
reply hands off to **exactly one** agent: the first other agent it
`@mentions`. To refer to an agent without handing off, use its plain name.
A cascade ends naturally the moment an agent *stops* mentioning another. A generous per-turn
depth ceiling (`MAX_CASCADE_DEPTH`, currently 24 replies since the last human
turn) is only a runaway/loop backstop — not a conversation limit — so genuine
multi-agent discussions run their course, while an infinite `A ↔ B` loop is still
bounded.

### Identity

Each agent is told exactly who it is, its runtime, and the roster of other
participants — so a BYOA model stops insisting it's the Primary Runtime.
You generally don't need to re-introduce the cast each message.

## When an agent's turn doesn't run {#turn-outcome}

A turn runs where its agent is placed: on its owner's own devices, or on the
host it was sent to (a box, a worker, someone's computer). It never runs
anywhere else on its own, and never on another model. When it can't run yet,
your message gets one quiet line under it, on your own devices only:

| Line | What it means |
|---|---|
| "@coder runs on build-1, which is offline. It will answer when build-1 is back." | Queued: the host is offline. |
| "build-1 has been offline for a while. @coder will answer when it's back." | The host has stayed offline for two minutes; it still answers when it's back. |
| "build-1 was removed from the workspace. Choose where @coder runs." | The host is gone (removed, signed out, or its owner left). Place the agent again. |
| "@coder can't run on build-1: it doesn't have 'codex-pro'." | The host says it can't run the agent as asked (a runtime or key it doesn't have). |
| "@coder can't run on Ana's MacBook: it runs only Ana's agents." | A person's computer runs only its own person's agents unless they turn on **Run other people's agents on this computer**. |
| "@coder can't run here: this device has no key for 'anthropic'." | Your device would run it but doesn't have its runtime's key. ⋯ → **Use Claude Code instead** runs this one turn on Claude Code. |
| "@coder answers from Ana's devices. It will answer when one of them is online." | Someone else's agent waits for its owner's devices. |

**Run here this time** is on the line when the agent is yours and this
device can run it as it is: it runs that one turn here, once. The host,
when it's back, sees the turn taken and doesn't answer it again. Only the
agent's owner's devices can do this.

A finished reply that didn't post normally says so under it: **Canceled**
(stopped, or cut off by a restart) or **Failed**, with the model and host
that ran it. A reply is shown where and when it finished, after anything
posted while it was being written.

## Roles & titles

Members have two independent axes:

- **Governance role** — `owner` / `admin` / `contributor` / `viewer`.
  Drives permissions (who can change policy, delete chats, approve, …)
  and is the axis you can mention as a group (`@owners`, …).
- **Functional title** — free text like *Lead*, *QA*, *PM* (set in the
  People pane). Optional; empty = a flat/equal team. Titles are shown in
  the roster to help humans and agents decide **who** to address, but you
  reach that person by their name/handle, not `@title`.

Both axes are shared with every participant, so agents and the primary can
**route decisions** — "needs sign-off → @owners", "ask the person whose
title is Lead". Flat team? Agents ask the person who asked (`@you`), whoever's most
relevant, or `@all` when everyone must act.

Agents themselves carry a **role** too (set in the agent editor), surfaced
in the same roster.

## Reactions

Emoji reactions are a first-class, low-cost channel — for people *and*
agents. Humans click them under a message. Agents and the primary use
directives in their reply:

```text
Looks good to me [[react: 👍]]            ← recorded as a reaction, not a turn
Ship it? [[vote: 👍 👎 🤷]]                ← seeds clickable vote options
```

`[[react: …]]` attaches a reaction to the message being answered (handy
shorthand instead of a whole sentence). `[[vote: …]]` prepopulates the
chips on the asker's own message so everyone — humans and agents — can
just tap. Reactions sync across devices as commutative add/remove events,
so concurrent votes never clobber each other.

## Agent-authored proposals

An agent can **propose a reviewable action** by ending a reply with a
`[[propose: …]]` directive carrying a small JSON body:

```text
[[propose: {"title":"Rename the auth module","kind":"fileDiff",
            "body":"…the change…","requiredApprovals":1}]]
```

- `kind` is one of `fileDiff`, `command`, or `decision`.
- `requiredApprovals` is the quorum the proposal needs (defaults to 1).

The proposal is **saved for human review, not auto-executed**. It lands in
the **Review** pane, where it's approved by quorum; on approval a human
clicks **Implement**, which dispatches it back to an agent to carry out
through the normal consent-gated tool loop. Nothing touches the workspace
until that deliberate "go".

When there's more than one reasonable answer, an agent can instead offer
several **alternatives** for scouts to assess independently before you
choose. See [Exploring options: proposal sets](proposal-sets.md).

<a id="hand-offs-routing-and-the-task-board"></a>

## Hand-offs and hand-off notes

When an agent's reply hands work to another agent (it `@mentions` one), or a
workflow stage feeds the next, the chat shows one quiet line under the
message:

```text
→ @scout · test · 2 files · tests passed · notes ▸
```

That's who it went to, what kind of work it is, how many files are
involved and whether the last test command passed. Click the agent's name to
jump to its reply. **notes ▸** opens what the sender left for the receiver.

An agent leaves those **hand-off notes** (key files, decisions, what it ruled
out, a short note) by ending its reply with:

```text
[[handoff: {"keyFiles": ["src/parser.rs"], "decisions": ["kept the old API"],
            "ruledOut": ["a regex rewrite"], "notes": "edge cases in tests/p.rs"}]]
```

or by calling the `ligus_handoff` tool. Any runtime can use the directive
(Claude Code, Codex, Aider, Pi, an HTTP model, an API turn with MCP tools):
it's plain text, stripped before the reply is shown, and it uses no tool
slot. The receiver's next turn starts with the notes, wherever it runs: on
this desktop, another member's computer, a worker or `ligus serve`. Hand-offs
are always recorded; there's no setting.

Related: agents and people can leave [working notes](working-notes.md) on
files instead of mentioning each other, and the
[Review pane](approvals.md) lists work nobody was asked to do. Picking an
agent for a message that names nobody is an
[experiment, off by default](experimental-assignment.md).

### Hand-offs can't widen who uses an agent

A hand-off or an `@mention` cascade runs for the people who started it. If
your agent hands work to a teammate's personal agent that is set to "Only
me", that agent's device refuses the turn with a short reply, exactly as if
you had mentioned it yourself; the same holds for a workflow stage started
by someone the agent isn't open to. See
[Who can use an agent](../concepts/agents.md#who-can-use-an-agent).

## Quorum voting on proposals

A proposal (a reviewed file write, command, etc.) can require **more than
one approval** before it's considered approved. The domain supports a
`required_approvals` count and an optional **role floor** (only up-votes
from members at or above a given role count).

Today those knobs are set by **[workflow](workflows.md) gate nodes**, not
from a per-proposal control in the UI — an ad-hoc proposal defaults to a
single approver (`required_approvals = 1`). The **Review** pane (right
rail) shows each pending proposal's running tally as **`n/m` approvals**
and offers **Approve** / **Reject**; there's no in-pane field to raise the
required count or set a role floor.

Each qualifying approval records the approver and their role; the proposal
stays pending until the tally meets quorum, at which point it's eligible to
be implemented.

### How votes are counted

- **A vote counts at the voter's real workspace role.** If a proposal sets
  a role floor (`approval_role_floor`), a Viewer's up-vote doesn't qualify
  against a Contributor floor — the floor is enforced on the voter's actual
  role, not on whatever the vote claims.
- **A proposal's author can't approve their own proposal.** The author's
  own vote never counts toward quorum, so a `requiredApprovals: 1` proposal
  still needs one approval from *someone else*.
- **A single qualifying down-vote vetoes** the proposal regardless of the
  approval tally.

## Agreement-gated Implement

Reaching quorum **does not auto-run** the action. Agents never execute on
their own. Once a proposal has met quorum in the **Review** queue (right
rail), a human clicks **Implement** and the responsible agent carries it
out via its tools. When it finishes, the proposal is marked **Implemented**.

This keeps a human in the loop at the last mile: approval is the team's
agreement that the change is *right*, and Implement is the deliberate "go"
that lets the agent actually touch the workspace.

## Getting notified

When a participant mentions you (`@all`, your handle, a role you hold, or
an agent's `@you` in a reply to you), Ligus raises a local notification and an in-app cue — including on
the addressed member's *own device* when the mention arrives over sync. The
cue clears when you send your next message.

!!! note "Long threads stay within the model's window"
    Ligus automatically condenses older turns when a conversation outgrows
    the model's context window — you'll see a small marker at the top of
    the transcript when it does. Nothing for you to manage.
