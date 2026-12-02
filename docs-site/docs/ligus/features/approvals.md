# Review: what waits for you

The **Review** pane in the [right rail](right-rail.md) lists this chat's
proposals waiting for a decision, with their votes (see
[Quorum voting](multi-agent.md#quorum-voting-on-proposals)). Above them it
shows what is waiting in the whole workspace, and only when something is.

## When reviews back up

When more changes wait for review than the queue limit (5 by default), one
line appears at the top of Review:

```text
• 7 wait for review · oldest 3 h · Ask reviewers
```

- **Ask reviewers** notifies, once, the members who could approve and
  haven't voted yet. It reaches their desktops, and their phones through
  `ligus serve`. Asking again within the hour does nothing.
- While the queue is full, agents are asked to finish or improve their open
  proposals before starting new ones. This goes into each agent's own
  context, wherever it runs; nothing is posted in the chat. Turn it off with
  **Settings → Review → Ask agents to finish open work first when the queue
  is full**.
- Workflow stages waiting for their host show in
  [Workflows](workflows.md), not here.

The queue limit and the long-wait time (2 h, under **More options**) are in
**Settings → Review → When reviews back up**. They are this device's
choices; workers and `ligus serve` use the defaults.

!!! note "Why this works"
    When foragers wait too long to unload their nectar, honeybees do a
    tremble dance: it slows collecting and recruits more bees to receive.
    Ligus does the same when reviews back up: agents slow down, and more
    reviewers are asked.

## Unassigned work

Work nobody was asked to handle is listed under **Unassigned work**:

- a chat whose latest test run failed;
- a [**Please review** note](working-notes.md) on a file.

Proposals waiting for review are already in Review, and failed workflow
stages are in [Workflows](workflows.md), so they aren't listed twice. Each
row's **⋯** menu offers **Hand to @agent**, the best-suited free agent
first. Handing it over posts the task in its chat, addressed to that agent,
so everyone sees who took it. An agent never reviews its own proposal.

Agents only pick these up on their own while the experimental
[automatic assignment](experimental-assignment.md) is on, and you turn that
on.

## Workspace notes

At the bottom of Review, **Workspace notes** lists the
[working notes](working-notes.md) people and agents left on files:
Working on, Don't touch and Please review. Leave one from the pane's
**⋯ → Leave a note…**, and clear one from its row's **⋯**.
