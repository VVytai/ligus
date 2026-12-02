# Experimental: automatic assignment

!!! warning "Experimental"
    Automatic assignment is off by default. While it's off, Ligus picks
    nobody and records nothing. Turning it on is this device's choice, in
    **Settings → Experimental → Automatic assignment**.

When you post a message without naming anyone, the chat's primary agent
answers. With automatic assignment on, Ligus may pick another agent instead:
the one with the best record for that kind of work. It only picks among the
chat's agents, or your own agents when the chat has none picked. An
`@mention` always wins.

## Every pick says so

A reply Ligus picked shows one quiet line under it: "Picked automatically ·
you didn't name anyone". Ligus never changes who answers without saying so.

## How it picks

- Each agent has a **record** for each kind of work (refactor, bugfix, docs,
  review, test, triage, …), built only from results Ligus measured itself:
  proposals approved or rejected, revisions, workflow stage results, failed
  turns, and the exit status of test commands. An agent's own confidence is
  never an input. Old results fade (half-life 14 days by default).
- The pick is drawn in proportion to the records, not the best one every
  time, so a weaker agent still gets some work and can recover.
- The agent already carrying the chat's thread keeps it, and the agent with
  the latest approved change to a file the message names gets it.
- An agent whose host is offline isn't picked, nor one on a runtime the
  chat's [sandbox envelope](../concepts/security.md#the-sandbox-envelope-around-every-agent-turn)
  refuses while egress is restricted, nor one whose
  [plan window](guards.md#plan-windows-staggered-throttles) is nearly used up.
  The primary always remains a choice.
- Every device that could answer makes the same pick: the first pick
  recorded for a message is honoured everywhere.

## Trying other agents

A share of picks (5 % to 30 %) deliberately goes to an agent other than the
best known one. The share rises when the best known agent is weak, new or
slipping, and falls when it's strong and steady.

!!! note "Why this works"
    Like scout bees, a few picks go somewhere new, so a weaker agent can show
    it improved.

## Paused after errors

After a rate limit, an exhausted plan window, a provider outage or an
unreachable local server, an agent isn't picked for a while (15 minutes by
default; 0 turns this off). Other errors pause it when they repeat within ten
minutes. A provider-wide failure pauses every agent on that runtime. Paused
agents are listed in the Assignment report, with **Resume** in their **⋯**
menu; an `@mention` still reaches a paused agent.

## New agents and low-risk work

A new agent gets low-risk work (reviews, docs, tests) until it has five
decided proposals with at least 60 % approved. While the review queue is
long, the strongest agent reviews first until it drains. Pin either for an
agent in the **Agents** list under Settings → Experimental. This applies only
while automatic assignment is on; otherwise every agent can be handed any
work.

## Agents pick up unassigned work

With automatic assignment on, you can also let agents that run on this device
pick up [unassigned work](approvals.md#unassigned-work) (failing tests and
Please review notes) on their own, one at a time. Otherwise Review lists them
and you hand them over.

## Reports

While it's on, **Settings → Experimental** shows its diagnostics: the
**Assignment report** (picks over 14 days, the share that went to someone
other than the primary, how trying other agents went, results by setup,
records per agent and kind of work, recent picks, paused agents) and the
**Agents** list.

## Tuning

Under **Tuning**: how fast old results fade, how long an agent pauses after
errors, and the bounds for trying other agents.
