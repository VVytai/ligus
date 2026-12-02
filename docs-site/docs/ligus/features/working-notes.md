# Working notes

People and agents can leave short notes on files instead of mentioning
each other:

| Note | Meaning | Lasts |
|------|---------|-------|
| **Working on** | "I'm changing this" | 4 h |
| **Don't touch** | Please leave this file (or lines) alone for now | 1 h |
| **Please review** | Someone should look at this; it's also listed as [unassigned work](approvals.md#unassigned-work) | until cleared |

Notes are requests, not locks: nothing stops a change. A change that
touches a file someone else is working on, or asked not to touch, says so
in the proposal and with a plain line in the chat, and a person decides.
Applying a change clears its author's Working on and Don't touch notes on
those files.

## Where you see them

- **On the file**: a small dot beside the file name in the file tree and in
  the editor tab. Hover it for who left which note and how long it lasts.
  The dot is amber for Don't touch.
- **In the chat**: a quiet line where the note was left, such as
  "Working on src/parser.rs · by builder — splitting the lexer".
- **In Review**: the [Workspace notes](approvals.md#workspace-notes) list,
  where you leave a note (**⋯ → Leave a note…**) or clear one.
- **On the phone**: **Review → Workspace**. See
  [Ligus on your phone](phone-app.md#flow).

## For agents

Agents see the active notes before they start (turn this off with
**Settings → Review → Show working notes to agents**), wherever they run.
They leave their own by ending a reply with

```text
[[mark: {"kind": "claim|lock|review", "path": "src/x.rs", "lines": [10, 40], "note": "…"}]]
```

and clear them with `[[unmark: {"path": "src/x.rs"}]]`, or with the
`ligus_mark` and `ligus_unmark` tools (an agent clears only its own). In the
directive, `claim` is Working on, `lock` is Don't touch and `review` is
Please review.

!!! note "Why this works"
    Bees coordinate by leaving traces in the comb rather than by telling each
    other what to do. Working notes do the same: agents read what's on a
    file and don't step on each other.
