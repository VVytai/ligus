# Where Flow went

Ligus 0.6 retired the separate Flow pane and its settings page. Each part
now lives where you already look. This page keeps old links working.

<a id="hand-off-cards-and-context-parcels"></a>

## Hand-offs

A hand-off is one quiet line under the message in the chat, and the notes
the sender left (once called a context parcel) open from it. See
[Hand-offs and hand-off notes](multi-agent.md#hand-offs-and-hand-off-notes).

<a id="backpressure-the-review-queue"></a>
<a id="the-task-board"></a>

## The review queue and unassigned work

The top of the Review pane says when changes back up, with **Ask
reviewers**, and lists unassigned work to hand to an agent. See
[When reviews back up](approvals.md#when-reviews-back-up) and
[Unassigned work](approvals.md#unassigned-work). "Take queued stages when
idle" was removed: use **Run here this time** on a queued turn instead.

<a id="workspace-marks"></a>

## Working notes

Marks are now Working on, Don't touch and Please review notes, shown on the
file, in the chat and in Review. See [Working notes](working-notes.md).

<a id="path-zones"></a>

## Review rules by path

Path zones are now [Review rules by path](workspace-rules.md#review-rules-by-path)
in Settings → Workspace rules: Stricter review and Lighter review.

<a id="routing-un-addressed-work"></a>
<a id="exploration"></a>
<a id="cool-down-after-failures"></a>
<a id="careers"></a>

## Automatic assignment

Routing, trying other agents, pausing after errors and low-risk work for new
agents are an experiment, off by default and recording nothing while off. See
[Experimental: automatic assignment](experimental-assignment.md).

<a id="reusing-worktrees"></a>
<a id="home-beacon"></a>
<a id="on-the-phone"></a>

## Everything else

- Worktree reuse is always on, on every host, with no setting. See
  [Workspace repositories](repositories.md#worktree-reuse).
- The home beacon is a [Set up Ligus](set-up-ligus.md#the-rows) row that
  shows only when this device's relay or base branch differs from the
  workspace home. Publish the home in Settings → Folder & Git.
- On the phone it's all under **Review → Workspace**. See
  [Ligus on your phone](phone-app.md#flow).
- The old settings keys are kept and some are ignored. See
  [Settings reference](../reference/settings.md).
