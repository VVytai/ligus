# Workspaces & chats

A **workspace** is a folder on disk Ligus treats as the scope of all
its work. It carries a name, a permission policy, a set of vaults
and skills, a list of members and devices, and an event log.

A **chat** is a session inside a workspace — one conversation thread
with one or more agents.

## The model

```
Account ──── Device ──── Ligus instance
                              │
                              └── Workspace (folder on disk)
                                     │
                                     ├── Chat (conversation thread)
                                     ├── Chat
                                     │
                                     ├── Members (humans + agents)
                                     ├── Vaults (knowledge bases)
                                     ├── Skills (injected instructions)
                                     ├── MCP servers (tool servers)
                                     └── Event log (SQLite)
```

- **Account** — a human (Alice). Stable identity, persists across devices.
- **Device** — a single machine (Alice's MacBook). Has its own Ed25519
  signing key, kept in the OS secret store; see
  [Identity & devices](identity.md#key-storage).
- **Ligus instance** — the running app + its config.
- **Workspace** — a folder; one workspace per `ligus.config.toml`. Each
  workspace has a rules version that every device enforces; new workspaces
  start on rules 5 (see [Workspace rules](../features/workspace-rules.md)).
- **Chat** — a conversation; many per workspace.

## The event log

Every meaningful state change — chat title rename, member add, tool
call, approval — becomes an event. Ligus stores those events in an
**append-only SQLite database** (`ligus.db` in the app's data
directory). Each envelope's full JSON is stored verbatim, with indexed
columns (`session_id`, `sequence`, `kind`, `scope`, `timestamp`) for
ordering and filtering.

Events get wrapped in a signed envelope (Ed25519 from your device
key) and appended to the log. The session projector replays events
to compute current state.

```mermaid
flowchart LR
    Mut[User or agent mutation] --> Delta[sessionDeltaEvents]
    Delta --> Sign[Sign envelope<br/>Ed25519]
    Sign --> Disk[SQLite event log<br/>ligus.db]
    Sign --> P2P[Broadcast over peer-link]
    P2P --> Peer[Peer's ingestRemoteEnvelopes]
    Disk --> Proj[SessionProjector]
    Peer --> Proj
    Proj --> UI[Live UI state]
```

## Why event-sourced?

Three reasons:

1. **Sync.** Two peers can independently mutate state, then exchange
   envelopes, and the projector replays them to converge.
2. **Audit.** The log is the source of truth. Anyone with the
   workspace can replay history.
3. **Verification.** Signatures travel with envelopes; receiving
   peers verify against the writer's device public key.

## Workspace identity

The workspace's identity is its UUID + name + members + device
roster. The UUID is rolled at first launch and never changes. The
name + member list are mutable state in the event log.

Membership has two layers:

- The `WorkspaceMember` list (denormalized for UI, projected from
  events).
- The `DeviceIdentity` list (which device key belongs to which member).

The two together let the authz layer answer: "did the device that
signed this envelope have permission to do that?"

## Multiple workspaces

You can have many workspaces. The **workspace rail** on the far left
switches between them — the local "My workspace" and any team rooms
you've joined; the ＋ at the bottom creates a new team room or joins one
by invite code. The chat list is scoped to whichever workspace is active.

Each team room carries **only its own workspace**. Ligus pushes a room only
the events of the workspace that room belongs to, and ignores events of
any other workspace that arrive through it, so your local "My workspace"
and your other teams never reach a room they aren't part of.

## Code directories & per-chat worktrees

Each workspace links to a **folder on your device** — its code directory. The
mapping is **local to each device and never synced**: teammates in the same
workspace each point it at their own clone (paths differ per machine, and Ligus
never puts a local path on the wire). Switching workspaces switches the folder
the editor, terminal, Diff view, and agents operate on; a workspace you haven't
linked on this device shows a *link-a-folder* prompt (you can still chat, review,
and drive remote agents while it's unlinked).

Within a **git** workspace, **each chat gets its own isolated worktree** — a
branch `ligus/chat/<id>` — so parallel chats can't clobber each other's edits. A
write-capable agent turn is cut from the chat's branch and still surfaces as a
**reviewable proposal**; approving it commits onto that chat's branch (not your
main tree), so a chat accumulates work only through changes you've approved.
Non-git folders fall back to editing in place, exactly as before.

## Permissions & review

Ligus doesn't have an inline per-tool consent prompt of its own. Trust is
enforced where the real seams are:

- **MCP servers are inert until enabled.** An API runtime has no tools until
  you turn some on for the chat, in the Tools pane.
- **Claude Code brings its own permission mode**, which governs its file and
  command actions.
- **Agent changes surface as proposals.** Proposals appear in the **Review**
  pane, where members approve (and reach quorum, if configured) before
  they're implemented. The **Diff** tab shows the chat checkout's uncommitted
  changes.

The `[permissions]` presets in `ligus.config.toml` (read/write/run/vault/
network/remote-runtime capability flags) carry this policy as workspace data;
review decisions are recorded as events and sync to peers.

## Vaults & skills

- **Vaults** are reference-material sources the runtime can search and
  reference. Kinds are **GitHub**, **GitLab**, and **HTTPS** — a repo path or
  a raw URL, not local folders or Obsidian libraries.
- **Skills** are instruction bundles injected into the active participants'
  system prompt (e.g. "you're a Swift code reviewer, prefer terse
  explanations").

Both are managed in the right-rail **Vaults** and **Skills** panes (install,
list, remove), **not** through `ligus.config.toml` and **not** in Settings tabs.
