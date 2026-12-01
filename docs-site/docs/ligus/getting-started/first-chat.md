# Your first chat

After onboarding, Ligus opens to an empty workspace. Click the `+` next
to **Chats** in the sidebar to start a new chat.

<!-- Screenshot pending (Empty chat ready for input): images/first-chat-empty.png. See images/CAPTURE_GUIDE.md; restore the image line once it is captured. -->
<figure class="ligus-clip">
<video class="ligus-clip-light" autoplay loop muted playsinline preload="metadata" poster="../../images/clips/chat-light.webp" aria-label="You ask in a chat; the agent reads a file and runs the tests, streams its reply, asks a question on a card, and finishes once you answer (demo data)">
<source src="../../images/clips/chat-light.webm" type="video/webm">
<source src="../../images/clips/chat-light.mp4" type="video/mp4">
<img src="../../images/clips/chat-light.webp" alt="You ask in a chat; the agent reads a file and runs the tests, streams its reply, asks a question on a card, and finishes once you answer (demo data)">
</video>
<video class="ligus-clip-dark" autoplay loop muted playsinline preload="metadata" poster="../../images/clips/chat-dark.webp" aria-label="You ask in a chat; the agent reads a file and runs the tests, streams its reply, asks a question on a card, and finishes once you answer (demo data)">
<source src="../../images/clips/chat-dark.webm" type="video/webm">
<source src="../../images/clips/chat-dark.mp4" type="video/mp4">
<img src="../../images/clips/chat-dark.webp" alt="You ask in a chat; the agent reads a file and runs the tests, streams its reply, asks a question on a card, and finishes once you answer (demo data)">
</video>
<figcaption>You ask in a chat; the agent reads a file and runs the tests, streams its reply, asks a question on a card, and finishes once you answer. (Demo data.)</figcaption>
</figure>

## Type a message

The composer is at the bottom. A few affordances worth knowing:

- **Who answers.** The route pill under the composer (`→ @ligus · via
  …`) shows what answers the chat's untagged messages, and lets you switch
  its runtime or model for this chat (see
  [Picking the model for a chat](configuring-a-runtime.md#pick-a-model)).
  To address a specific agent or teammate instead, type `@` to bring up
  the mention popover: `@ligus` (the default agent; `@primary` still
  works as an alias), `@all`, your **agents** (such as the one you added
  in the first run), and **members** of the chat. (There are no `@file`
  mentions; attach files with the picker below.)
- **Slash commands.** Type `/` to bring up commands. Selecting one runs
  it instead of sending text: **Summarize conversation**, **Compact
  conversation**, **Insert Linear issues**, **Export chat → Markdown**,
  and **Clear input** — plus any user templates you've saved.
  [`/summarize` and `/compact`](../features/voice-and-slash.md) manage
  the conversation's context window, and `/linear` pulls your
  [Linear issues](../addons/linear.md) into the composer.
- **Attach files.** Use the 📎 **Attach files** button in the composer
  to add files (including images). In your own workspace, or a team
  workspace whose Admin hasn't turned file sharing on, they stay on your
  device and are referenced by path, which your agents can read. Where
  sharing is on, they are encrypted and shared with the chat; see
  [Sharing files](../features/attachments.md).
- **Context at a glance.** The **⬡ pill** in the chat header shows how
  much of the model's context window the next reply will use; click it
  for the full breakdown and controls. See
  [Managing context](../features/voice-and-slash.md).

Press Enter to send. **Shift+Enter** inserts a newline.

If an agent can't answer yet (its host is offline, say), one quiet line
under your message says why and what happens next. Nothing else answers
in its place. See
[When an agent's turn doesn't run](../features/multi-agent.md#turn-outcome).

## Auto-renamed titles

After the first assistant reply, Ligus asks the same runtime for a
3–6 word topic summary and renames the chat. You can override at any
time by clicking the pencil glyph next to the title in the chat header.

## Tools

If your runtime supports tools, the model can call **MCP tools** you've
configured. MCP servers are **inert until you enable them** — add and
switch them on under **Settings → Tools & MCP**. Until then a chat runs with
no tools attached.

File access for Claude Code, and for the Google Antigravity (`agy`) and
GitHub Copilot (`copilot`) CLIs, is governed by one permission mode, set
at **Settings → Permissions**:

- **default** — read-only; the agent's file writes are blocked.
- **acceptEdits** — the agent may create and modify files in your
  workspace.
- **runCommands** — edits plus shell commands such as build, test and git.
- **bypassPermissions** — the agent may edit files *and* run shell
  commands without asking.

## Proposals — Review and Implement

When an agent proposes a change that needs sign-off, it lands as a
**proposal** in the **Review** pane on the right rail. Each proposal
shows its approvals (`n/m`), and you can approve or reject it. An
approved proposal only takes effect once quorum is met and a human hits
**Implement** — nothing is applied to the workspace behind your back.
After it runs, the proposal is marked **Implemented**.

<figure class="ligus-clip">
<video class="ligus-clip-light" autoplay loop muted playsinline preload="metadata" poster="../../images/clips/review-light.webp" aria-label="In Review, open an agent's proposal, read its full diff and approve it: with your vote it meets its two approvals, and Implement applies it (demo data)">
<source src="../../images/clips/review-light.webm" type="video/webm">
<source src="../../images/clips/review-light.mp4" type="video/mp4">
<img src="../../images/clips/review-light.webp" alt="In Review, open an agent's proposal, read its full diff and approve it: with your vote it meets its two approvals, and Implement applies it (demo data)">
</video>
<video class="ligus-clip-dark" autoplay loop muted playsinline preload="metadata" poster="../../images/clips/review-dark.webp" aria-label="In Review, open an agent's proposal, read its full diff and approve it: with your vote it meets its two approvals, and Implement applies it (demo data)">
<source src="../../images/clips/review-dark.webm" type="video/webm">
<source src="../../images/clips/review-dark.mp4" type="video/mp4">
<img src="../../images/clips/review-dark.webp" alt="In Review, open an agent's proposal, read its full diff and approve it: with your vote it meets its two approvals, and Implement applies it (demo data)">
</video>
<figcaption>In Review, open an agent's proposal, read its full diff and approve it: with your vote it meets its two approvals, and Implement applies it. (Demo data.)</figcaption>
</figure>
