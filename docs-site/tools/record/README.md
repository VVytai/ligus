# Walkthrough clips

Short animated walkthroughs of the Ligus desktop app for the docs and the
README, recorded from the web mock. Re-record them for every release, from
the root of a checkout of that release:

```bash
docs-site/tools/record/record.sh                  # every clip, light and dark
docs-site/tools/record/record.sh --only chat      # one clip
```

`record.sh` installs web/'s dependencies, runs `record-desktop.mjs --install`
and copies the results into place. Needs Google Chrome (or
`CHROME=/path/to/chrome`), bun, ffmpeg (with libx264 and libvpx), cwebp and
gifski (`brew install ffmpeg webp gifski`).

## How a clip is made

- The mock (`web/dev/mock`) runs with `&walk=1`, which makes it answer back
  (`web/dev/mock/walkthrough.ts`): the open chat streams a reply with tool
  calls and asks a question on a card, a vote counts and Implement appears,
  a code-match request confirms, guarded mode switches on, and a workflow
  run's stages finish one by one. Demo data only.
- `record-desktop.mjs` plays each clip's steps in Chrome at 1280x800 in the
  Pollen palette, light and dark, with a drawn pointer that glides to each
  click. The DevTools screencast captures every repaint; ffmpeg turns the
  frames into H.264 MP4 and VP9 WebM, the last frame becomes the WebP
  poster, and gifski makes the README GIFs (960 px, 12 fps).
- Names that read as real people or machines are rewritten as the mock
  loads (`REWRITES`, the same list as `../screenshots/capture-desktop.mjs`).

## The clips

| Clip | What happens | Used by |
|---|---|---|
| `chat` | Send a message; the agent reads a file, runs tests, streams its reply, asks on a card; you answer and it finishes | README (hero GIF), `getting-started/first-chat.md`, `features/agent-questions.md` |
| `review` | Open a proposal, read its full diff, approve it | README (GIF), `getting-started/first-chat.md` |
| `devices` | A computer asks to be your device; the codes match; it confirms | README (GIF), `features/linked-devices.md` |
| `setup` | Settings, Set up Ligus; Review on the My devices row | `features/set-up-ligus.md` |
| `guards` | Switch guarded mode on with a reason; the banner shows | `features/guards.md` |
| `workflows` | Run a workflow; its stages finish; approve its gate | `features/workflows.md` |
| `models` | Settings, Models & runtimes; switch a chat's runtime from the route pill | `getting-started/configuring-a-runtime.md` |

Docs files are `docs-site/docs/ligus/images/clips/<clip>-<light|dark>.{mp4,webm,webp}`;
README GIFs are `assets/readme/clip-<clip>-<mode>.gif`. A page embeds a clip
as a `<figure class="ligus-clip">` with one `<video>` per colour scheme (see
any page above); `theme/stylesheets/brand.css` shows the one for the docs'
scheme and `theme/javascripts/clips.js` stops autoplay when the reader asks
for reduced motion.

## Before you commit

Look at every frame: demo data only, no real names, hosts, addresses, keys
or tokens. A contact sheet of a clip makes that quick:

```bash
ffmpeg -i chat-light.mp4 -vf "fps=1,scale=640:-1,tile=4x4" -frames:v 1 sheet.png
```

Keep each README GIF under about 3 MB, and say the total added size in the
pull request.

lt's clips are vhs tapes in langstroth-ai/ligus-term (`assets/tools/*.tape`,
recorded by `scripts/record-tapes.sh`).
