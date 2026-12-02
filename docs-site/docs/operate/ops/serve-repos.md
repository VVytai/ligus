# Repos on the home host

The agents on your `ligus serve` box work on git checkouts on that box. From
the [phone](../../ligus/features/phone-app.md) you can pick which repository a chat
works in, clone a new one from GitHub, GitLab, Codeberg, Forgejo or Gitea,
pull the latest, and open a pull or merge request, all without leaving the
chat.

## Where checkouts live

Checkouts live under `LIGUS_REPOS_DIR` (default `<LIGUS_DATA_DIR>/repos`). The
workspace has a default checkout, and any chat can override it. The chats'
checkouts are kept in `<LIGUS_DATA_DIR>/repo-bindings.toml` on the box, and
the workspace's in the box's `ligus.db` (since 0.5; the file's `workspace`
line is copied there once and then left as it was, for a downgrade). Neither
is ever synced:

```toml
workspace = "sandbox"
[chats]
"6f1c…-chat-id" = "langstroth-ai__ligus"
```

You can set the default from the box's shell with
`ligus bind-repo <name>`. A repo cloned from the phone is named
`<owner>__<name>` (from github.com) or `<host>__<owner>__<name>` (from any
other code host; GitLab subgroups are joined with `__`).

## Workspace repositories on the box

When the workspace names its repositories (see
[Workspace repositories](../../ligus/features/repositories.md)), the box works
from that list:

- **Clone by id.** `POST /v1/repos/clone {"repoId": …}` (the phone's **Clone
  here**) clones a workspace repository from the box's own connection for its
  host. The URL is rebuilt as `https://<canonical>` and never taken from the
  event; the host's address is checked again and pinned for git right before
  the clone, so a name that now resolves to a private address is refused
  unless the connection is marked internal. git follows no redirect on a
  clone by id (a moved repository fails; update its workspace entry). The
  folder is
  `<name>-<first 8 hex of the repo id>` under the repos dir, `origin` is set
  to the repository's identity, and the clone becomes the workspace default
  when the box has none. While it runs, the box reports the repository as
  cloning.
- **Found checkouts.** At start, and whenever the workspace's repositories
  change, the box looks in its repos dir and its scan roots for checkouts of
  them. A found checkout is used only after someone confirms it (**Use it**
  on the phone, or `ligus repos confirm <repo> <path>`). The box never scans
  folders it wasn't given.
- **Earlier bindings.** The workspace default and per-chat entries in
  `repo-bindings.toml` are mapped to the repository their remote is, on this
  box only. Nothing is published, and the file is kept as it is.
- **Turns.** A chat with a repository runs only in the box's confirmed
  checkout of it, on the chat's branch, brought up to date with the
  proposals applied in the chat. Without one, the turn doesn't run and the
  chat says why.
- **Coverage.** The box's presence beat tells members which repositories it
  has checked out (no paths). `ligus repos coverage off` stops it.
- **One manager per checkout.** The box refuses a checkout another Ligus
  process on the machine manages (the desktop app's folder, for example);
  clone it separately instead. A reference clone to a local checkout always
  dissociates, so deleting that checkout never breaks the box's copy.

From the box's shell:

```sh
ligus repos                          # repositories, this box's checkouts, the repos dir
ligus repos add <remote|canonical|path> [--name WeFit] [--branch main]   # Admin
ligus repos bind <repo> <path>       # use a checkout for a repository
ligus repos confirm <repo> <path>    # use a found checkout
ligus repos unbind <repo> [path]
ligus repos roots add <folder>       # scan this folder too
ligus repos scan
ligus repos alias github-work github.com   # this box's own SSH host alias, for identity only
ligus repos aliases                  # the workspace's shared aliases, and which this box accepted
ligus repos accept ssh.git.example.com      # use a shared alias here (names only)
ligus repos chat <chat-id> <repo|none> [--branch B]
ligus repos coverage on|off|default
ligus repos takeover <path>          # manage a checkout whose host is gone
```

A box is a service member, at most Contributor, so it can't add or remove
workspace repositories or change their shared aliases; an Admin does that from
a desktop or the phone. The box does decide, like every host, whether it
accepts a shared alias for itself.

Cloning (by name or by id), renaming a repository, picking a chat's
repository, a rescan and confirming a found checkout spend the box's own
code-host access, so only the box's owner can ask for them: the phone of the
Admin who admitted the box, certified to their account (**Add a phone**
on their desktop), over its own pairing, or the operator with
`serve.operator.token` on a box that listens on loopback. Any other phone,
the phones' `serve.token` (even on loopback, through a reverse proxy), and
any token over the network get `403 owner_required`.

When the box and a desktop could both answer a turn, the one with a checkout
of the chat's repository claims it first, and if the holder goes quiet the
other takes it over (see
[Which device answers](../../ligus/features/repositories.md#which-device-answers)).

## Connect the box to your code hosts (once)

Listing your repos, cloning private ones, and opening pull or merge requests
use the box's own code-host connections. Tokens stay in the box's secret
store; see [Code hosts](../../ligus/features/code-hosts.md). Other code hosts:

```sh
ligus forge add gitlab https://gitlab.example.com
ligus forge token gitlab:gitlab.example.com write   # paste the token on stdin
ligus forge add codeberg https://codeberg.org
ligus forge token gitea:codeberg.org write
ligus forge list
```

You can also add a code host and paste its token from the phone, through
[remote access](../networking/remote-access.md) (end-to-end encrypted to the
box). The box refuses tokens over a plain LAN or tailnet address.

### GitHub through the box's gh login

By default the box's GitHub connection uses its own GitHub CLI login, and
Ligus doesn't store that token. On the box:

```sh
gh auth login -h github.com -p https -s repo,read:org --web
```

It prints a one-time code. Open `https://github.com/login/device` on any device
(your phone works), enter the code, and approve. Check it with
`gh auth status`. Until the box is signed in, the phone shows **Sign in on the
host**, still lists the box's checkouts, and can still clone public repos.

## From the phone

Tap the repo chip in a chat's header (or its details sheet) to see the bound
repo and branch, then:

Switch and Clone are the box owner's (see
[above](#workspace-repositories-on-the-box)), and so are Pull latest, Sync
my fork and Open pull request: they use the box's code-host access, so only
the phone of the person who admitted the box can run them.

- **Switch** the chat to another checkout. The chat stays the same. Ligus posts
  a note in the chat, and the agent's next turn is told which repository and
  branch it's working in.
- **Clone** a repo from any connected code host. The clone runs on the box
  with progress, and once it finishes you can switch to it.
- **Pull latest** fast-forwards the checkout's base branch from `origin`
  (from `upstream` in a fork). A checkout with local changes, or one that has
  diverged, is left alone.
- **Sync my fork** (a fork checkout only) fast-forwards your fork's default
  branch on the code host to the parent project's. It is never forced; see
  [Keeping your fork current](#keeping-your-fork-current).
- **Open pull request** pushes the chat's branch and opens a pull request
  (a merge request on GitLab) against the default branch (upstream's, as a
  draft, in a fork). The link is posted in the chat.

## Forks: contributing upstream

If you contribute to a project through your own fork (you push to
`you/project`, and pull requests go to `org/project`), the box handles the
fork layout for you:

- **Clone via my fork.** When you pick a repository you don't own, the phone
  asks the box whether your account has a fork of it. If it does, it offers to
  clone the fork instead. The box never creates a fork; if you don't have one,
  fork it on GitHub first.
- **`upstream` is set up for you.** Whenever a cloned or fetched repository
  is a fork on GitHub, the box adds an `upstream` remote for the parent. The
  remote is fetch-only: its push URL is a dummy, so nothing can be pushed to
  the parent. The checkout's base branch tracks `upstream`'s default branch,
  for example `master` tracks `upstream/master`.
- **Chats start from upstream.** New chat branches are cut from
  `upstream/<default>`, not your fork's possibly stale copy.
- **Pull latest** fetches `upstream` and fast-forwards the base branch from
  it.
- **Open pull request** pushes the chat's branch to your fork with a readable
  name, `ligus/<chat-title>-<chat-id-prefix>`, and opens a draft pull request
  against the parent's default branch. Later pushes from the same chat update
  the same branch and pull request, and they are never forced. A push whose
  remote points at the parent project is refused.
- **Sync my fork** keeps your fork's own default branch on the code host
  (`origin/<default>`) current with the parent's (`upstream/<default>`), like
  GitHub's Sync fork button. It only fast-forwards: if your fork's branch has
  commits the parent doesn't, nothing changes and it says the fork has
  diverged. It pushes only to your fork, and refuses if `origin` would push
  to the parent. Your checkout's own branches don't move (that's Pull
  latest). The box offers it to the phone next to Pull latest
  (`POST /v1/chats/:id/repo/sync-fork`); it's also on the desktop in
  **Settings → Repositories** (a fork checkout's menu) and in the CLI.

### Keeping your fork current

Sync my fork uses the box's connection to the code host (its `gh` login or a
token, see `ligus forge`). On the box:

```sh
ligus repos sync-fork pipelines              # fast-forward your fork's default branch
ligus repos sync-fork pipelines --dry-run    # say what it would do; push nothing
ligus repos sync-fork pipelines --every 1d   # on a schedule, run by ligus serve here
ligus repos sync-fork pipelines --every off  # no schedule
```

A schedule is every 12h, 1d, 7d and so on, up to 30 days. It is kept on the
box (`fork-sync.toml` in the data dir, never synced) and run by the
`ligus serve` on that data dir, which checks every 10 minutes
(`LIGUS_FORK_SYNC_TICK_SECS`); a new schedule runs at the next check. The
phone sets the same schedule through the box
(`PUT /v1/chats/:id/repo/sync-fork/schedule`), and
`GET /v1/chats/:id/repo/sync-fork` shows the last result.

If it reports that your fork has diverged, merge or rebase your fork's
branch by hand, push it, then sync again. If your fork is only ahead of the
parent, there is nothing to sync.

The phone shows a fork as "fork of org/project · PRs open upstream". On the
box, `ligus repos` lists each fork checkout and whether its `upstream` push is
disabled.

To set up an existing checkout by hand:

```sh
git remote add upstream https://github.com/org/project.git
git remote set-url --push upstream DISABLED-push-to-fork-only
git fetch upstream
git branch -u upstream/master master
```

## Branches: one per chat, per repo

Every chat has its own branch, `ligus/chat/<chat-id>`, in each repo it works
in. An agent's edits come back as a proposal, applied to that branch by the
desktop's **Implement**, or by one host a person asks with **Apply on
‹host›**; a box never applies on its own approval (see
[Apply on a host](serve-box.md#apply-on-a-host)). Because the
branch is per repo, moving a chat to another repo and back resumes where it
left off.

Pull requests are opened from that branch. Ligus never force-pushes. If the
remote branch has moved, the push is refused and the phone says so.

## Scratch repositories

**New scratch repo** on the phone has the box create an empty repository
(one empty commit on `main`) under its scratch root, `LIGUS_SCRATCH_DIR`
(default `<data dir>/scratch`; `ligus repo scratch --set-root` changes it),
and bind the chat to it. It is bound like any checkout of the box, in
`repo-bindings.toml`, so turns run on the chat's branch with proposals and
the sandbox as usual. A box is a Contributor, so it never adds scratch
repositories to the workspace.

- **Keep it as a repo** moves it into `LIGUS_REPOS_DIR`; its chats follow.
  **Publish to GitHub (private)** then creates a private repository with the
  box's connection and pushes its branches, only after the phone's
  confirmation naming the account and the name.
- The cleanup runs hourly (`LIGUS_SCRATCH_SWEEP_SECS`). After 14 days without
  activity (`ligus repo scratch --cleanup-days N`, `0` off) it removes an
  unkept one, after a notice in its chats two days before. It deletes only a
  folder this box created and recorded, directly under the scratch root, not
  a symlink, carrying the box's own marker in its git dir; its chats are left
  with no repository (not the workspace default), and their history stays.
- Limits: 16 per box and 8 per member (`ligus repo scratch --list` shows them).

## Limits and safety

- A repository is given as `owner/name` (on the chosen connection, by default
  github.com) or `https://<host>/owner/name` on a connected code host.
  Unconnected hosts, credentials in URLs, other schemes, paths and queries are
  refused.
- A clone stops after `LIGUS_REPOS_CLONE_TIMEOUT_SECS` (default 900) or once
  it passes `LIGUS_REPOS_MAX_CLONE_MB` (default 2048), and leaves nothing
  behind. Two clones can run at a time.
- Changing repos needs the phone's pairing, a box that can write, and at
  least the Contributor role in the workspace; cloning, switching a chat's
  repository, renaming, rescanning and confirming also need the box owner's
  certified phone (or the operator on loopback).
- The phone never sees paths on the box, only checkout names.

The API is documented in `docs/ios-app.md` in the Ligus repository.
