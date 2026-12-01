# Linux sandbox on a Mac

On a Mac, Ligus can run an agent's turns in a **Linux sandbox**: each turn
boots its own small Linux virtual machine (on Apple's Virtualization
framework), runs the agent there under the same sandbox a Linux host uses,
and throws the machine away when the turn ends.

- **agy needs it.** The Antigravity CLI runs a helper server on
  `127.0.0.1`, and the Mac sandbox can't keep a listener loopback-only (see
  [Local servers](../../ligus/concepts/security.md#local-servers)). In the
  Linux sandbox the server listens on the turn's own loopback, inside a
  machine with no network device, so nothing else can reach it. On a Mac,
  agy runs in the Linux sandbox whenever it's on, and is refused with a
  "turn it on" message while it's off. It never falls back to the Mac
  sandbox.
- **Other agents can opt in**, one agent at a time, on this Mac only:
  stronger isolation (a VM boundary; no keychain, macOS services or other
  apps' files to reach) and local dev servers that work (`npm run dev` and
  testing against it).
- **The Mac sandbox stays the default** for everything else, and for
  `run_command`, pre-flight tests and stdio MCP servers, which keep their own
  sandbox.

It needs **macOS 13 or later on Apple silicon**. Intel Macs keep the Mac
sandbox only (agy stays refused there). Nothing runs between turns: no VM, no
memory, no CPU.

## Turn it on

In the desktop app: **Settings → Sandbox → Linux sandbox → Run agents in a
Linux sandbox on this Mac**. One sheet says what it does and how much it
downloads (about 240 MB: the guest image, about 140 MB, and agy's Linux
build, about 95 MB), shows the progress, checks the image's signature and
boots it once. It then reads **Ready · starts in 0.2 s**. **Details** holds
the memory and CPUs each turn gets and **Turn off and remove its files**.

When agy is placed on this Mac and the Linux sandbox isn't ready, **Set up
Ligus** shows one line, **Linux sandbox: agy needs the Linux sandbox on this
Mac**, with **Turn on**.

From a terminal (also for `ligus serve` and a worker on a Mac, with their
data dir):

```sh
ligus sandbox vm enable          # download, verify, install agy's Linux build, boot once
ligus sandbox vm signin agy      # agy's one-time sign-in (a person)
ligus sandbox vm status
```

Every command has full `--help`; see the
[CLI reference](../../ligus/reference/cli.md#sandbox-vm).

## agy's sign-in

agy on a Mac keeps its Google sign-in in the macOS keychain, which the Linux
sandbox never reaches. So agy signs in once inside it: **Sign in to agy**
(the desktop's sheet) or `ligus sandbox vm signin agy` runs agy in the
sandbox with egress only to its model and Google's sign-in hosts. agy prints
a sign-in link: open it, sign in, and paste the code back. The desktop only
ever offers a link to `accounts.google.com` from that output.

The sign-in is kept in `<data dir>/vm/state/` on this Mac: copied into each
agy turn's home before the turn and back after it. Only agy's turns in the
Linux sandbox get it; it's never in the workspace and never in the Mac
sandbox. `ligus sandbox vm signin agy --forget` removes it.

## Other agents

**Settings → Sandbox**, pick the agent, then **On this Mac, runs in** (shown
once the Linux sandbox is on):

| Choice | Means |
|---|---|
| The Mac sandbox | the default |
| The Linux sandbox | the Linux sandbox; when it can't start, the turn runs in the Mac sandbox and the chat gets one line saying so |
| Only the Linux sandbox | refused when the Linux sandbox can't start |

Or `ligus sandbox vm run-in AGENT mac|linux|linux-only`. This is a setting of
this Mac, not of the workspace.

The agent's CLI must have a Linux arm64 build in the sandbox:
`ligus sandbox vm tools CLI --from FILE` adds one (`claude`, `codex`,
`copilot`, `pi`, `aider`, `hermes`), checking that it's an aarch64 Linux
executable. Claude Code, Codex and Copilot sign in with the same files they
use on the Mac (copied into the turn's home as in the Mac sandbox).

## How a turn runs

```text
Mac                                         Linux VM (one per turn)
───                                         ───────────────────────
the turn's plan (unchanged)                 init: mounts the shares at the Mac's paths
egress proxy, Ligus MCP socket              bubblewrap + Landlock + seccomp (the Linux tier)
ligus-vmm ── virtiofs: the turn's folders ──>   the agent's CLI, as uid 1000
          ── vsock 7000: stdio, signals, exit code
          ── vsock 7001: → the egress proxy
          ── vsock 7002: → the Ligus MCP socket
          (no network device)
```

- **ligus-vmm** is a small helper signed with the
  `com.apple.security.virtualization` entitlement, next to Ligus or in the
  verified image. Ligus starts one per turn; stopping the turn stops it and
  the VM with it.
- **Files**: each path the turn may use is its own share, at the **same
  path** in the VM, so paths in prompts, diffs and tool output match the
  Mac's. The worktree is read-write when the turn may write it, else
  read-only. A turn that may write runs in a chat worktree, which Ligus cuts
  for every writing turn in a repository; one that would write a main
  checkout is refused. Its `.git` and protected folders are separate read-only shares
  on top, enforced by the Mac. A chat worktree's main repository git
  folder is shared read-only, so `git status` and `git diff` work and
  nothing in it can change (Ligus applies commits on the Mac). The turn's
  scratch folder and home, its other writable paths and the signed
  read-only grants are shared too. Nothing else of the Mac exists in the VM:
  not your home, not the keychain, not Ligus's data, not this Mac's tools.
- **Network**: the VM has no network device. The agent reaches its model and
  allowed hosts only through the turn's egress proxy on the Mac (the same
  allow-list, refusals recorded the same way); names resolve at the proxy.
- **Inside the VM** the agent runs under the same bubblewrap, Landlock and
  seccomp sandbox as on a [Linux host](linux-sandbox.md), with its own
  network namespace: a server it starts listens on that namespace's loopback.
- **Resources**: 2 CPUs and 2 GB of memory per turn by default (Details, or
  `ligus sandbox vm enable --cpus N --memory-mib N`), returned to macOS when
  the turn ends. At most 2 turn VMs run at once (`--max-concurrent`); more
  wait for one to finish. A turn starts in about 0.2 seconds.

## The guest image

The image is downloaded when you turn the sandbox on, never bundled in the
app, and pinned to your Ligus version:

| File | What |
|---|---|
| `vmlinux` | a Linux LTS kernel built from a fixed, minimal configuration: no modules, no network drivers |
| `initrd.img` | the first program the VM runs (`ligus-vm-init`) |
| `rootfs.erofs` | a read-only Debian root with bubblewrap, git, curl, a minimal Python, ripgrep and the usual command-line tools |
| `runtime/ligus` | the release's own Linux `ligus` (`aarch64-unknown-linux-musl`), shared read-only |
| `vmm/ligus-vmm` | the release's own `ligus-vmm`, used when Ligus doesn't carry one next to it (the CLI from `install.sh` or Homebrew) |

The manifest (`ligus-vm-image-aarch64.json`) lists each file's SHA-256 and
size and is signed by Ligus's release key. Ligus accepts an image only when
the signature verifies, the manifest is for this Ligus version (no rollback
to an older image), it names exactly those five files, and every file
matches as it downloads. A file that changes after install is caught before
the next turn by its size and modification time, and hash by hash by
`ligus sandbox vm doctor`; a turn is then refused, never run on an
unverified image. `ligus sandbox vm update` fetches
it again.

The image is built reproducibly from `vm/image/` in the Ligus repository
(a pinned kernel version and configuration, a pinned Debian snapshot, a
pinned build container, fixed timestamps), on Linux, with nothing arm64
executed during the build:

```sh
VMM=ligus-vmm vm/image/build-in-docker.sh OUT ligus-vm-init ligus-aarch64-unknown-linux-musl
vm/image/sign.sh OUT signing-key.pem
ligus sandbox vm enable --from OUT     # still verified
```

`LIGUS_VM_IMAGE_URL` points `enable` and `update` at a mirror; the signature
check is the same.

## Compared with the Mac sandbox

| | Mac sandbox (Seatbelt) | Linux sandbox |
|---|---|---|
| A listener the agent opens | can't be kept loopback-only, so refused | on the turn's own loopback, in a VM with no network device |
| Egress | the profile allows only the proxy's port | no network device; only the proxy, over vsock |
| Keychain, Mach services, Apple Events, pasteboard | a deny-list, with keychain exceptions for some CLIs | none exist in the VM |
| Files outside the turn's paths | the profile's rules | not in the VM at all |
| Read-only paths | the profile's rules | read-only shares enforced by the Mac, then bubblewrap |
| Code that escapes the inner sandbox | runs as you on the Mac | is root in a throwaway VM that holds only this turn's folders |

What to know:

- **The worktree share is a whole folder.** Its `.git` and protected
  folders are read-only twice inside the VM, but code that became root
  inside the VM could unmount the read-only share on top and write through
  the worktree's share. So after every turn that may write, the Mac puts
  back anything git, Ligus or your own tools would run or obey from the
  worktree: the chat worktree's `.git` file, the protected files at the
  top (`ligus.config.toml`, `.envrc`) and every file in the protected
  folders (`.claude`, `.vscode`, `.ligus`, …). A file that appears there is
  removed, and nothing is written through a symlink. It runs when the turn
  ends and once more a few seconds later.
- **While a turn runs**, that same code could point the worktree's `.git`
  file at a git folder it made. Git commands Ligus runs on the Mac in that
  worktree during the turn (to show a proposed diff) would then read it,
  and git can be told to run a filter program. This needs a way out of the
  inner sandbox and root in the VM first.
- **The VM boundary is Apple's.** A flaw in the Virtualization framework
  would be a new way out. `ligus-vmm` runs as you with only the
  virtualization entitlement, listens on three fixed vsock ports and never
  opens a path the guest names.
- **The guest image needs updates** like any system: each Ligus release
  ships a rebuilt one.

## Troubleshooting

| You see | Do |
|---|---|
| "agy needs the Linux sandbox on this Mac: turn it on…" | Turn it on (above) |
| "agy has no Linux build in the Linux sandbox yet" | `ligus sandbox vm tools agy` |
| agy says it isn't signed in | `ligus sandbox vm signin agy` |
| "the image's … changed since it was verified" | `ligus sandbox vm update` |
| "the VM didn't come up" | `ligus sandbox vm doctor`; each VM's console is in `<data dir>/vm/logs/console-*.log` (the newest eight are kept) |
| "the Linux sandbox runs agents that edit files in a chat worktree" | the chat worktree couldn't be made; check the repository and retry |
| "this Mac can't run virtual machines" | this Mac is itself a virtual machine (macOS doesn't nest them) |
| "the VM didn't start: … entitlement …" | `ligus-vmm` isn't signed with the virtualization entitlement: reinstall Ligus |

`ligus sandbox vm doctor` checks everything: this Mac, the image's signature
and every hash, agy's Linux build, and a boot plus a sandboxed command that
writes the shared folder and listens on the turn's own loopback.

Files: `<data dir>/vm/` holds `settings.json` (on or off, each agent's
"runs in", CPU and memory), `image/`, `tools/` (the Linux builds),
`state/` (the VM-only sign-ins), `logs/`, `run/` (each turn's launch file,
for a moment), `status.json` (the last boot time or failure) and `slots/`
(the concurrency limit).

agy's VM-only state keeps its sign-in between turns; what would steer later
turns (its instructions, hooks, MCP servers, plugins, skills and workflows)
is never copied back from a turn.
