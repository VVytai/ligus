# The Linux agent sandbox

Every process Ligus starts for an agent turn on Linux (a CLI agent, a stdio
MCP server, `run_command`, a pre-flight test) runs in one of three sandbox
tiers. Ligus picks the strongest one the host supports when it starts, logs
the choice, shows it in **Settings → Permissions** when it isn't the
strongest, and `ligus doctor` prints it:

```console
$ ligus doctor
agent sandbox: landlock
  Landlock (ABI 8) + seccomp, without namespaces, because bubblewrap can't create a user namespace: AppArmor restricts unprivileged user namespaces on this host (kernel.apparmor_restrict_unprivileged_userns=1) and there is no AppArmor profile for /usr/bin/bwrap (Ubuntu 24.04 ships none)
  - …
warn  AppArmor        AppArmor restricts user namespaces and no profile lets /usr/bin/bwrap create them, so bubblewrap can't run
…
```

| Tier | Needs | Agent turns |
|---|---|---|
| **bwrap** (strongest) | `bwrap` and unprivileged user namespaces | run |
| **landlock** | Linux 6.7+ with Landlock (ABI 4+) and seccomp | run, with the limits below |
| **unconfined** | nothing | refused at every tier, read-only included, along with `run_command`, pre-flight tests and stdio MCP servers; HTTP models answer without local tools |

In a Kubernetes Pod Security `restricted` pod (`RuntimeDefault` seccomp, no
capabilities) bubblewrap can't create its namespaces, so **Landlock is the only
tier there**; the Helm chart sets `LIGUS_SANDBOX=landlock` and
`LIGUS_REQUIRE_SANDBOX=1` (serve and workers exit instead of starting
unconfined) and checks the node with `ligus doctor --require-confined
--expect-tier landlock --turn-test`, which runs one real turn against a stub
model and exits non-zero if it isn't confined. See
[Kubernetes](../deploy/kubernetes.md#supported-nodes-the-agent-sandbox).

`LIGUS_SANDBOX=landlock` skips bubblewrap (to try the Landlock tier on a
host that has both), `LIGUS_SANDBOX=bwrap` refuses the Landlock fallback,
and `LIGUS_SANDBOX=off` runs unconfined.

## What each tier enforces

Both confined tiers enforce the same plan: the same denied reads, the same
writable paths, the same egress allow-list. They differ in how.

| | bwrap | landlock |
|---|---|---|
| Home | an empty tmpfs over your home; the [read-only allow-list](../../ligus/concepts/security.md#home-allow-list) and read-only grants are bound back in (shallowest first), then the worktree and the writable paths | no rule covers the home; the allow-list, the worktree, the turn's dirs and grants get rules of their own, carved around the denied paths below |
| Reads denied | Ligus's data dir (keys, `settings.json`, the database, `serve.token`), a `--token-file`, `~/.ssh`, `~/.gnupg`, `~/.aws`, `~/.config/gcloud`, `~/.kube`, `~/.netrc`, `~/.git-credentials`, the keyring, `$XDG_RUNTIME_DIR` (session bus), hidden behind tmpfs mounts made after every bind, so a granted parent dir can't bring them back | the same, by Landlock rules: no rule covers a denied path, and the directories above one can be entered but not listed. Also the real CLI config dirs (`~/.claude`, `~/.claude.json`, `~/.codex`, …) when the CLI runs with its per-turn home, which holds the copies it needs |
| Writes | the worktree (minus `.git` and the protected paths), the turn's scratch dir and per-turn home, read-write grants, bind-mounted on a read-only `/`, and Landlock again | the same paths, by Landlock rules. The worktree's top-level directory itself has no write rule (any right on it would reach `.git`): existing top-level files and every subdirectory are writable, but nothing can be created, deleted or renamed directly at the top level |
| Network | a fresh network namespace; the only way out is the egress proxy, through a socket | Landlock TCP rules: connect only to the turn's egress proxy port, the Ligus MCP listener and allow-listed loopback ports; no TCP bind. seccomp refuses every other socket: UDP (so no DNS of its own, names resolve at the proxy), raw, packet, SCTP and MPTCP sockets, `listen`, TCP Fast Open |
| Unix sockets | `socket(AF_UNIX)` refused; known host sockets also masked | `socket(AF_UNIX)` refused; on Landlock ABI 6+ abstract sockets outside the sandbox are out of reach too |
| Processes | own PID, IPC and UTS namespaces | no namespaces; Landlock refuses `ptrace`-class access to processes outside the sandbox (their `/proc/<pid>/environ`, `mem`, `fd`); on ABI 6+ no signals to them |
| seccomp | `ptrace`, `process_vm_*`, `mount`, `bpf`, `perf_event_open`, `keyctl`, kernel modules, `kexec`, `setns`, new user namespaces, the x32 ABI; `io_uring` and `clone3` unavailable | the same, plus every namespace flag on `unshare`/`clone` |
| Also | `no_new_privs`, a new session, the env allow-list, dies with Ligus | the same |

## What the landlock tier leaves open

- **TCP is matched by port, not address.** Landlock's network rules name
  ports only. An agent can open a TCP connection to *any* host on the
  egress proxy's port (or the Ligus MCP listener's, or an allow-listed
  loopback port such as Ollama's 11434), so a prompt-injected agent could
  reach a server that listens on that port number. Under bubblewrap the
  network namespace has no route out at all.
- **Other processes are visible.** No PID namespace: `ps` shows the host's
  processes and their command lines. Their environment, memory and open
  files stay out of reach (Landlock's ptrace rules).
- **Signals** to your other processes (as your user) are possible on
  kernels before 6.12 (Landlock ABI below 6).
- **No terminals.** `/dev/pts` belongs to your real sessions, so the agent
  gets none (bubblewrap gives it a private one).
- **No local servers.** Without a network namespace nothing can contain a
  listener, so a CLI that runs its own helper server (agy's language
  server) fails here, even with its agent's
  [local-servers switch](../../ligus/concepts/security.md#local-servers) on.
  Under bubblewrap each turn has its own loopback, where it works.
- **The worktree's top level is fixed** (see Writes above). This is the
  limit agents notice most: a build or install that creates a new top-level
  directory (`cargo build` without `target/`, `npm install` without
  `node_modules/`) or a new top-level file fails with `Permission denied`.
  Create those directories before the turn, or add the AppArmor
  profile below to get the bubblewrap tier.
- **The Ligus MCP server listens on a loopback TCP port** for the turn
  (there's no namespace to hide a forwarder in). Every connection must
  still present the turn's credential.
- **`LIGUS_SANDBOX_UNIX_SOCKETS=allow`** lifts the unix-socket filter; below
  Landlock ABI 9 nothing then limits which socket paths an agent connects
  to (no masks without mounts), so leave it off in this tier.

## Running your own agents without the sandbox {#unsandboxed}

A host's person can turn the sandbox off for their own agents' turns
(`ligus sandbox off`; see
[Running your own agents without the sandbox](../../ligus/concepts/security.md#unsandboxed)).
What stays confined depends on the tier:

- **bwrap**: the turn runs in bubblewrap with the whole file system
  read-write and the host's network, and an empty tmpfs over Ligus's data
  dir, the other turns' scratch dirs and `$XDG_RUNTIME_DIR` (the session bus
  and the Secret Service), plus its own PID and IPC namespaces: Ligus's keys
  and database stay out of reach.
- **landlock** and **unconfined**: nothing. Landlock rules can only allow,
  so "everything except the data dir" can't be expressed safely. The switch
  is then refused while any workspace on the host has another member.

So a box meant to run agents unsandboxed in a shared workspace needs the
bwrap tier (on Ubuntu 24.04, the profile below).

## AppArmor profile {#apparmor-profile}

Ubuntu 23.10 and later set `kernel.apparmor_restrict_unprivileged_userns=1`,
and Ubuntu 24.04 ships no AppArmor profile for `bwrap` (later releases ship
`bwrap-userns-restrict`), so bubblewrap fails with `setting up uid map:
Permission denied` and Ligus uses the landlock tier. The bubblewrap tier
gives each turn its own private network namespace, so **May run local
servers** works safely (agents such as agy that need a `127.0.0.1` helper
server); the landlock tier keeps refusing local servers.

When bubblewrap fails, Ligus reads the sysctl, bwrap's error and the
profiles in `/etc/apparmor.d` (nothing else, and it changes nothing), and
`ligus doctor --sandbox` prints the fix for this host as the
`sandbox.apparmor` check (in `--json`, its `fix` is one line). The desktop's
**Settings → Set up** shows the same fix under **Sandbox → Show fix**. It is
Ubuntu's documented form for one program that needs user namespaces: a
profile attached to the bwrap binary alone (by its real path, symlinks
resolved) that grants `userns` and nothing else. For `/usr/bin/bwrap`:

```console
$ sudo tee /etc/apparmor.d/bwrap >/dev/null <<'EOF'
abi <abi/4.0>,
include <tunables/global>

profile bwrap /usr/bin/bwrap flags=(unconfined) {
  userns,

  # Site-specific additions and overrides. See local/README for details.
  include if exists <local/bwrap>
}
EOF
$ sudo apparmor_parser -r /etc/apparmor.d/bwrap
$ systemctl --user restart ligus-serve   # or restart the desktop / worker
$ ligus doctor --sandbox
agent sandbox: bwrap
```

If a profile that grants bwrap `userns` is already in `/etc/apparmor.d` but
bubblewrap still fails, it isn't loaded: the fix is then only `sudo
apparmor_parser -r` on that file. To remove the profile:

```console
$ sudo apparmor_parser -R /etc/apparmor.d/bwrap
$ sudo rm /etc/apparmor.d/bwrap
```

Trade-offs:

- **It applies to every user of that `bwrap`** on the host (Flatpak,
  thumbnailers, other sandboxes), not only Ligus: they can create user
  namespaces through bwrap again, as on a distro without the restriction.
  No other program gains anything. Inside Ligus's sandbox, seccomp still
  refuses agents any new user namespace.
- **Don't install it next to another bwrap profile** (one Ubuntu ships, or
  one you wrote): check `sudo aa-status | grep bwrap` first. Ligus looks for
  one in `/etc/apparmor.d` before it suggests writing a new one.
- It needs AppArmor 4.0 or later (`apparmor_parser --version`).
- Ligus never installs it, never runs `sudo` and never asks for root.

**A stricter profile.** The repository's
[`deploy/linux/apparmor/ligus-bwrap`](https://github.com/langstroth-ai/ligus/blob/main/deploy/linux/apparmor/ligus-bwrap),
modelled on Ubuntu's `bwrap-userns-restrict`, also moves everything bwrap
runs into a stacked profile without capabilities, so processes bwrap starts
(for any program, not only Ligus) can't use capabilities even inside their
own namespace. Install it instead of the profile above, not next to it:

```console
$ sudo install -m 0644 deploy/linux/apparmor/ligus-bwrap /etc/apparmor.d/ligus-bwrap
$ sudo apparmor_parser -r /etc/apparmor.d/ligus-bwrap
```

Alternatives: setting `kernel.apparmor_restrict_unprivileged_userns=0`
lifts the restriction for every program on the host (a much wider change,
not recommended), and the [container image](../deploy/kubernetes.md) ships
`bwrap` for hosts where Ligus runs in a container.

## Setuid bubblewrap and `NoNewPrivileges` {#setuid-bwrap}

The shipped systemd unit (`deploy/ligus-serve/ligus-serve.service`) sets
`NoNewPrivileges=yes`. Most distros ship a plain `bwrap` that uses
unprivileged user namespaces, and that works under it. Where unprivileged
user namespaces are off, a distro ships `bwrap` **setuid root** instead, and
under `NoNewPrivileges=yes` it can't gain root: the bubblewrap tier is lost
(Ligus falls back to the Landlock tier, or refuses every turn without
Landlock ABI 4).

`ligus-local start --systemd` checks this: when `bwrap` is setuid and
`unshare -U true` fails, it writes `NoNewPrivileges=no`, with the reason as a
comment in the unit, and reports a `systemd.nnp` warning. Agent processes
still run with `no_new_privs` (bubblewrap and Ligus's sandbox helper set it
for every child); only the `ligus` process itself loses the flag. To keep
`NoNewPrivileges=yes`, turn on unprivileged user namespaces (or install a
non-setuid `bwrap`) and start again. `ligus-local unit --role serve
--data-dir DIR` prints the unit it would install. If you install the unit by
hand on such a host, make the same choice yourself.

## Checking a host

- `ligus doctor` prints the tier, why, and what it leaves open.
- The desktop log and `ligus serve`'s log (journald under systemd) carry
  the same lines at startup, target `sandbox`.
- The sandbox tests run under whichever tier the host has, and print
  `SKIPPED <test>: …` when there is none; set `LIGUS_REQUIRE_SANDBOX=1` in
  CI to make a missing sandbox a failure.
