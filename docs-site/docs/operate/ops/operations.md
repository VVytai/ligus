# Operations

Running Ligus day to day: health checks, logs, backups and restores, and
upgrades. For problems by symptom, see [Troubleshooting](../../ligus/help/troubleshooting.md).

## What to monitor

| Component | Check | Healthy |
|---|---|---|
| Relay | `curl -fsS https://relay.example.com/v1/health` | `ok` (200). `503` = the relay runs but its store doesn't answer |
| Relay | `GET /metrics` (bearer `LANGSTROTH_RELAY_METRICS_TOKEN` if set) | `hive_relay_requests_total`, `hive_relay_requests_by_class`, `hive_relay_requests_in_flight` |
| Relay tunnel | `curl -s https://relay.example.com/v1/tunnel/info` | `{"versions":[1],…}`; 404 = tunnel off |
| `ligus serve` | `curl -s http://<listen>/v1/health` | `{"ok":true,"version":"0.5.0"}`; with the bearer token also `identity.mode` (`owner`, `member`; `pending` or `revoked` means it can't write) |
| `ligus serve` relay link | `ligus remote status` (server's env) | `serve: connected for …` |
| `ligus serve` sync | the dashboard's built-in Ligus section (relay and push status, turns) | |
| `ligus worker` | with `--health-listen ADDR` (or `LIGUS_WORKER_HEALTH_LISTEN`): `curl -s http://ADDR/v1/ready`; otherwise its host shows **online** in `ligus hosts`, `ligus queue` or the desktop's **Workers & hosts** | `/v1/health` and `/v1/ready` answer 200 |
| Desktop | the sync item in the status bar | **Live**, with the lock (encrypted) |

A host counts as online while it beats on the relay's presence channel
(about every 30 s; offline after about 90 s without a beat). `ligus queue`
shows unanswered mentions and whether each agent's host is online.

For a home box, a cron job is enough:

```sh
*/5 * * * * curl -fsS -m 10 http://127.0.0.1:8787/v1/health >/dev/null || echo "ligus serve down" | mail -s ligus you@example.com
```

## Logs

| Component | Where | Level |
|---|---|---|
| Desktop | daily file `ligus.log.<date>` in the OS log dir for `ai.ligus.desktop` (macOS `~/Library/Logs/ai.ligus.desktop/`), also stderr. **Settings → Diagnostics** links to it | `LIGUS_LOG` (default `info`; `tracing` filter syntax) |
| `ligus serve`, `ligus worker` | stdout/stderr; with the shipped unit, `journalctl --user -u ligus-serve` | fixed |
| `ligus serve` push decisions | stdout, `push:` lines (one per notification and phone: sent, skipped and why, relay's answer) | fixed |
| Relay push results | stderr, `tunnel push` lines (`result`, and for APNs `env`, `topic`, `status`, `reason`, `apns_id`; never the device token) | info |
| Relay | stdout/stderr | fixed |

Ligus logs ids, kinds and reasons, not message content. Each device also
keeps a local **guard log** (the `guard_signals` table in `ligus.db`, newest
20,000 entries, never synced): ingest rejections, tool role-gate decisions,
MCP tools offered and dropped, redactions, lockdowns, worktree clean-ups,
throttles. Read it with any SQLite client:

```sh
sqlite3 "$LIGUS_DATA_DIR/ligus.db" "SELECT * FROM guard_signals ORDER BY rowid DESC LIMIT 20;"
```

## Backups and restore

Every device keeps its own full copy of the workspaces it belongs to, so a
workspace survives as long as one device does. Back up each device's **data
dir** anyway: it holds that device's identity, which can't be recreated, and
any events it hadn't synced yet.

### What's in a data dir

| File | Desktop | CLI (`serve`/`worker`) | Contains |
|---|---|---|---|
| `ligus.db` (+ `-wal`, `-shm`) | yes | yes | all events (SQLite, WAL mode) |
| `identity.json` | yes | yes | public identity |
| `secrets/` (`ligus.keychain-db` on macOS), `credentials/` (systemd-creds), or `keys/` (file fallback) | yes | yes | **private key seeds**, workspace keys, API keys and tokens (see [Key storage](../../ligus/concepts/identity.md#key-storage)) |
| `settings.json` | yes | | settings; secrets only as `{"set": true}` |
| `workspaces.json` | yes | yes | the workspace connections: relay URL and room (their keys and tokens are in the secret store). The CLI reads it from 0.5; the desktop keeps a copy of its list here |
| `config.toml` | | yes | relay URL and room from before 0.5, imported into `workspaces.json` once and kept for a downgrade |
| `serve.token`, `serve-state.json` | | serve | direct-path token, read marks |
| `tunnel/` | | serve | host keys, paired phones, relay settings |
| `repo-bindings.toml`, `repos/` | | serve/worker | per-chat checkouts (the workspace's checkout is in `ligus.db` from 0.5) |
| `dashboard.toml` | | serve | dashboard config |
| `host.toml` | yes | yes | what this host lists and runs: `list_tools`, `run_others_agents`, local model servers, and the secret names each workspace may use ([What a host offers](../../ligus/reference/cli.md#what-a-host-offers)). Never synced |
| `model-gateways.json` | | serve/worker | the model gateways `ligus gateway add` listed ([Model gateways](../deploy/model-gateways.md#outside-kubernetes)). No key: only the paths of credential files |
| `attachments/` | yes | yes | composer files, verified copies of shared files (`verified/`, private), agents' offered files waiting for approval (`staged/`) |

Since 0.5, `ligus.db` also holds two lists that used to live elsewhere: the
scratch repositories this device created (`scratch_repos`) and the folder
bound to each workspace on this device (`workspace_folders`). The first 0.5
start copies them in once, after a backup of the database next to it
(`ligus.db.bak-local-v2-…`), and leaves the old copies as they were, so a 0.4
build still finds them. `ligus doctor` lists the backups, and warns if the
old scratch list couldn't be read (it is kept as it was, never overwritten).

Backups contain keys: encrypt them and keep them private.

### Take a backup

The safest backup is of a stopped process. For a running one, copy the
database with SQLite's online backup, then the rest:

```sh
D=$HOME/.ligus-serve                      # or the desktop's app data dir
B=/backups/ligus-$(date +%F)
install -d -m 700 "$B"
sqlite3 "$D/ligus.db" ".backup '$B/ligus.db'"
rsync -a --exclude 'ligus.db*' --exclude 'repos/' "$D/" "$B/"
tar -C "$B" -czf "$B.tgz" . && rm -rf "$B"
```

Don't copy `ligus.db` alone with `cp` while the process runs: the WAL file
may hold the newest events.

Also back up your repositories the usual way (push them). Worktrees under
`<repo>/.ligus/worktrees` are disposable; unapplied agent work is in the
proposals.

### Restore

1. Stop the process (or quit the app).
2. Move the current data dir aside; unpack the backup in its place with mode
   `0700`.
3. Start it. It pushes anything it has that the relay lacks and pulls what
   happened since the backup.

!!! danger "Restore onto one machine only"
    A data dir is one device. Restoring the same backup onto two machines
    gives two writers the same device key, which the sync model can't
    reconcile cleanly. To move a device, stop the old one first. To add a
    machine, link a new device (or admit a new box) instead.

### Lost a device without a backup

Revoke it (your own device: **Settings → Profile → My devices**; a box: an
Admin removes its member in **People**) and set up a new one: a desktop by
joining the workspace again; a serve or worker box from a fresh data dir,
admitted again ([Admitting a box](admitting-a-box.md)). History comes back
from the relay or peers, as far back as the relay's retention reaches.

### The relay

See [Self-hosting a relay: backups](../networking/self-host.md#backups).
A relay backup is a convenience, not your only copy.

## Upgrades

| Component | Upgrade | Check |
|---|---|---|
| Desktop | updates itself (or `brew upgrade --cask --greedy ligus-app`) | **Settings → Updates & data** shows the version |
| CLI | `brew upgrade ligus`, then restart services | `ligus --version` |
| A `ligus serve` or `ligus worker` box | `deploy/local/ligus-local upgrade --role serve --data-dir DIR` upgrades the CLI the way it was installed, restarts the box the way it runs and runs `verify` ([Personal fleet](../deploy/personal-fleet.md#operating-it)) | the box's row in **People** > **Workers & hosts** no longer shows "… available" |
| Relay | replace binary/image, restart | `/v1/health` → `ok` |

Devices on different releases sync with each other; the wire protocol is
kept compatible. One exception: a build before 0.5 opens a
[rules 4](../security/threat-model.md#rules-4) workspace read-only until it
is updated. `ligus workspace rules` lists the devices that would be.

## Housekeeping Ligus does itself

- **Hygiene sweep**, 3 minutes after launch and every 6 hours: removes
  leftover turn worktrees (saving unfinished edits under
  `.ligus/stopped-turns/`), checkouts of deleted or archived chats (their
  `ligus/chat/…` branches are kept), and marks proposals whose diff no longer
  applies as stale. **Settings → Guards → Sweep now** runs it at once. See
  [Hygiene](../../ligus/features/guards.md#hygiene).
- **Foreign-workspace purge**: a worker removes events of other workspaces
  that older clients pushed into its room, after a `ligus.db.bak-foreign-purge-<time>`
  backup next to the database.
- **Plan-window throttles** pause scheduled runs, then workflow stages and
  hand-offs, near a subscription's usage limit. See
  [Plan windows](../../ligus/features/guards.md#plan-windows-staggered-throttles).
