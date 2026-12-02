# Settings reference

Where Ligus keeps its settings and every key in each place. For what each Settings tab does in the app, see
[Settings](../features/settings.md).

| Store | Scope | Synced? | Edited by |
|---|---|---|---|
| `settings.json` in the desktop's app data dir | this desktop | no | the Settings window |
| `ligus.config.toml` (workspace root, then app data dir) | this device | no | you, and the app when you add runtimes or MCP servers |
| `workspaces.json` in a CLI or `lt` data dir | one `ligus` or `lt` device | no | `ligus enroll`, `ligus join` |
| `host.toml` in a data dir | this device as a host | no | you, Settings → Models & runtimes, `ligus secrets` |
| Environment variables | one process | no | you; see [Environment variables](../../operate/reference/env-vars.md) |
| The workspace config log | the workspace | **yes**, E2EE | Admins and members, through the app and CLI |
| `<repo>/.ligus/runtimes.json`, `mcp-servers.json` | one workspace folder on this device | no | the app |
| The window's own storage | this desktop | no | the app (see [Window preferences](#window-preferences)) |

## Desktop `settings.json`

Created on first launch, seeded from `LIGUS_RELAY_URL` (or
`[transport.relay].endpoint`), `LIGUS_RELAY_ACCESS_TOKEN`, `LIGUS_WORKSPACE`,
`LIGUS_WORKSPACE_KEY`, `LIGUS_RELAY_ISSUER_KEY` and `ANTHROPIC_API_KEY`.
After that the file wins over the environment. If it can't be parsed, the app
runs on the environment seed and doesn't overwrite the file.

Secrets (workspace keys, relay tokens, API keys, MCP tokens) don't stay in
the file: they go to the OS secret store, and `settings.json` holds
`{"set": true}` in their place (see
[Key storage](../concepts/identity.md#key-storage)). The file is still
written owner-only; keep the data dir private.

| Key | Default | Meaning |
|---|---|---|
| `relay_url` | none | relay base URL |
| `relay_access_token` | none | bearer token for a gated relay |
| `sync_room` | `default` | relay room of the default workspace |
| `workspace_passphrase` | none | E2EE passphrase (the workspace key) |
| `relay_issuer_key` | none | relay issuer seed for minting agent tokens; local only |
| `api_key` | none | legacy single Anthropic/OpenAI key |
| `claude_permission_mode` | `default` | `default`, `acceptEdits`, `runCommands`, `bypassPermissions` for Claude Code (**Settings → Permissions**) |
| `claude_code_model` | empty | `--model` for Claude Code |
| `chat_models` | `{}` | the model picked per chat on this device, per runtime (chat id → runtime id → model); applies only to the chat's untagged turns this device runs. See [Pick a model](../getting-started/configuring-a-runtime.md#pick-a-model) |
| `share_typing` | `true` | tell people in a chat when you're typing (**Settings → Profile**) |
| `primary_open_to_members` | `false` | let other members use this device's primary runtime (`@ligus`) in shared chats |
| `summarize_prompt`, `compact_prompt` | none | custom `/summarize` and `/compact` instructions |
| `utility_runtime_id` | none | runtime for quick tasks such as chat titles |
| `builtin_tools` | `true` | offer built-in file tools to HTTP runtimes |
| `builtin_write_in_place` | `false` | allow edits when no isolated worktree is available |
| `builtin_run_command` | `false` | offer `run_command` |
| `retrieval_embed_url`, `retrieval_embed_model`, `retrieval_rerank_url`, `retrieval_rerank_model` | empty (off) | vault retrieval |
| `retrieval_top_k` | `5` (max 20) | passages per turn |
| `retrieval_candidates` | `20` (max 100) | candidates sent to the reranker |
| `flow` | see below | **Settings → Review** and **Settings → Experimental** |
| `default_model` | none | falls back to `LIGUS_ANTHROPIC_MODEL`, then `claude-sonnet-4-6` |
| `default_runtime_id` | none | overrides `[app].default_runtime` |
| `local_workspace_id` | none | id of "My workspace" |
| `joined_rooms` | `[]` | |
| `git_email` | none | commit attribution |
| `p2p_secret` | generated | direct peer-to-peer (iroh) secret |
| `ka_secret` | generated | X25519 seed for receiving rotated workspace keys |
| `contact` | none | This device's contact (relay v0.3): `cid`, `write_key` (in the secret store), where it is published, drop seqs handled |
| `archived_dms` | `[]` | Rooms of DMs archived because both people opened one at once |
| `identity_links` | none | [Linked accounts](../features/linked-identities.md) on this device: `checkForges` (absent = on), `forges` (self-managed forges this device may ask: `provider`, `host`, `baseUrl`), `contactLinks` (links signed for this device's contact card). Never synced |
| `provider_keys`, `provider_base_urls` | `{}` | per provider: `anthropic`, `openAI`, `openRouter`, `custom` |
| `workspaces` | `[]` | each `{name, relay_url, room, key, icon, dm_account, founder_actor_id}` |
| `agent_templates` | absent | Agent templates saved by older versions. Kept on disk as they were; nothing reads them (the Add an agent sheet replaced templates) |
| `local_workspace_icon` | none | |
| `schedules` | `[]` | `{id, enabled, label, workspaceId, runtimeId, prompt, trigger, lastRun}`; daily times are UTC |
| `mcp_oauth` | `{}` | per server: OAuth tokens and endpoints |
| `mcp_bearer_tokens`, `mcp_bearer_origins` | `{}` | static MCP bearer tokens, each bound to its server's origin |
| `remote_file_tools_optins` | `{}` | per runtime: allow file tools for this non-private endpoint |
| `workspace_root` | none | legacy last-used folder |
| `workspace_dirs` | `{}` | folder per workspace on this device; never synced. From 0.5 the folders live in `ligus.db` (copied in once on the first 0.5 start); this map is still written for an older build on the same data dir |
| `phone_labels` | `{}` | the names phones gave themselves when this desktop added them (device id → label) |
| `egress_presets_by_workspace`, `egress_presets_by_chat` | `{}` | opt-in network presets (**Settings → Guards**), per workspace and per chat |
| `accept_access_grants` | `false` | **Accept access grants from people using my agents** (Settings → Guards): this device applies [access-card](../concepts/security.md#access-requests) grants that someone other than you allowed (never the shell, a path or a credential) |
| `cli_user_config_workspaces` | `[]` | workspaces whose CLI agents run with your own CLI setup (hooks, plugins, skills) |
| `sandbox_grants_here` | `{}` | per workspace: whether this device applies the workspace's signed sandbox grants (default: on for the Owner's devices, off for others) |
| `sandbox_grants_seen` | `{}` | per workspace: the grants you last reviewed, so a change shows in the [Inbox](../features/inbox.md) |
| `onboarded`, `tour_seen` | `false` | first-run onboarding finished; the feature tour ran once |
| `first_run_path` | none | the answer to **Is this your first device with Ligus?** (`first` or `link`); the invite guard reads it |
| `first_run_workspace` | none | the workspace the first run made, so a first run that quit during Secure picks it up again |
| `passkey_policy` | none (`ligus.ai`) | the passkey relying party written into workspaces this device founds |

### Window preferences

A few view preferences live in the desktop window's own storage, not in
`settings.json`: the appearance mode and theme, **Density**
(`ligus.density`: `compact`, `comfortable` or `spacious`), the zoom, which
panes are open and their widths, the command palette's recent items, a
skipped update version and dismissed tips. Focus mode isn't stored: it ends
when you leave it or restart.

### `flow`

The key keeps its old name. Its settings are under **Settings → Review** and
**Settings → Experimental**.

| Key | Default | Notes |
|---|---|---|
| `handoffCards` | `true` | ignored since 0.6 (kept so older builds read the file) |
| `routeMode` | `off` | `off` or `live` (the **Automatic assignment** switch); a stored `shadow` reads as `off` |
| `halfLifeDays` | `14` | 0.5 to 365; only while automatic assignment is on |
| `cooldownMinutes` | `15` | only while automatic assignment is on |
| `epsilonMin` / `epsilonMax` | `0.05` / `0.30` | each at most 0.5; only while automatic assignment is on |
| `stopUpstream` | `on` | `on` or `off` (**Ask agents to finish open work first when the queue is full**); a stored `ab` reads as `on` |
| `queueLimit` | `5` | **Settings → Review → Queue limit** |
| `longWaitMinutes` | `120` | **Settings → Review → More options** |
| `recruitApprovers` | `false` | ask reviewers automatically when the queue backs up |
| `offerIdleHost` | `false` | ignored since 0.6 (kept so older builds read the file) |
| `marksInContext` | `true` | **Show working notes to agents** |
| `boardAutoPickup` | `false` | only while automatic assignment is on |
| `reuseWorktrees` | `true` | ignored since 0.6: worktree reuse is always on |

These are this device's choices; workers and `ligus serve` use the defaults. See [When reviews back up](../features/approvals.md#when-reviews-back-up) and [Experimental: automatic assignment](../features/experimental-assignment.md).

## `ligus.config.toml`

See [Configuration (TOML)](../../operate/reference/config-toml.md). Note that the parser ignores
sections it doesn't know (for example `[retrieval]` and `[[runtime_pools]]`
in older examples) without a warning, and that `[[mcp_servers]]` entries
default to `enabled = false` there, while the CLI's `LIGUS_MCP_CONFIG` file
defaults them to `true`.

## CLI `workspaces.json`

From 0.5 the CLI reads its connection from `<LIGUS_DATA_DIR>/workspaces.json`,
the same format `lt` uses: the relay and room, with the workspace key and
relay token in the secret store. The first 0.5 start copies an older
`config.toml` in once and leaves it in place for an older build.
Environment variables win over both:

| Setting | Env override | Meaning |
|---|---|---|
| relay | `LIGUS_RELAY_URL` | relay base URL |
| token | `LIGUS_RELAY_ACCESS_TOKEN` | relay access token |
| room | `LIGUS_WORKSPACE` | room (default `default`) |
| key | `LIGUS_WORKSPACE_KEY` | workspace key |

## `host.toml`

What this device declares about itself as a host, in its data dir. It is
never synced: the workspace sees names and kinds only, never an address,
account or key.

```toml
list_tools = false          # a person's computer: don't list its tools (workers and boxes always do)
run_others_agents = true    # a person's computer: run agents other people placed here (off by default)

[[local]]                   # a model server: the address stays here, the workspace sees the name
name = "ollama"
harness = "ollama"          # ollama | openai
url = "http://127.0.0.1:11434"

[workspaces."<workspace id>"]
secrets = ["team-claude"]   # the secret names this host resolves for that workspace
[[workspaces."<workspace id>".providers]]
name = "team-claude"
harness = "anthropic"       # anthropic | openAI | openRouter
secret = "team-claude"
```

A host resolves only the secret names it declares for a workspace. `ligus
secrets set NAME -` stores a value and adds the declaration; the value comes
from `LIGUS_WS_SECRET_<NAME>` when that is set, else from the secret store.
See [What a host offers](cli.md#what-a-host-offers) and
[Workspace secrets on this device](cli.md#workspace-secrets-on-this-device).

## The workspace config log

Workspace-wide state is a stream of signed events that every device checks
on ingest. Its session id is a UUIDv5 of the workspace id. It carries:

| Record | Who may write |
|---|---|
| members and roles | Admin (self-enrolment as Viewer/Contributor through an invite; last Owner protected) |
| device revocations | Admin (the desktop offers revocation only for your own devices) |
| workspace runtimes (they may carry credentials) | Admin |
| agents, hosts, skills, vaults, workflows, channels | Contributor |
| Guarded mode, join approvals | Admin |
| chat lockdown | raised by anyone in the workspace (Viewer); cleared by a human Contributor+ |
| leases | Contributor, signed by the holder device |
| review rules by path (path zones), workspace home | Admin |
| working notes (marks), paused agents and agent pins for automatic assignment | Contributor |
| stale-proposal marks | the hygiene sweep (Contributor) |
| auto-archive days for settled proposals (`proposalArchivePolicySet`; default 7, 0 = off, at most 365; **Settings → Review**) | Admin |

## Device-local knobs that are deliberately not synced

- the pre-flight test command (`LIGUS_PREFLIGHT_TEST`; never the repo's git
  config), so neither a teammate nor a repository can make your machine run
  a command;
- which repo-supplied runtimes and MCP servers this device trusts
  ([Trust this workspace](../concepts/security.md#workspace-trust));
- `settings.json` itself, written owner-only (`0600`) and atomically;
- workspace folders and repo bindings;
- `host.toml`: what this device lists as a host, whether it runs other
  people's agents, and the secrets it resolves;
- Claude Code permission mode and built-in tool switches;
- MCP OAuth and bearer tokens;
- the relay issuer key.
