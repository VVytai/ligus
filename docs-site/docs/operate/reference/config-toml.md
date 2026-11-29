# `ligus.config.toml` reference

Ligus reads one TOML file per workspace, at the workspace root, via
`ligus-core::config`. The Settings → **Models** and **Tools** sections write
back to it through the encoder, so hand-edited and GUI-edited files
round-trip cleanly.

> **Note:** the encoder doesn't preserve comments. Hand-add commentary in a
> sibling `README.md` if you need it documented next to the config.

> **Connection settings live elsewhere.** The relay URL, room, workspace key,
> API key, and Claude permission mode are edited at runtime in
> Settings → Team sync and persist to a `settings.json` in the app data
> dir (not this file); the `[transport]` keys below only *seed* them on first
> launch. The theme is stored per-device. See [Settings](../../ligus/features/settings.md).

> **Managed in-app, not in this file.** Vaults, skills, and the
> install-from-the-internet MCP catalog are managed through the right-rail
> **Vaults**, **Skills**, and **Tools** panes and stored in the workspace
> event log / `.ligus/*.json` catalogs — there are no `[[vaults]]` or
> `[[skills]]` blocks in `ligus.config.toml`. Runtime pools and retrieval
> tuning are likewise not read from this file today.

## Full example

Every key below is one the loader (`RawConfig`) actually parses. Anything not
listed here is silently ignored.

```toml
[app]
name = "Ligus"
local_mode = false
sync_mode = "workspace"          # local | workspace | account
default_runtime = "anthropic"
default_model = "claude-sonnet-4-5"

[transport]
kind = "relay"                   # local | relay | lan

[transport.relay]
endpoint = "wss://relay.ligus.example/v1"
account_token_env = "LIGUS_RELAY_TOKEN"

[sync]
enabled = true
server = ""
device_name = "alice-macbook"
end_to_end_encryption = true

[permissions]
default_policy = "always_ask"    # one_action | chat | workspace | always_ask
allow_network = true

[permissions.presets.default]
read_files = true
write_files = true
run_commands = true
access_vaults = true
access_remote_runtime = true

[[runtimes]]
id = "anthropic"
name = "Anthropic"
kind = "remote"                  # local | remote
provider = "anthropic"           # ollama | openai | anthropic | openrouter | custom | ligus-daemon | aider | pi | claude-code | codex | antigravity | copilot | hermes
endpoint = "https://api.anthropic.com"
models = ["claude-sonnet-4-5", "claude-opus-4-7"]
preferred_model = "claude-sonnet-4-5"
supports_embeddings = false
supports_tools = true
performance_score = 9.5
cost_per_1m_input_tokens_usd = 3.0

[[runtimes]]
id = "aider"
name = "Aider"
kind = "local"
provider = "aider"
endpoint = "/usr/local/bin/aider"
preferred_model = "gpt-4o"
supports_tools = true

[[mcp_servers]]
id = "filesystem"
transport = "stdio"              # stdio | http
command = "/usr/local/bin/mcp-filesystem"
args = ["--workspace", "."]
enabled = false

[chat_defaults]
permission_preset = "default"
retrieval_mode = "manual"
runtime_pool = ""
show_context_panel = true
show_activity_panel = true
```

## Section reference

### `[app]`

| Key                | Type    | Notes                                          |
|--------------------|---------|------------------------------------------------|
| `name`             | string  | Display label for the workspace                 |
| `local_mode`       | bool    | When true, transport defaults to local-disk     |
| `sync_mode`        | string  | `local` / `workspace` / `account`               |
| `default_runtime`  | string  | `id` of the runtime used for new chats          |
| `default_model`    | string  | Model ID to seed new chats with                 |

### `[transport]`

`kind` selects which transport carries envelopes:

- `local` — append to the local SQLite event log only. No network.
- `relay` — also push to the configured relay (`[transport.relay]`).
- `lan` — bonjour-discovered peers. **Roadmap item** — LAN discovery isn't
  implemented in the current build, and there is no `[transport.lan]` config
  block. See [LAN discovery](../networking/lan.md).

### `[transport.relay]`

Routes the full envelope log through a relay.

| Key                 | Type   | Notes                                          |
|---------------------|--------|------------------------------------------------|
| `endpoint`          | string | Relay base URL (`wss://…/v1`); REST calls derive `https://…/v1` |
| `account_token_env` | string | Env var holding the relay access token to seed |

Only `endpoint` and `account_token_env` are read from this block; the live
relay URL, room, and workspace key are edited in Settings → Team sync.

### `[sync]`

| Key                     | Type   | Notes                                     |
|-------------------------|--------|-------------------------------------------|
| `enabled`               | bool   | Whether sync is on                        |
| `server`                | string | Sync server (usually left empty)          |
| `device_name`           | string | Human label for this device               |
| `end_to_end_encryption` | bool   | E2EE for synced envelopes                 |

### `[permissions]` / `[permissions.presets.NAME]`

`default_policy` is the trust scope for new actions
(`always_ask` / `one_action` / `chat` / `workspace`). `allow_network` gates
network access. Each named preset carries the boolean capability flags
`read_files`, `write_files`, `run_commands`, `access_vaults`, and
`access_remote_runtime`. The active preset for a chat comes from
`chat_defaults.permission_preset`.

### `[[runtimes]]`

One block per LLM or CLI agent. See
[Configuring a runtime](../../ligus/getting-started/configuring-a-runtime.md).

| Key                             | Type     | Notes                                             |
|---------------------------------|----------|---------------------------------------------------|
| `id`                            | string   | Workspace-unique identifier (required)            |
| `name`                          | string   | Display label                                     |
| `provider`                      | string   | `ollama` / `openai` / `anthropic` / `openrouter` / `custom` / `ligus-daemon` / `aider` / `pi` / `claude-code` / `codex` / `antigravity` (or `agy`) / `copilot` (or `github-copilot`) / `hermes` (required) |
| `kind`                          | string   | `local` / `remote` (default `remote`)             |
| `endpoint`                      | string   | HTTP base URL, or the binary path for CLI agents  |
| `metrics_endpoint`              | string   | Optional metrics URL                              |
| `models`                        | [string] | Available model IDs                               |
| `preferred_model`               | string   | Default model (falls back to first of `models`)   |
| `model_provider_id`             | string   | Optional sub-provider id (e.g. for `pi`)          |
| `model_base_url`                | string   | Optional OpenAI-compatible base URL               |
| `keep_alive`                    | string   | Optional keep-alive hint                          |
| `think`                         | bool     | Optional thinking switch (Ollama)                 |
| `max_tool_rounds`               | int      | Tool-loop rounds per turn (default 24, max 100)   |
| `driver`                        | string   | Subscription CLIs: `auto` (default), `acp` or `legacy`; see [ACP](../../ligus/addons/acp.md#driver) |
| `supports_embeddings`           | bool     | Whether the runtime can embed                     |
| `supports_tools`                | bool     | Whether the runtime accepts tool calls            |
| `context_window`                | int      | Optional context-window size                      |
| `performance_score`             | float    | Heuristic quality score                           |
| `cost_per_1m_input_tokens_usd`  | float    | Cost hint                                         |

> There is **no `api_key_env` key**. API keys are supplied through Settings
> (persisted in `settings.json`) or a provider environment variable, not this
> file.

### `[[mcp_servers]]`

Model Context Protocol servers. See [MCP servers](../../ligus/addons/mcp.md).

| Key         | Type     | Notes                                            |
|-------------|----------|--------------------------------------------------|
| `id`        | string   | Workspace-unique identifier (required)           |
| `transport` | string   | `stdio` (default) or `http`                      |
| `command`   | string   | For stdio — the binary Ligus spawns               |
| `args`      | [string] | Arguments passed to `command`                    |
| `url`       | string   | For http — the endpoint Ligus talks to            |
| `enabled`   | bool     | Inert until true; **default `false`**            |

### `[chat_defaults]`

Defaults applied to new chats:

| Key                   | Type   | Notes                                    |
|-----------------------|--------|------------------------------------------|
| `permission_preset`   | string | Which `[permissions.presets.X]` to apply |
| `retrieval_mode`      | string | `none` / `manual` / `always`             |
| `runtime_pool`        | string | Optional pool id (pools aren't defined in this file) |
| `show_context_panel`  | bool   | Open the Context pane on new chats       |
| `show_activity_panel` | bool   | Open the Activity pane on new chats      |

## What the loader silently ignores

- Unknown keys in known sections (forward-compatibility for schema additions).
- Unknown top-level tables (e.g. `[[vaults]]`, `[[skills]]`, `[[runtime_pools]]`,
  `[retrieval]`) — these are managed in-app, not through this file.

The loader and encoder live in `ligus-core::config`.

## `host.toml`: what this host offers {#host-toml}

A second TOML file, `host.toml` in a device's data dir, says what this
host lists and runs. It is never synced. The desktop app, `ligus serve`
and `ligus worker` all read it. Unknown keys are an error, and an invalid
file stops `ligus serve` and `ligus worker` with the line that's wrong.

```toml
list_tools = false              # a person's computer: don't list its tools
run_others_agents = true        # a person's computer: run other people's agents placed here

[[local]]                       # a local model server; the address stays here
name = "ollama"
harness = "ollama"              # ollama | openai
url = "http://127.0.0.1:11434"

[workspaces."<workspace-id>"]
secrets = ["team-claude"]       # the only secret names this host resolves there

[[workspaces."<workspace-id>".providers]]
name = "team-claude"
harness = "anthropic"           # anthropic | openAI | openRouter
secret = "team-claude"
```

| Key | Default | Notes |
|---|---|---|
| `list_tools` | `true` | `false` empties a person's computer's list of tools (**Settings → Models → List this computer's tools**). Workers and boxes always list theirs |
| `run_others_agents` | `false` | `true` lets a person's computer run agents other people placed on it (**Settings → Models → Run other people's agents on this computer**). Workers and boxes run any agent placed on them |
| `[[local]]` | none | a local model server: `name` (what the workspace sees), `harness` (`ollama` or `openai`, default `ollama`) and `url` (never on the workspace) |
| `[workspaces."<id>"].secrets` | none | the secret names this host resolves for that workspace. A runtime naming any other secret doesn't run here |
| `[[workspaces."<id>".providers]]` | none | a hosted provider offered by name: `name`, `harness` (`anthropic`, `openAI` or `openRouter`) and `secret` (a name declared above) |

A declared secret's value comes from `LIGUS_WS_SECRET_<name>` (or a file in
`LIGUS_WS_SECRET_DIR`), else from this device's secret store.
`ligus secrets set <name> -` stores the value and adds the declaration in one
step, so you rarely edit this file by hand. A running `ligus serve` or
`ligus worker` reads it at start: restart it after a change. See
[What a host offers](../../ligus/reference/cli.md#what-a-host-offers).

Model gateways are in their own file, `model-gateways.json`, written by
`ligus gateway add` ([Model gateways](../deploy/model-gateways.md#outside-kubernetes)).
