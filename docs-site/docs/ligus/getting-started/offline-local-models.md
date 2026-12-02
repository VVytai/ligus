# Offline setup with local models

Ligus can run fully offline against open-weight models on your own
hardware. This page describes the setup we measured in Ligus's lab: a
llama.cpp gateway on a ROCm GPU box, a CPU worker for quick jobs, and an
MCP server for documents, web search and memory. It covers which model to
use for which job and the settings that make a small local model a usable
agent.

The numbers below come from that lab (AMD GPUs, llama.cpp ROCm builds,
models from 300M to 35B). Your hardware will give different absolute
numbers, but the comparisons should hold.

## The short version

1. Serve models with **llama.cpp behind an OpenAI-compatible gateway**
   and add it in Ligus with the **Local gateway (llama.cpp,
   OpenAI-compatible)** preset.
2. Use **gpt-oss 20B** for agent loops, **gemma4 12B** for chat,
   **LFM2 8B-A1B** as the Quick tasks model, and **Qwen3.6 35B-A3B**
   when you want the best answer.
3. Turn on **Supports tools** and connect an MCP server with
   `search_docs`, `web_search` and `fetch_url`. **Retrieve documents;
   don't paste them.** For vaults, turn on **Vault retrieval** in
   Settings → Models.

## The gateway

Ollama works with Ligus (it has its own provider), but llama.cpp served
directly was much faster in our runs:

| Measured | llama.cpp (ROCm) vs Ollama |
|---|---|
| Prompt processing (prefill) | **5.8×** faster |
| Decode, upstream GGUF vs Ollama's model blob | **2×** faster |

Prefill dominates agent turns, because every round re-sends the system
prompt, the tools and the conversation. So the OpenAI-compatible path
(provider `custom`) is the fast path for local models.

Our gateway is a small OpenAI-compatible proxy in front of several
`llama-server` workers. It routes by the `model` field. It exposes
`/v1/chat/completions`, `/v1/embeddings` and `/v1/rerank`. Each GPU worker
runs:

- **4 parallel slots of 32k tokens each.** Ligus plans against the
  per-slot window, not the model's trained maximum. Without an override,
  Ligus asks a `llama-server` for its per-slot window (`/props`). A gateway
  without `/props` falls back to Ligus's model table, which uses 32k for
  the local families below. Set **Context window** on the runtime if your
  slots are a different size.
- **q8_0 KV cache.** This roughly halves KV memory compared with f16, so
  four 32k slots fit next to the weights.
- **Host-memory prompt cache.** Prompt prefixes evicted from a slot are
  kept in host RAM and restored when the same prefix comes back.

A worker launched along these lines (check the flag names against your
llama.cpp build):

```bash
llama-server -m gpt-oss-20b.gguf --jinja \
  --parallel 4 --ctx-size 131072 \
  --cache-type-k q8_0 --cache-type-v q8_0 --flash-attn on \
  --cache-ram 8192 --host 0.0.0.0 --port 8081
```

`--ctx-size` is shared by all slots, so 131072 / 4 = 32k per slot.
`--jinja` uses the model's own chat template, which tool calling needs.

!!! warning "Route by prefix when one model runs on several workers"
    Ligus keeps each chat's prompt byte-stable from turn to turn, so a
    turn can reuse the server's cache of the turn before it. In our
    measurements, the second turn of a chat sent straight to one
    `llama-server` reused 97–98% of its prompt from cache. This held
    with plain chat, with tools offered, and after compaction. The same
    turns sent through a gateway that routes by load reused nothing.
    When two workers are equally idle, a load-based policy alternates
    between them, so each turn lands on the worker that does not hold
    the previous turn's prefix. If the same model runs on more than one
    worker, use a cache-aware (prefix) routing policy, or give each
    worker its own model name.

### Adding it in Ligus

To add an agent on it, use **Add an agent** (⌘K, `/setup agent` or the
**Tools** pane): pick **A model server** under **What answers**, give its
address and pick a model from the list it serves. **Runs on** is this
device. One button adds the agent; no runtime to add first. On the CLI:

```bash
ligus setup agent --name local --source local --endpoint http://localhost:8080 --model gpt-oss-20b
```

For a server on another machine, put it behind a box as a gateway
([On an always-on box](#on-a-box)): agents then pick it as a gateway and
run on that box.

To use it as the runtime of a chat (expert path), **Settings → Models →
Add runtime → Preset… → Local gateway (llama.cpp, OpenAI-compatible)**
fills in:

- provider `custom`, no API key
- endpoint `http://<host>:8080/v1/chat/completions`; replace `<host>`
  with the gateway's address. Plain `http://` is for a gateway on this
  machine (`localhost`). For a gateway on another machine, prefer
  `https://` (for example a reverse proxy, or `tailscale serve` on the
  gateway machine). Plain `http://` to another machine is your choice on
  this device; **Add an agent** and `ligus setup agent` refuse it.
- **Supports tools** on

Add one runtime per model you want to use (each sends a different
`model` name). When you type the model name, the form shows Ligus's
**recommended role** for that model family. To try another model the
gateway serves in one chat without adding a runtime, pick it from the
route pill under the composer (the list is the gateway's `/v1/models`);
see [Picking the model for a chat](configuring-a-runtime.md#pick-a-model).

### On an always-on box {#on-a-box}

Agents that run on a box (`ligus serve`) or a worker reach the gateway
through the box. List it there, with the box's env file loaded, and keep
any key a file on the box:

```bash
ligus gateway add home-gw --url https://gpu-box.tailnet.ts.net/v1 --api openai
ligus gateway check home-gw --model gpt-oss:20b
```

Use `https://` (for example `tailscale serve` on the gateway machine).
Plain `http://` is readable on the path; `ligus gateway add` refuses it
unless you add `--allow-plaintext`, which is your choice as the box's
operator. Once a gateway is listed, the box sends model traffic only
through its gateways and refuses other agent turns. `add` says so in one
line, and `--not-exclusive` lets the box also run agents that use a hosted
key. Restart the box with the command `add` prints, so the desktop lists the
gateway. Then add the agent in one step: in **Add an agent**, pick
`home-gw (OpenAI API) · offered by …` under **What answers** and a model
from the gateway's own list; **Runs on** starts on the box. On the CLI:

```bash
ligus setup agent --name coder --source gateway:home-gw --model gpt-oss:20b --runs-on box-1
```

The gateway's wire (`--api openai` or `anthropic`) decides how Ligus talks
to it, never a setting in the agent.
See [Deploying with an LLM gateway](../../operate/deploy/model-gateways.md#outside-kubernetes)
and `ligus help gateways`.

The equivalent `ligus.config.toml` block:

```toml
[[runtimes]]
id = "gateway-gpt-oss"
name = "gpt-oss 20B (gateway)"
provider = "custom"
kind = "local"
endpoint = "http://localhost:8080/v1/chat/completions"   # https:// for a gateway on another machine
preferred_model = "gpt-oss:20b"
supports_tools = true
# context_window = 32768   # only if the server can't report it
# max_tool_rounds = 24     # default 24, max 100
```

## Which model for which job

| Role | Model | Why (measured) |
|---|---|---|
| Agent loops | **gpt-oss 20B** | 2.2× gemma4's speed, and it fixed the eval's planted bug 3 of 3 times. |
| Chat | **gemma4 12B** | Good everyday model. With `web_search` and `fetch_url` it went from **0/11 to 9/11** on questions about current versions. |
| Quick jobs (titles, classification) | **LFM2 8B-A1B** on CPU | Answers in **0.2–0.4 s** without touching the GPU. |
| Quality | **Qwen3.6 35B-A3B** | Use it when the answer matters more than speed. |
| Embeddings | **EmbeddingGemma 300M** | Retrieval; see below. |
| Reranking | **bge-reranker-v2-m3** | Retrieval; see below. |

Models to avoid for some jobs:

- **LFM2.5** always reasons, so it's slow for quick jobs. It also lost
  about a third of the facts when it wrote compaction summaries. Ligus
  gives it no recommended role.
- Don't use the quick-jobs model for summaries. Summaries need a strong
  model; Ligus writes them with the chat's own runtime.

### Reasoning

Reasoning models spend output tokens thinking before they answer.

- **Give them room.** With a 160-token answer budget, reasoning models
  ran out mid-thought. They need **at least 1024 tokens**. Ligus sends no
  `max_tokens` on the OpenAI wire, so the server's slot is the only limit.
- **gpt-oss always reasons.** When the runtime's thinking switch is off,
  Ligus sends `reasoning_effort: "low"` to keep the reasoning short.
- **gemma4 and Qwen3** can turn thinking on and off. Ligus sends
  `chat_template_kwargs: {"enable_thinking": false}` unless you turn on
  **Let the model think** for the runtime. Thinking is off by default.
- **LFM2** doesn't reason, so Ligus sends no thinking fields for it.

Ligus sends these fields only to `custom` and `ligus-daemon` runtimes,
because hosted APIs reject fields they don't know. If a server rejects
them anyway, Ligus retries the request without them.

## Tools and MCP {#tools-and-mcp}

Local models do much better with tools than without them. Turn on
**Supports tools** for the runtime (the gateway preset already does).
For an HTTP runtime this offers two kinds of tools:

- **Ligus's built-in file tools** (`read_file`, `list_dir`, `search`,
  `edit_file`, `write_file`, optionally `run_command`). In a git
  workspace, a turn reads the chat's folder until it first writes or
  runs a command. At that point Ligus creates a worktree for the turn,
  and the turn's edits come back as a proposal for you to review. A turn
  that only reads never creates a worktree. The switches are in
  **Settings → Permissions → Local model file tools**.
- **Tools from your enabled MCP servers.**

A turn is offered at most 16 tools. Some slots are held for MCP tools, and
MCP tools named in the agent's instructions, its skills or your message are
offered first; whatever doesn't fit is logged. See
[MCP servers](../addons/mcp.md#local-models-at-most-16-tools-a-turn).

The file tools send the contents of the files the model reads to the
runtime's endpoint. Ligus offers them only when the endpoint's host is on
this machine or a private network:

- loopback, `localhost`, and `*.localhost`
- RFC 1918 addresses (`10.x`, `172.16–31.x`, `192.168.x`)
- Tailscale addresses (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`)
- link-local addresses
- `*.local`, `*.internal`, and `*.home.arpa` names

Tailscale MagicDNS names (`*.ts.net`) and single-label names (`gpu-box`)
don't count, because a `*.ts.net` name can be public through Tailscale
Funnel and a single label can be a public domain. Use the machine's
Tailscale or LAN IP address instead, or turn on the opt-in below. Ligus
reads the host the same way its HTTP client does, so an endpoint such as
`http://example.com\@127.0.0.1/` counts as `example.com`.

For any other endpoint, turn on **Allow workspace file tools for this
endpoint** on the runtime. Without it, the model gets only your MCP tools.
The switch is saved on this device only, for that endpoint: it is never
read from or written to `ligus.config.toml`, so a shared or cloned config
can't turn it on, and pointing the runtime at another endpoint turns it
off.
Hosted APIs (OpenAI, OpenRouter, Azure) never get the tool loop.

Once a turn has read project files (with `read_file`, `search` or
`run_command`), Ligus refuses MCP calls for the rest of that turn. A
file in the workspace, such as a cloned README, could tell the model to
send what it read to a web address, and every MCP call's arguments
leave this machine. MCP lookups made before the first read work as
normal.

The tool loop allows 24 rounds by default (set **Max tool rounds** on
the runtime). When the conversation gets close to the context window,
Ligus stops offering tools so the model has to answer.

Small models sometimes repeat a call they have already made, such as
reading the same file again. Ligus doesn't run a repeated call again: it
returns the earlier result and asks the model to move on. Anything that
changes the workspace, like an edit or a command, counts as a change, so
reading a file again after editing it works as normal. If the model
repeats one call three times, Ligus ends the loop and asks for an
answer.

On the last round, Ligus tells the model the tool budget is used up and
asks for an answer from what it has. With an OpenAI-compatible server,
that round still lists the tools but sends `tool_choice: "none"`, so
llama.cpp can reuse its cached prompt instead of processing the whole
conversation again. For models that return their reasoning separately,
like gpt-oss, Ligus sends each round's reasoning back with that round's
tool calls. In lab tests this helped gpt-oss keep track of ids across
steps.

A useful MCP server for offline work offers:

| Tool | Use |
|---|---|
| `search_docs` | Search your indexed documents (embed, then rerank) |
| `web_search`, `fetch_url` | Current information, when the machine is online |
| `remember`, `recall` | Long-term memory across chats |
| `index_document`, `list_collections` | Add documents to the index and list collections |

Ligus's lab uses a server of this shape, served over
Streamable HTTP. Add it as an `http` MCP server; see
[MCP servers](../addons/mcp.md).

!!! note "Static bearer tokens"
    For a server protected by a fixed token, use **Settings → Tools →
    Add HTTP server** and fill in **Bearer token (optional)**, or click
    **Set token** on an existing HTTP server. The token stays on this
    device; see [MCP servers](../addons/mcp.md#static-bearer-tokens).

## Quick tasks model {#quick-tasks-model}

**Settings → Models → Quick tasks model** chooses the runtime used for
chat titles. Point it at a small, fast model that doesn't reason (LFM2
8B-A1B on CPU answered in 0.2–0.4 s). If that runtime fails or times
out, Ligus falls back to the chat's own runtime.

## Compaction

When a conversation outgrows the window, Ligus folds the oldest messages
into a summary. Two design choices come from our measurements:

- **The summary goes after the system prompt, not inside it.** The
  system prompt stays byte-identical on every turn, so the server reuses
  its cached prefix. Putting the summary after the system prompt gave
  **75% cache reuse and a 1.8 s first token**. Rewriting the system
  prompt to include the summary gave **0% reuse and 5.6 s**. Stable
  prefixes made agent sessions **2.7× faster** overall.
- **Compaction is rare and done in batches.** Each summary took **20–34
  s** to generate. Ligus compacts only after the kept history passes 85%
  of the budget, then moves the boundary far enough that it fits in 50%.
  Turns between compactions reuse the same summary without another
  model call.

Ligus saves each chat's summary on this device, so after a restart it
reuses the summary instead of writing a new one. The saved summary
stays out of the synced chat log. If a message that the summary covers
is edited or removed, Ligus writes a new summary.

If the summarizer fails, the turn still goes ahead. It uses the
previous summary, or a note that earlier messages were left out. Ligus
then waits before it tries the summarizer again: after 2 more turns or 2
minutes, whichever comes first. Each failure in a row doubles the wait,
up to 16 turns or 30 minutes.

Summaries are written by the chat's own runtime. Use a strong model for
chats that run long, and check recall on your own chats: in Ligus's eval,
gemma4 12B kept all five planted facts through compaction (3 of 3 runs),
while gpt-oss 20B dropped one of the five in every run.

## Retrieval {#retrieval}

Retrieval gave the model the same answer quality as handing it the
right file, at **1/5 of the tokens** and **3× faster**. Pasting about 26k
tokens of documentation was **8× slower** and often overflowed a 32k
slot.

The pipeline that worked best:

1. Embed the question with **EmbeddingGemma 300M**.
2. Take the **top 20** passages by vector similarity.
3. Rerank those 20 with **bge-reranker-v2-m3**.
4. Give the model the **top 5** passages.

This runs inside the MCP server's `search_docs` tool, so the model
calls it when it needs it. On a llama.cpp gateway the reranker endpoint
is `/v1/rerank` (`{model, query, documents, top_n}` in,
`results[{index, relevance_score}]` out).

### Vault retrieval

Ligus can run the same pipeline over the vaults attached to a chat. Set
it up in **Settings → Models → Vault retrieval**:

| Field | Gateway value |
|---|---|
| Embeddings URL | `http://<host>:8080/v1` |
| Embeddings model | `embeddinggemma-300m` |
| Rerank URL (optional) | `http://<host>:8080/v1` |
| Rerank model | `bge-reranker-v2-m3` |
| Passages per message | 5 |
| Candidates to rerank | 20 |

Use **Test** to check both endpoints. With retrieval on, each message
is used as the query, and the top passages are added to the end of
that message, under a "Retrieved from reference vaults" heading. The
system prompt stays the same from turn to turn, so the server's prompt
cache keeps working. Embeddings are cached in memory, so after the
first message only the question is embedded. The cache is cleared when
Ligus restarts.

With retrieval off, or when it fails or times out, vaults are pasted
into the system prompt instead, capped at 3 sources of 6000 characters
each. The endpoints are called without an API key, so they must be
keyless, as a local gateway is.

## Hardware takeaways

- **Retrieve, don't paste.** It used fewer tokens, ran faster, and
  didn't overflow slots.
- **Run retrieval on the GPU.** Embedding and reranking sit on the
  critical path of every `search_docs` call and every vault-retrieval
  message.
- **A small embedder plus a reranker is enough.** A 300M embedder with
  a reranker matched handing the model the right file.
- **Use a model that doesn't reason for quick jobs.** A small CPU model
  (LFM2 8B-A1B) handles titles and classification in under half a second
  and leaves the GPU to the chat model.
- **Alert before thermal limits.** Long agent sessions keep the GPU
  busy for minutes at a time. Set monitoring alerts below the card's
  throttle temperature so you see a problem before it slows down
  generation.
