# Code hosts

A **code host** (or forge) is where your repositories live: GitHub, GitLab,
Codeberg, or your own Forgejo or Gitea server. Ligus connects to code hosts
for repository work only: listing repositories, cloning, and opening pull or
merge requests. **Ligus doesn't use a code host to sign you in.** Your Ligus
account is your own key, on your devices.

| Code host | Sign-in options | Draft change requests | Guide |
|---|---|---|---|
| GitHub (github.com and GitHub Enterprise Server) | the GitHub CLI login (`gh`) on the device, device sign-in through the Ligus GitHub App, or a fine-grained token | real draft pull requests | [GitHub](../forges/github.md) |
| GitLab (gitlab.com and self-managed) | device sign-in (gitlab.com, or an instance whose admin registered an application), or a personal access token | `Draft:` merge requests | [GitLab](../forges/gitlab.md) |
| Forgejo, Gitea, Codeberg | a personal access token | `WIP:` pull requests | [Forgejo, Gitea and Codeberg](../forges/forgejo-gitea-codeberg.md) |

Tangled and SourceHut repository work comes after 0.1. Bitbucket and Azure
DevOps are on request.

## Where tokens live {#where-tokens-live}

- **Only on the device that does the git work.** On the desktop, that's the
  desktop. For a [`ligus serve` box](../../operate/ops/serve-repos.md), it's the box. A
  phone never holds a code-host token: it drives the box.
- **Only in the OS secret store**: the Ligus keychain on macOS, the Secret
  Service on a Linux desktop, `systemd-creds` on a headless box, a mounted
  Secret on Kubernetes. Each token is stored as `forge:<connection>:<read|write>`.
- **Never** in `settings.json`, `forges.toml`, `ligus.db`, a synced event, an
  invite, a log, or a request to your relay.
- **Never** on a command line or in an agent's environment. When Ligus runs
  `git push`, git asks Ligus's own credential helper, which reads the token
  from the secret store and answers only for that code host's own `https`
  address.

The list of connections is `forges.toml` in the data dir. It names each
code host and how it signs in, never a token. It is never synced.

## Read and write tokens

Each connection can hold two tokens:

- a **read** token, for listing repositories and for the agents' read-only
  tools;
- a **write** token, for pushing a branch and opening a change request.

Writes never use the read token. When a connection has only a write token
(or uses the `gh` login), Ligus reads with it on the device, but agents
still only get the read-only tools below.

## Agents read, people write

Agents can read the chat's code host through Ligus's own tools, in the Ligus
MCP server: pull or merge requests (with review comments and CI), issues, CI
status for a branch or commit, and a file at a ref. The tools run inside
Ligus, not in the agent's sandbox, so the token never reaches the agent.

- They reach only the chat's repository and, for a fork, its upstream.
- A chat whose egress is closed (a locked-down chat, or dearth mode) gets
  none of them. An allow-listed chat gets them only when its allow-list
  names `ligus.forge`.
- Each turn may make at most 16 code-host reads
  (`LIGUS_MCP_MAX_FORGE_CALLS`), on top of the usual tool budget.
- There is no write tool: no forks, no pull requests, no comments, no
  pushes. Pushes and change requests happen only when a person asks, from
  the desktop or the phone. The exception is your own opt-in: with [your
  GitHub login](#github-login) on, an agent's own `gh` and `git push` work
  as you.

Community MCP servers (for example GitHub's own server with `--read-only`)
still work as your own MCP configuration.

## Let agents use your GitHub login {#github-login}

**Settings → Code hosts → Let agents use my GitHub login on this device**
is off by default. On a `ligus serve` or `ligus worker` box the same switch
is `LIGUS_SANDBOX_GITHUB_LOGIN=1`.

With it on, `gh`, `git push`, cloning a private repository and GitHub API
calls work inside agent turns on this device. The agent never sees the
token: the turn's egress proxy adds it to requests to exactly `github.com`,
`api.github.com` and `uploads.github.com`, the way it adds a model
gateway's credentials.

- **Which login:** this device's GitHub connection in Settings → Code
  hosts, or else the GitHub CLI's (`gh auth login` on this device). The
  switch shows which one it uses. With no login, requests go out without
  one.
- **Whose turns:** on your own computer, only turns you started; a
  teammate's message never acts as you on GitHub. On a box, only turns a
  workspace Owner started.
- **Never** while a chat is locked down or the workspace is in dearth mode,
  and never for a proposal's pre-flight test or an MCP server.

How it works: for those three hosts the proxy answers the TLS connection
itself, with a certificate from an authority made for that turn only. The
authority is limited to `github.com` names, and its private key never leaves
Ligus's memory. Each request then goes to GitHub over a verified connection,
with your token added and the client's own credentials removed. The turn's
tools trust that authority through `SSL_CERT_FILE`, `GIT_SSL_CAINFO`,
`CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE` and `NODE_EXTRA_CA_CERTS`. On macOS,
`gh` reaches GitHub through a socket the proxy serves, named in a `gh`
config Ligus writes for the turn. The proxy never follows a redirect: a
redirect to another host goes out without the token.

What it means: an agent can do on GitHub whatever your token allows (push,
create or delete repositories, open pull requests), including when content
it read tries to steer it. Turn it on only on devices, and for work, where
you want that. Turning it off applies from the next turn.

Agents are told never to ask you to copy a token or `export GH_TOKEN`: this
switch is how you give them GitHub. To let agents only *read* public
GitHub, with no login, use the `github` network preset ([Egress
presets](../concepts/security.md#egress-presets)).

## Self-hosted code hosts

Add a connection with your server's address, for example
`https://git.example.com` or `https://example.com/gitlab`. Ligus sends tokens
only over `https` (or to a server on the same machine). On a self-managed
GitLab, device sign-in needs an OAuth application on that server: see
[GitLab](../forges/gitlab.md#self-managed).

A server on a private, loopback or link-local address (or a name that
resolves to one) is refused unless you tick **Internal server on this device's network** when adding
it (`ligus forge add --internal` on a box). The mark stays on that device and
is never synced; it stops a code-host address from being used to reach
other machines on your network, such as a cloud metadata service. Behind an
HTTP proxy, the proxy resolves the address instead. That includes the proxy
in your macOS or Windows network settings, not only `HTTPS_PROXY`. A proxy on
your own machine or network is allowed from either source. A code-host
address with the same name as the proxy that `NO_PROXY` sends direct is
refused unless the connection is marked internal.

## On the desktop

**Settings → Code hosts** lists each connection: its address, how it signs in,
whether it has read and write tokens, and which device holds them. From
there you can:

- **Add** a code host (pick the kind, adjust the address for your own server).
- **Paste** a read or write token.
- **Sign in** with a device code where the code host supports it.
- **Test** the connection. It reports only whether signing in worked, never
  the server's reply.
- **Remove** it, which also deletes its tokens from the secret store.

Under **Repositories**, pick a connection, search, and **Clone…** a
repository into a folder; Ligus then offers it as the workspace folder.

## On the phone and the box

The phone manages the box's connections through the box. A token or a device
sign-in goes from the phone to the box only through
[remote access](../../operate/networking/remote-access.md), which is end-to-end
encrypted between the phone and the box. On a plain LAN or tailnet address
the box refuses them; set the token on the box itself instead:

```sh
ligus forge add gitlab https://gitlab.example.com
ligus forge token gitlab:gitlab.example.com write   # paste the token, then Enter
ligus forge test gitlab:gitlab.example.com
```

See [Repos on the home host](../../operate/ops/serve-repos.md) and the
[serve API](../../operate/reference/serve-api.md#code-hosts).
