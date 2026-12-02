//! [`SetupOps`](super::SetupOps) pieces over a [`ChatService`], shared by the
//! CLI, the desktop and lt so they read and write the workspace the same
//! way. Each takes the service and the workspace id.

use std::path::Path;
use std::time::Duration;

use ligus_core::{workspace_config_session_id, ModelProviderKind, WorkspaceAgent, WorkspaceRole};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::{AgentFact, FolderFact, HarnessFact, HostFact, InviteFact, OpsError, OpsResult, ProbeFact, RepoFact};
use crate::cli_detect::{self, DetectEnv, LoginState};
use crate::model_catalog::{ModelList, ModelOption, ModelSource};
use crate::event_store::CheckoutSource;
use crate::ChatService;

fn failed(e: impl std::fmt::Display) -> OpsError {
    OpsError::Failed(crate::secret_redact::redacted(&e.to_string()))
}

/// Run `fut` to completion on a fresh current-thread runtime in its own
/// thread (safe whether or not the caller is inside a runtime).
pub fn block_on<F: std::future::Future + Send + 'static>(fut: F) -> Option<F::Output>
where
    F::Output: Send + 'static,
{
    std::thread::spawn(move || tokio::runtime::Builder::new_current_thread().enable_all().build().ok().map(|rt| rt.block_on(fut)))
        .join()
        .ok()
        .flatten()
}

// ── context ─────────────────────────────────────────────────────────────────

pub fn my_role(svc: &ChatService, ws: Uuid) -> Option<WorkspaceRole> {
    svc.my_workspace_role(ws)
}

/// Dearth mode: on, and the MCP servers it still allows.
pub fn lockdown(svc: &ChatService, ws: Uuid) -> (bool, Vec<String>) {
    match svc.workspace_guards(ws).ok().and_then(|g| g.dearth) {
        Some(d) if d.enabled => (true, d.allowed_mcp_servers),
        _ => (false, Vec::new()),
    }
}

// ── agent ───────────────────────────────────────────────────────────────────

pub fn agents(svc: &ChatService, ws: Uuid) -> Vec<AgentFact> {
    let me = svc.author().id.clone();
    // A person's ids across their linked devices are one person.
    let links = svc.device_links(ws).unwrap_or_default();
    let mine = |owner: &str| !me.is_empty() && !owner.is_empty() && (owner == me || links.person(owner) == links.person(&me));
    svc.load_in(ws, workspace_config_session_id(ws))
        .ok()
        .flatten()
        .map(|s| {
            s.workspace_agents
                .into_iter()
                .map(|a| {
                    let run = a.effective_run();
                    let full = run.runtime_ref().is_none() && !run.source.is_empty();
                    let host_id = a.as_judged().host_id.clone();
                    AgentFact {
                        id: a.id,
                        mine: mine(&a.owner_actor_id),
                        owner: a.owner_actor_id.clone(),
                        host_id,
                        source: if full { run.source.clone() } else { String::new() },
                        harness: if full { run.harness.clone() } else { String::new() },
                        model: if full { run.model.clone() } else { String::new() },
                        name: a.name,
                        runtime_id: a.runtime_id,
                    }
                })
                .collect()
        })
        .unwrap_or_default()
}

/// The workspace's rules version here (0 with no config log yet).
pub fn rules(svc: &ChatService, ws: Uuid) -> u32 {
    svc.workspace_config(ws).ok().flatten().map(|c| c.session().authz.rules).unwrap_or(0)
}

/// Change agent `id` in one record (Change model…, Runs on…): see
/// [`ChatService::edit_agent`].
pub fn change_agent(svc: &mut ChatService, ws: Uuid, id: Uuid, edit: &super::AgentEdit) -> OpsResult<()> {
    let run = edit.run.as_ref().map(|(harness, source, model)| ligus_core::agent_run::AgentRun {
        harness: harness.clone(),
        source: source.clone(),
        model: model.clone(),
        resolved: None,
    });
    svc.edit_agent(ws, id, edit.runtime_id.as_deref(), run, edit.host_id.as_deref()).map_err(|e| match e {
        crate::chat_service::ChatError::Unauthorized(m) => OpsError::Refused(m),
        e => failed(e),
    })
}

pub fn member_names(svc: &ChatService, ws: Uuid) -> Vec<String> {
    svc.load_in(ws, workspace_config_session_id(ws))
        .ok()
        .flatten()
        .map(|s| s.members.into_iter().map(|m| m.actor.display_name).filter(|n| !n.trim().is_empty()).collect())
        .unwrap_or_default()
}

/// Add an agent owned by this device's author.
pub fn add_agent(svc: &mut ChatService, ws: Uuid, name: &str, runtime_id: &str) -> OpsResult<Uuid> {
    add_agent_placed(svc, ws, name, runtime_id, "")
}

/// Add an agent owned by this device's author with where it runs
/// (`host_id` empty: its owner's own devices): name, runtime, host, run and
/// placement in one record, one event (workspace model v3, 5.2). A host
/// whose record doesn't offer the runtime's gateway is refused.
pub fn add_agent_placed(svc: &mut ChatService, ws: Uuid, name: &str, runtime_id: &str, host_id: &str) -> OpsResult<Uuid> {
    let mut agent = WorkspaceAgent::new(name, runtime_id);
    agent.owner_actor_id = svc.author().id.clone();
    agent.host_id = host_id.to_string();
    let id = agent.id;
    svc.add_agent(ws, ws, agent).map_err(|e| match e {
        crate::chat_service::ChatError::Unauthorized(m) => OpsError::Refused(m),
        e => failed(e),
    })?;
    Ok(id)
}

/// Add an agent owned by this device's author that carries its own run
/// spec (rules 4): (harness, source, model) by the names hosts offer, and
/// where it runs (`host_id` empty: its owner's own devices). One record,
/// one event: no workspace runtime is defined for it.
pub fn add_agent_run(svc: &mut ChatService, ws: Uuid, name: &str, run: &(String, String, String), host_id: &str) -> OpsResult<Uuid> {
    let (harness, source, model) = run;
    let run = ligus_core::agent_run::AgentRun { harness: harness.clone(), source: source.clone(), model: model.clone(), resolved: None };
    let mut agent = WorkspaceAgent::new(name, ligus_core::agent_run::legacy_id(&run));
    agent.run = Some(run);
    agent.owner_actor_id = svc.author().id.clone();
    agent.host_id = host_id.to_string();
    let id = agent.id;
    svc.add_agent(ws, ws, agent).map_err(|e| match e {
        crate::chat_service::ChatError::Unauthorized(m) => OpsError::Refused(m),
        e => failed(e),
    })?;
    Ok(id)
}

/// Whether agent `id`'s signed local-servers grant is on.
pub fn local_servers(svc: &ChatService, ws: Uuid, id: Uuid) -> bool {
    svc.sandbox_grants(ws).local_servers_granted(id)
}

/// Turn agent `id`'s local-servers grant on or off: the signed grants in
/// force with just that switch changed (the Owner's, with presence in a
/// shared workspace; authorized again on every device's ingest).
pub fn set_local_servers(svc: &mut ChatService, ws: Uuid, id: Uuid, on: bool) -> OpsResult<()> {
    let mut g = svc.sandbox_grants(ws);
    if g.local_servers_granted(id) == on {
        return Ok(());
    }
    let entry = g.agents.entry(id).or_default();
    entry.local_servers = on;
    if *entry == ligus_core::sandbox::AgentGrant::default() {
        g.agents.remove(&id);
    }
    svc.set_sandbox_grants(ws, g).map_err(|e| match e {
        crate::chat_service::ChatError::Unauthorized(m) => OpsError::Refused(m),
        e => failed(e),
    })
}

/// The provider kind a harness id runs on.
pub fn provider_of(harness: &str) -> Option<ModelProviderKind> {
    Some(match harness {
        "claude-code" => ModelProviderKind::ClaudeCode,
        "codex" => ModelProviderKind::Codex,
        "copilot" => ModelProviderKind::Copilot,
        "antigravity" => ModelProviderKind::Antigravity,
        "aider" => ModelProviderKind::Aider,
        "pi" => ModelProviderKind::Pi,
        "local" => ModelProviderKind::Ollama,
        "gateway" => ModelProviderKind::Custom,
        "anthropic" => ModelProviderKind::Anthropic,
        "openai" => ModelProviderKind::OpenAI,
        "openrouter" => ModelProviderKind::OpenRouter,
        _ => return None,
    })
}

/// The provider kind a runtime spec asks for: its wire name when it has
/// one (a gateway's follows the gateway's wire), else its harness's.
pub fn provider_of_spec(spec: &super::RuntimeSpec) -> Option<ModelProviderKind> {
    (!spec.provider.is_empty())
        .then(|| crate::host_offers::harness_kind(&spec.provider))
        .flatten()
        .or_else(|| provider_of(&spec.harness))
}

/// The harness id of a provider kind (the inverse of [`provider_of`] for
/// the kinds setup offers).
pub fn harness_of(kind: ModelProviderKind, gateway: bool) -> Option<&'static str> {
    Some(match kind {
        _ if gateway => "gateway",
        ModelProviderKind::ClaudeCode => "claude-code",
        ModelProviderKind::Codex => "codex",
        ModelProviderKind::Copilot => "copilot",
        ModelProviderKind::Antigravity => "antigravity",
        ModelProviderKind::Aider => "aider",
        ModelProviderKind::Pi => "pi",
        ModelProviderKind::Ollama => "local",
        ModelProviderKind::Anthropic => "anthropic",
        ModelProviderKind::OpenAI => "openai",
        ModelProviderKind::OpenRouter => "openrouter",
        _ => return None,
    })
}

/// The workspace runtimes an agent can name, as the engine sees them
/// (`shared`: other hosts can run them). Never a key: a hosted API's names
/// its secret reference, and a legacy inline key is left out.
pub fn workspace_runtimes(svc: &ChatService, ws: Uuid) -> Vec<super::RuntimeFact> {
    svc.list_workspace_runtimes(ws)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|r| {
            let secret_ref = match &r.credential {
                ligus_core::WorkspaceCredential::None => String::new(),
                ligus_core::WorkspaceCredential::SecretRef { secret_ref } => secret_ref.clone(),
                ligus_core::WorkspaceCredential::Inline {} => return None,
            };
            let gw = !r.gateway.trim().is_empty();
            let h = harness_of(r.provider, gw)?;
            Some(super::RuntimeFact {
                id: r.id.clone(),
                harness: h.into(),
                model: r.model.clone(),
                endpoint: if gw {
                    r.gateway.clone()
                } else if h == "local" || h == "openai" {
                    r.endpoint.clone()
                } else {
                    String::new()
                },
                shared: true,
                secret_ref,
                provider: crate::host_offers::harness_name(r.provider),
            })
        })
        .collect()
}

/// Define workspace runtime `spec` (on the log: an Admin's, with the
/// passkey on a shared workspace). Its harness follows the spec's provider
/// (for a gateway, the gateway's wire); a hosted API names its secret
/// reference, never a key.
pub fn add_workspace_runtime(svc: &mut ChatService, ws: Uuid, spec: &super::RuntimeSpec) -> OpsResult<()> {
    let kind = provider_of_spec(spec).ok_or_else(|| OpsError::Failed(format!("unknown harness {}", spec.harness)))?;
    let mut wr = ligus_core::WorkspaceRuntime::new(spec.id.as_str(), spec.name.as_str(), kind, spec.model.as_str());
    match spec.harness.as_str() {
        "gateway" => wr.gateway = spec.endpoint.clone(),
        "local" | "openai" => wr.endpoint = spec.endpoint.clone(),
        _ => {}
    }
    if !spec.secret_ref.is_empty() {
        wr.credential = ligus_core::WorkspaceCredential::SecretRef { secret_ref: spec.secret_ref.clone() };
    }
    svc.add_workspace_runtime(ws, wr).map_err(OpsError::from)
}

/// The sources the workspace's hosts list, one entry per host and offer,
/// with each one's readiness and models from the host's signed beat
/// (`status_of`, `online`). Only host records their own device signed are
/// read (`list_hosts`).
pub fn host_sources(
    svc: &ChatService,
    ws: Uuid,
    status_of: impl Fn(&str) -> Option<ligus_core::HostStatus>,
    online: impl Fn(&ligus_core::WorkspaceHost) -> bool,
) -> Vec<super::HostSourceFact> {
    let here = svc.device_id().to_string();
    let me = svc.author().id.clone();
    // A person's ids across their linked devices are one person.
    let links = svc.device_links(ws).unwrap_or_default();
    let mine = |owner: &str| !me.is_empty() && !owner.is_empty() && (owner == me || links.person(owner) == links.person(&me));
    let mut out = Vec::new();
    for h in svc.list_hosts(ws).unwrap_or_default() {
        let this = h.id == here;
        let status = if this { crate::host_offers::local_status() } else { status_of(&h.id) };
        let up = this || online(&h);
        for o in h.listed_offers() {
            let st = status.as_ref().and_then(|s| s.offer(&o.name));
            out.push(super::HostSourceFact {
                host_id: h.id.clone(),
                host_label: h.label.clone(),
                host_kind: match h.kind {
                    ligus_core::HostKind::Worker => "worker".into(),
                    _ => "device".into(),
                },
                this_device: this,
                mine: mine(&h.owner_actor_id),
                online: up,
                build: status.as_ref().map(|s| s.build.clone()).unwrap_or_default(),
                name: o.name.clone(),
                kind: o.kind.as_str().to_string(),
                harness: o.harness.clone(),
                wire: o.wire.clone(),
                ready: st.map(|s| s.ready),
                why: st.map(|s| s.why.clone()).unwrap_or_default(),
                models: st.map(|s| s.models.clone()).unwrap_or_default(),
                complete: st.is_some_and(|s| s.complete),
                os: status.as_ref().map(|s| s.os.clone()).unwrap_or_default(),
                sandbox: status.as_ref().map(|s| s.sandbox.clone()).unwrap_or_default(),
            });
        }
    }
    out
}

/// Every harness on this host: installed, version, sign-in (never a token).
/// `probe`: also confirm agy's sign-in with `agy models` (read-only).
pub fn harnesses(env: &DetectEnv, probe: bool) -> Vec<HarnessFact> {
    let mut out = Vec::new();
    let file_cli = |id: &str, label: &str, bin: &str, kind: ModelProviderKind, login: &str, install: &str| {
        let path = cli_detect::find_on_path(bin, &env.path);
        let signed = crate::executor::cli_home::expects_file_sign_in(kind, &env.home);
        HarnessFact {
            id: id.into(),
            label: label.into(),
            installed: path.is_some(),
            login: if path.is_none() {
                LoginState::Unknown
            } else if signed {
                LoginState::LoggedIn
            } else {
                LoginState::NotLoggedIn
            },
            login_detail: if signed { "signed in (credentials found)".into() } else { "no sign-in found".into() },
            login_command: login.into(),
            install_command: install.into(),
            version: path.as_deref().and_then(|p| version_of(p)),
        }
    };
    out.push(file_cli("claude-code", "Claude Code", "claude", ModelProviderKind::ClaudeCode, "claude", "npm install -g @anthropic-ai/claude-code"));
    out.push(file_cli("codex", "Codex", "codex", ModelProviderKind::Codex, "codex login", "npm install -g @openai/codex"));
    for c in cli_detect::detect_cli_agents(env, probe) {
        if !c.supported {
            continue;
        }
        out.push(HarnessFact {
            id: c.id,
            label: c.label,
            installed: c.installed,
            login: c.login,
            login_detail: c.login_detail,
            login_command: c.login_command,
            install_command: c.install_command,
            version: c.version,
        });
    }
    // Aider and Pi take a provider key from their own config: nothing to
    // sign in to here.
    for (id, label, bin, install) in [("aider", "Aider", "aider", "pipx install aider-chat"), ("pi", "Pi", "pi", "npm install -g @mariozechner/pi-coding-agent")] {
        let path = cli_detect::find_on_path(bin, &env.path);
        out.push(HarnessFact {
            id: id.into(),
            label: label.into(),
            installed: path.is_some(),
            login: LoginState::Unknown,
            login_detail: "uses its own provider key".into(),
            login_command: String::new(),
            install_command: install.into(),
            version: path.as_deref().and_then(|p| version_of(p)),
        });
    }
    out
}

fn version_of(p: &Path) -> Option<String> {
    let out = std::process::Command::new(p).arg("--version").stdin(std::process::Stdio::null()).output().ok()?;
    cli_detect::parse_version(&String::from_utf8_lossy(&out.stdout))
}

/// The models a harness offers. Claude Code: its aliases; agy, Copilot,
/// Codex: their own lists; a local endpoint: what it serves.
pub fn models(harness: &str, endpoint: &str, env: &DetectEnv) -> ModelList {
    match harness {
        "claude-code" => ModelList {
            models: ["sonnet", "opus", "haiku"].iter().map(|m| ModelOption::new(*m, None)).collect(),
            source: ModelSource::Aliases,
            complete: false,
            note: Some("aliases Claude Code always understands; leave empty for its default".into()),
            error: None,
        },
        "codex" | "copilot" | "antigravity" => {
            let kind = provider_of(harness).unwrap_or(ModelProviderKind::Codex);
            let bin = match harness {
                "antigravity" => "agy",
                h => h,
            };
            crate::model_catalog::cli_models(kind, bin, env)
        }
        "local" => {
            let req = crate::model_catalog::HttpListing { provider: ModelProviderKind::Ollama, endpoint: endpoint.to_string(), api_key: None };
            block_on(async move { tokio::time::timeout(Duration::from_secs(8), crate::model_catalog::http_models(req)).await })
                .and_then(Result::ok)
                .unwrap_or_else(|| ModelList { error: Some("didn't answer in 8 s".into()), ..ModelList::none("type a model name") })
        }
        _ => ModelList::none("type a model name"),
    }
}

// ── tool ────────────────────────────────────────────────────────────────────

/// Start the server under this host's agent sandbox and list its tools
/// (20 s at most). The spec is used as given (enabled for the handshake).
pub fn mcp_handshake(spec: &crate::mcp::McpServerSpec, token: Option<&Zeroizing<String>>) -> OpsResult<Vec<String>> {
    let mut spec = spec.clone();
    spec.enabled = true;
    spec.agents.clear();
    if let Some(t) = token {
        spec.auth = crate::mcp::normalize_bearer_token(t).map_err(OpsError::Failed)?;
    }
    let id = spec.id.clone();
    let reg = crate::mcp::McpRegistry::new(vec![spec]);
    let out = block_on(async move { tokio::time::timeout(Duration::from_secs(20), reg.list_tools(&id)).await });
    match out {
        Some(Ok(Ok(tools))) => Ok(tools.into_iter().map(|t| t.name).collect()),
        Some(Ok(Err(e))) => {
            let m = crate::secret_redact::redacted(&e.to_string());
            Err(if m.contains("connect") || m.contains("dns") || m.contains("timed out") { OpsError::Offline(m) } else { OpsError::Failed(m) })
        }
        Some(Err(_)) => Err(OpsError::Offline("the server didn't answer in 20 s".into())),
        None => Err(OpsError::Failed("couldn't run the handshake".into())),
    }
}

// ── folder ──────────────────────────────────────────────────────────────────

pub fn repos(svc: &ChatService, ws: Uuid) -> Vec<RepoFact> {
    let Ok(roster) = svc.workspace_roster(ws) else { return Vec::new() };
    let maps = svc.store().repo_mappings(ws).unwrap_or_default();
    crate::repos::live_repos(&roster)
        .into_iter()
        .map(|r| RepoFact {
            id: r.id.to_string(),
            canonical: r.canonical.clone(),
            display_name: r.display_name.clone(),
            default_branch: r.default_branch.clone(),
            bound_here: maps.iter().find(|m| m.repo_id == r.id).map(|m| m.path.display().to_string()),
        })
        .collect()
}

/// [`super::validate::inspect_folder`] with what the store knows: the
/// canonical name through this device's host aliases, whether another host
/// manages the checkout, and whether it is bound here already.
pub fn inspect_folder(svc: &ChatService, ws: Uuid, path: &str) -> FolderFact {
    let mut f = super::validate::inspect_folder(path);
    if !f.is_checkout {
        return f;
    }
    let p = crate::repos::git::canonical(Path::new(path.trim()));
    let roster = svc.workspace_roster(ws).ok();
    let aliases = crate::repos::aliases(svc.store(), ws, roster.as_ref());
    if let Some((c, _)) = crate::repos::git::suggested_canonical(&p, &aliases.all_hosts()) {
        f.canonical = Some(c);
    }
    f.managed_elsewhere = crate::repos::marker::managed_elsewhere(&p, svc.device_id());
    f.bound_to = svc.store().repo_mappings(ws).unwrap_or_default().into_iter().find(|m| m.path == p).map(|m| m.repo_id.to_string());
    f
}

pub fn add_repo(svc: &mut ChatService, ws: Uuid, f: &FolderFact, display_name: &str, default_branch: &str) -> OpsResult<String> {
    let input = f.canonical.clone().or_else(|| f.root_commit.as_ref().map(|r| format!("local:{r}"))).ok_or_else(|| failed("that checkout has no remote and no commit"))?;
    let kind = ligus_forge::conn::known_kind(input.split('/').next().unwrap_or("")).map(|(k, _)| k.as_str().to_string()).unwrap_or_default();
    svc.add_workspace_repo(ws, &input, display_name, &kind, default_branch, f.root_commit.clone())
        .map(|r| r.id.to_string())
        .map_err(|e| match e {
            crate::chat_service::ChatError::Unauthorized(m) => OpsError::Refused(m),
            e => failed(e),
        })
}

pub fn bind_folder(svc: &ChatService, ws: Uuid, host_label: &str, repo_id: &str, path: &str) -> OpsResult<()> {
    let id = Uuid::parse_str(repo_id).map_err(failed)?;
    let roster = svc.workspace_roster(ws).map_err(failed)?;
    let repo = crate::repos::live_repos(&roster).into_iter().find(|r| r.id == id).ok_or_else(|| failed("that repository isn't in the workspace"))?;
    crate::repos::bind(svc.store(), svc.device_id(), host_label, ws, &repo, Path::new(path.trim()), CheckoutSource::Bound).map(|_| ()).map_err(failed)
}

/// "Start with a scratch repo" for a person's own device: see
/// [`crate::repos::scratch_host::create`]. `default_root` is the host's
/// `<data dir>/scratch`; `forbidden` the folders a scratch root may never be in.
pub fn create_scratch(
    svc: &mut ChatService,
    ws: Uuid,
    host_label: &str,
    default_root: &Path,
    forbidden: &[std::path::PathBuf],
    name: &str,
) -> OpsResult<(String, String)> {
    let settings = crate::repos::scratch::settings(svc.store(), default_root);
    crate::repos::scratch_host::create(svc, ws, None, &settings, forbidden, name, host_label)
        .map(|(e, r)| (r.id.to_string(), e.path.display().to_string()))
        .map_err(|e| match e {
            crate::repos::scratch_host::HostError::Refused(m) => OpsError::Refused(m),
            e => failed(e),
        })
}

// ── box, phone, invite ──────────────────────────────────────────────────────

pub fn hosts(svc: &ChatService, ws: Uuid) -> Vec<HostFact> {
    let now = time::OffsetDateTime::now_utc();
    svc.list_hosts(ws)
        .unwrap_or_default()
        .into_iter()
        .map(|h| {
            let seen = h.last_seen.inner();
            HostFact {
                id: h.id,
                kind: match h.kind {
                    ligus_core::HostKind::Worker => "worker".into(),
                    _ => "device".into(),
                },
                label: h.label,
                online: Some((now - seen).whole_seconds() < 300),
            }
        })
        .collect()
}

/// The person invites this workspace issued and whether each was used.
pub fn invites(svc: &ChatService, ws: Uuid) -> Vec<InviteFact> {
    let Some(config) = svc.load_in(ws, workspace_config_session_id(ws)).ok().flatten() else { return Vec::new() };
    config
        .guards
        .invite_keys
        .keys()
        .map(|id| InviteFact { id: *id, role: "contributor".into(), created_ms: 0, used: config.guards.used_invites.contains(id), closed: false })
        .collect()
}

// ── relay ───────────────────────────────────────────────────────────────────

/// One probe of `url` for workspace `room` (10 s at most).
pub fn probe_relay(url: &str, token: Option<&Zeroizing<String>>, room: &str) -> ProbeFact {
    let client = crate::relay_client::RelayClient::new(url.trim()).with_auth(token.map(|t| t.to_string()));
    let room = room.to_string();
    let out = block_on(async move { tokio::time::timeout(Duration::from_secs(10), client.probe(&room)).await });
    match out {
        Some(Ok(crate::relay_client::RelayProbe::Ok)) => ProbeFact::Ok,
        Some(Ok(crate::relay_client::RelayProbe::Unauthorized)) => ProbeFact::Unauthorized,
        Some(Ok(crate::relay_client::RelayProbe::HttpStatus(s))) => ProbeFact::HttpStatus(s),
        Some(Ok(crate::relay_client::RelayProbe::Unreachable(why))) => ProbeFact::Unreachable(crate::secret_redact::redacted(&why)),
        Some(Err(_)) => ProbeFact::Unreachable("no answer in 10 s".into()),
        None => ProbeFact::Unreachable("couldn't probe".into()),
    }
}

// ── test turn ───────────────────────────────────────────────────────────────

/// One short turn through the real dispatch path ("Reply with exactly
/// PINGOK"), 45 s at most (`LIGUS_RUNTIME_TEST_TIMEOUT_SECS`). The desktop's
/// runtime Test and the agent flow's test turn.
pub async fn ping(runtime: &crate::provider::ResolvedRuntime, workspace_root: Option<&str>) -> super::TestTurn {
    ping_with(runtime, workspace_root, false).await
}

/// [`ping`] for an agent whose local-servers grant is `local_servers` (agy's
/// test turn needs it: its helper server). Read-only, closed egress but the
/// model, no shell, as any CLI run outside a turn.
pub async fn ping_with(runtime: &crate::provider::ResolvedRuntime, workspace_root: Option<&str>, local_servers: bool) -> super::TestTurn {
    let mut policy = crate::executor::TurnPolicy::outside_turn(crate::executor::HostKind::Desktop);
    policy.grants.local_servers = local_servers;
    crate::executor::with_turn(policy, ping_inner(runtime, workspace_root)).await
}

async fn ping_inner(runtime: &crate::provider::ResolvedRuntime, workspace_root: Option<&str>) -> super::TestTurn {
    let turns = vec![crate::provider::ChatTurn::user("Reply with exactly the token: PINGOK")];
    let system = "You are a connectivity probe. Reply with exactly PINGOK and nothing else.";
    let timeout = Duration::from_secs(ligus_core::names::var("LIGUS_RUNTIME_TEST_TIMEOUT_SECS").ok().and_then(|v| v.parse().ok()).unwrap_or(45));
    let start = std::time::Instant::now();
    let fut = crate::provider::dispatch::stream(runtime, Some(system), &turns, workspace_root, &[], 32, |_| {}, |_| {});
    let out = tokio::time::timeout(timeout, fut).await;
    let latency_ms = start.elapsed().as_millis() as u64;
    let (ok, detail) = match out {
        Ok(Ok(reply)) if !reply.trim().is_empty() => (true, reply.trim().chars().take(80).collect()),
        Ok(Ok(_)) => (false, "the reply was empty".to_string()),
        Ok(Err(e)) => (false, crate::secret_redact::redacted(&format!("{e:#}")).chars().take(200).collect()),
        Err(_) => (false, format!("no reply in {} s", timeout.as_secs())),
    };
    super::TestTurn { ok, latency_ms, detail }
}

/// This person's paired phones in the workspace (not revoked), by
/// fingerprint.
pub fn phones(svc: &ChatService, ws: Uuid) -> Vec<String> {
    let phone_ids: std::collections::HashSet<Uuid> = svc
        .store()
        .load_config(ws, None, None)
        .map(|(_, t)| t.current().devices.iter().filter(|(_, d)| d.phone).map(|(id, _)| *id).collect())
        .unwrap_or_default();
    let mut out: Vec<String> = svc
        .own_devices(ws)
        .unwrap_or_default()
        .into_iter()
        .filter(|d| !d.revoked && phone_ids.contains(&d.device_id))
        .map(|d| d.fingerprint)
        .collect();
    out.sort();
    out.dedup();
    out
}
