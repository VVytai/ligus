//! A turn's access-card setup (agent access requests): the live grant list
//! its egress proxies share, the chat grants in force that start it off,
//! and what the Ligus server needs to judge a request
//! ([`crate::ligus_mcp::TurnAccess`]).

use ligus_core::flow;
use ligus_core::ChatSession;
use uuid::Uuid;

use super::{locked, Responder, TurnHost};
use crate::egress::{EgressPreset, HostPort, LiveGrants};
use crate::executor::TurnPolicy;
use crate::ligus_mcp::access::item_hosts;
use crate::ligus_mcp::TurnAccess;

/// Set up `policy`'s live grants for a turn and say what it already
/// reaches. The caller checked that the envelope is open and untightened.
#[allow(clippy::too_many_arguments)]
pub(super) fn begin<H: TurnHost>(
    host: &H,
    policy: &mut TurnPolicy,
    session: &ChatSession,
    workspace_id: Uuid,
    chat_id: Uuid,
    reply_to: Option<Uuid>,
    responder: &Responder,
    shell: bool,
) -> TurnAccess {
    let live = LiveGrants::new();
    let provider = responder.runtime.provider;
    let agent_key = flow::agent_key(responder.agent_id);
    let accept = host.accept_access_grants();
    let mut seeded: Vec<(Uuid, Vec<HostPort>)> = Vec::new();
    let mut lines: Vec<String> = Vec::new();
    {
        let svc = locked(host);
        let people = reply_to.and_then(|t| svc.trigger_people_in(workspace_id, chat_id, t).ok().flatten()).unwrap_or_default();
        let grants = svc.access_in_force(workspace_id, chat_id, &agent_key, &people, flow::now_ms()).unwrap_or_default();
        for g in grants {
            // This host's policy, now: someone else's grant applies only
            // while the host's person accepts them.
            if !(accept || svc.access_host_is_own(session, &g.grantor, responder.agent_id)) {
                continue;
            }
            let hosts = item_hosts(&g.items);
            if hosts.is_empty() {
                continue;
            }
            live.add(hosts.iter().cloned());
            seeded.push((g.ask_id, hosts));
            lines.extend(g.items.iter().map(|i| i.line()));
        }
    }
    if !lines.is_empty() {
        lines.dedup();
        let note = format!("Access allowed for this chat applies to this turn: {}", lines.join("; "));
        if let Err(e) = locked(host).post_system_note(chat_id, workspace_id, note) {
            tracing::warn!(target: "dispatch", "couldn't note the access in force: {e}");
        }
        host.changed();
    }
    policy.access = Some(live.clone());
    let presets = presets_for(policy, provider);
    TurnAccess {
        live,
        allowed: allowed_hosts(policy, &presets),
        presets,
        mcp_ids: policy.mcp_ids.clone(),
        shell,
        github_login: policy.github_login,
        provider,
        trigger: reply_to,
        accept_from_others: accept,
        seeded,
    }
}

/// The presets in force for a turn of `provider` (the chat's and this
/// device's own).
fn presets_for(policy: &TurnPolicy, provider: ligus_core::ModelProviderKind) -> Vec<EgressPreset> {
    let mut v: Vec<EgressPreset> = policy
        .egress_presets
        .iter()
        .chain(crate::executor::host_paths().egress_presets.iter())
        .copied()
        .filter(|p| p.only_for().is_none_or(|k| k == provider))
        .collect();
    v.sort();
    v.dedup();
    v
}

/// The web hosts (443) the turn reaches already: its presets, this
/// device's own extra hosts, the links its person sent, GitHub with the
/// device's login, and the chat's MCP servers.
fn allowed_hosts(policy: &TurnPolicy, presets: &[EgressPreset]) -> Vec<HostPort> {
    let mut v: Vec<HostPort> = presets.iter().flat_map(|p| p.hosts()).collect();
    v.extend(crate::executor::host_paths().extra_egress.iter().filter(|h| h.port == 443 && !h.is_loopback()).cloned());
    v.extend(crate::egress::linked_allow(&policy.linked_hosts));
    if policy.github_login {
        v.extend(crate::github_login::TOKEN_HOSTS.iter().map(|h| HostPort::new(*h, 443)));
        v.extend(EgressPreset::Github.hosts());
    }
    v.extend(policy.mcp_hosts.iter().cloned());
    v.sort();
    v.dedup();
    v
}
