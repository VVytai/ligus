//! Access a person gives a turn: links they sent (exactly those hosts and
//! their `www.` twins, public addresses only) and this device's GitHub login.
//! Both are for the turn's agent and its commands only, and only under an
//! open, untightened envelope.

use super::*;
use ligus_core::sandbox::TightenedBy;

fn plan(purpose: Purpose, envelope: &SandboxEnvelope, linked: &[String], github: bool, presets: &[EgressPreset]) -> EnforcementPlan {
    plan_granted(purpose, envelope, linked, github, presets, false)
}

fn plan_granted(purpose: Purpose, envelope: &SandboxEnvelope, linked: &[String], github: bool, presets: &[EgressPreset], granted: bool) -> EnforcementPlan {
    EnvelopeEnforcer::plan(&PlanInputs {
        host: HostKind::Desktop,
        envelope,
        purpose,
        gate: &GatePlan::Full,
        worktree: Path::new("/repo"),
        worktree_is_isolated: true,
        write_capable: true,
        tmp: Path::new("/tmp/t"),
        home: Path::new("/home/u"),
        host_paths: &HostPaths::default(),
        mcp_hosts: &[],
        mcp_ids: &[],
        model_base_url: None,
        extra_env: &[],
        provider_key: None,
        model_provider_id: None,
        envelope_args: &[],
        ligus_mcp_socket: None,
        egress_presets: presets,
        cli_home: None,
        gateway: None,
        turn_home: None,
        grants: &Default::default(),
        extra_home_read: &[],
        user_config: false,
        linked_hosts: linked,
        github_login: github,
        granted,
    })
}

fn allow(p: &EnforcementPlan) -> Vec<HostPort> {
    match &p.egress {
        EgressPlan::Proxy { allow } => allow.clone(),
        _ => Vec::new(),
    }
}

const AGENT: Purpose = Purpose::Agent(ModelProviderKind::ClaudeCode);

#[test]
fn linked_hosts_reach_the_agent_and_its_commands_only() {
    let open = SandboxEnvelope::workspace_default();
    let linked = vec!["amazon.com".to_string()];
    for purpose in [AGENT, Purpose::Tool] {
        let p = plan(purpose, &open, &linked, false, &[]);
        let a = allow(&p);
        assert!(a.contains(&HostPort::new("amazon.com", 443)) && a.contains(&HostPort::new("www.amazon.com", 443)), "{purpose:?} {a:?}");
        assert!(!a.contains(&HostPort::new("amazon.com", 80)));
        assert_eq!(p.linked, vec![HostPort::new("amazon.com", 443), HostPort::new("www.amazon.com", 443)], "public-only entries");
    }
    // A proposal's pre-flight test and an MCP server never get them.
    let pre = plan(Purpose::Preflight, &open, &linked, true, &[]);
    assert!(allow(&pre).is_empty() && pre.linked.is_empty() && !pre.github_login);
    let mcp = plan(Purpose::McpServer, &open, &linked, true, &[]);
    assert!(mcp.linked.is_empty() && !mcp.github_login);
}

#[test]
fn dearth_mode_and_lockdown_ignore_links_and_the_github_login() {
    let linked = vec!["amazon.com".to_string()];
    let dearth = SandboxEnvelope::workspace_default().tighten(TightenedBy::Dearth, EgressPolicy::AllowList { mcp_servers: vec![] }, false);
    let lockdown = SandboxEnvelope::workspace_default().tighten(TightenedBy::Lockdown, EgressPolicy::Closed, true);
    for env in [&dearth, &lockdown] {
        for purpose in [AGENT, Purpose::Tool] {
            let p = plan(purpose, env, &linked, true, &[EgressPreset::Github]);
            let a = allow(&p);
            assert!(!a.iter().any(|h| h.host.contains("amazon") || h.host.contains("github")), "{a:?}");
            assert!(p.linked.is_empty() && !p.github_login);
        }
    }
}

#[test]
fn github_login_adds_the_github_hosts() {
    let open = SandboxEnvelope::workspace_default();
    let p = plan(AGENT, &open, &[], true, &[]);
    assert!(p.github_login);
    let a = allow(&p);
    for h in crate::github_login::TOKEN_HOSTS.iter().chain(EgressPreset::Github.host_names()) {
        assert!(a.contains(&HostPort::new(*h, 443)), "{h}");
    }
    let off = plan(AGENT, &open, &[], false, &[]);
    assert!(!off.github_login && !allow(&off).contains(&HostPort::new("api.github.com", 443)));
}

/// A linked host that something else already allows (a preset) isn't
/// public-only: the preset's rule applies to it.
#[test]
fn linked_hosts_already_allowed_are_not_narrowed() {
    let open = SandboxEnvelope::workspace_default();
    let p = plan(AGENT, &open, &["github.com".to_string(), "example.org".to_string()], false, &[EgressPreset::Github]);
    assert!(!p.linked.contains(&HostPort::new("github.com", 443)));
    assert!(p.linked.contains(&HostPort::new("example.org", 443)));
}

/// The `github` preset is GitHub alone; `package-registries` still covers it.
#[test]
fn github_preset_is_split_out_of_package_registries() {
    let gh = EgressPreset::Github.host_names();
    assert!(gh.contains(&"api.github.com") && gh.contains(&"raw.githubusercontent.com"));
    assert!(!gh.iter().any(|h| h.contains("npmjs") || h.contains("pypi") || h.contains("crates")));
    let pr = EgressPreset::PackageRegistries.host_names();
    assert!(gh.iter().all(|h| pr.contains(h)), "package-registries keeps GitHub");
    assert_eq!(EgressPreset::parse("github"), Some(EgressPreset::Github));
}

/// Access-card grants (live, public-only) reach the turn's agent and its
/// commands, through a proxy even when nothing else widens a command, and
/// never a pre-flight test, an MCP server or a tightened envelope.
#[test]
fn access_card_grants_reach_the_agent_and_its_commands_only() {
    let open = SandboxEnvelope::workspace_default();
    for purpose in [AGENT, Purpose::Tool] {
        let p = plan_granted(purpose, &open, &[], false, &[], true);
        assert!(p.granted && matches!(p.egress, EgressPlan::Proxy { .. }), "{purpose:?}");
    }
    assert!(!plan_granted(Purpose::Tool, &open, &[], false, &[], false).granted);
    assert!(matches!(plan_granted(Purpose::Tool, &open, &[], false, &[], false).egress, EgressPlan::Closed), "no grants: a command keeps no network");
    for purpose in [Purpose::Preflight, Purpose::McpServer] {
        assert!(!plan_granted(purpose, &open, &[], false, &[], true).granted, "{purpose:?}");
    }
    let locked = SandboxEnvelope::workspace_default().tighten(TightenedBy::Lockdown, ligus_core::sandbox::EgressPolicy::Closed, false);
    assert!(!plan_granted(AGENT, &locked, &[], false, &[], true).granted, "a lockdown wins");
    let open_but_tightened = SandboxEnvelope::workspace_default().tighten(TightenedBy::Lockdown, ligus_core::sandbox::EgressPolicy::Open, false);
    assert!(!plan_granted(AGENT, &open_but_tightened, &[], false, &[], true).granted, "tightened: no grants");
}
