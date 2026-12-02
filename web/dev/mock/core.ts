// Dev-only stand-in for @tauri-apps/api/core (see vite.mock.config.ts): a
// canned backend so the UI can be previewed and screenshotted in a browser.
// Never imported by the production build.
//
// Scenario knobs (URL query): ?scenario=onboarding|empty|default
//   &dearth=1 (Guarded mode on)  &admins=1 (one Admin)  &lockdown=1 (open chat locked down)
//   &loading=1 (every call hangs) &error=1 (every list call fails)
//   &inbox=1 (an agent question, an invite, a box request, repo commands
//   to enable and changed sandbox grants, for the Inbox)
//   &runtime=rt-copilot (the open chat's runtime) &chatmodel=gpt-5.3-codex
//   (a model picked for the Copilot runtime) &modelproblem=1 (Copilot's
//   model failed as unavailable: the composer's one-line note)
//   &noagents=1 (no agents, MCP servers or hosts: the panes' Set up actions)
//   &scratch=1 (scratch repositories: the open chat works in one that is
//   inside its removal notice; Settings → Repositories lists three)
//   &asks=question|grant|quorum|waiting|settled|all (agents' decision cards
//   in the open chat, and their Inbox rows)
//   &approvals=box|computer|contested|several|mismatch (code-match approval
//   requests in the Inbox; dev/mock/approvals.ts)
import * as fx from "./fixtures";
import { setupMock } from "./setup";
import { approvalsMock } from "./approvals";
import { linkMock } from "./link";

const params = new URLSearchParams(window.location.search);
const scenario = params.get("scenario") ?? "default";
const flags = {
  dearth: params.get("dearth") === "1",
  oneAdmin: params.get("admins") === "1",
  lockdown: params.get("lockdown") === "1",
  loading: params.get("loading") === "1",
  error: params.get("error") === "1",
  inbox: params.get("inbox") === "1",
  modelProblem: params.get("modelproblem") === "1",
  noAgents: params.get("noagents") === "1",
  // You on another computer (lt joined with an invite) and revoked devices.
  devices: params.get("devices") === "1",
  scratch: params.get("scratch") === "1",
  // An older workspace whose Owner may switch to rules 3 (identity model v2).
  rules3: params.get("rules3") === "1",
  empty: scenario === "empty" || scenario === "onboarding",
  asks: params.get("asks") ?? "",
  // This device's person turned the sandbox off (`&unsandboxed=1`).
  unsandboxed: params.get("unsandboxed") === "1",
  // A relay without membership checks (People shows its "?" by the title).
  relayOff: params.get("relay") === "off",
};

type Args = Record<string, unknown> | undefined;

// Archive and hide-for-me (proposal archiving): what the session changed.
const archiveState: Record<string, boolean> = {};
const hiddenState: Record<string, boolean> = {};
let archiveDays: number | null = 7;

// The chat model picker's state (per runtime, like the device's settings).
const chatModels: Record<string, string> = params.get("chatmodel") ? { "rt-copilot": params.get("chatmodel")! } : {};
const chatRuntimes: Record<string, string> = {};
function chatRuntime(sid: string): string {
  return chatRuntimes[sid] ?? params.get("runtime") ?? "rt-claude";
}

function handle(cmd: string, args: Args): unknown {
  const sid = (args?.sessionId as string) ?? "";
  const setup = setupMock(cmd, args);
  if (setup.handled) return setup.value;
  const approvals = approvalsMock(cmd, args);
  if (approvals.handled) return approvals.value;
  const link = linkMock(cmd, args);
  if (link.handled) return link.value;
  switch (cmd) {
    case "export_theme":
      return `/Users/you/Downloads/${String(args?.fileName ?? "theme.toml")}`;
    case "get_app_info":
      return { name: "Ligus", coreVersion: "0.1.0", buildProfile: "debug" };
    case "get_app_settings":
      return fx.settings(scenario === "onboarding");
    case "list_workspaces":
      return fx.workspaces;
    case "list_runtimes":
      return fx.runtimes;
    case "list_chats":
      return flags.empty ? [] : fx.chats;
    case "list_channels":
      return flags.empty ? [] : fx.channels;
    case "get_chat":
      return flags.empty ? null : { ...fx.chatSession(sid), runtimeId: chatRuntime(sid) };
    case "get_context_telemetry":
      return flags.empty ? null : fx.telemetry(sid);
    case "sync_status":
      return fx.syncStatus;
    case "get_git_status":
      return { branch: "main", dirtyCount: 3 };
    case "get_workspace_diffs":
      return flags.empty ? [] : fx.diffs;
    case "get_file_diff_sides":
      return fx.fileDiffSides(String(args?.path ?? ""));
    case "list_workspace_repos":
      return flags.scratch ? { ...fx.workspaceRepos, repos: [...fx.workspaceRepos.repos, fx.scratchWorkspaceRepo] } : fx.workspaceRepos;
    case "chat_workspace_repo":
      return flags.scratch && sid === "chat-1" ? fx.scratchChatRepo : null;
    case "list_scratch_repos":
    case "set_scratch_settings":
      return fx.scratchRepos(flags.scratch);
    case "create_scratch_repo":
      return { ...fx.scratchEntry({ id: "sc-new", name: "scratch-9b7c1d2e", folder: "scratch-9b7c1d2e", notice: false }), repoId: "repo-scratch-new" };
    case "keep_scratch_repo":
      return { ...fx.scratchEntry({ state: "kept", path: String(args?.path ?? ""), removeAt: null, notice: false }), workspaceFlagDropped: true };
    case "publish_scratch_repo":
      return { url: `https://github.com/${String(args?.owner)}/${String(args?.name)}`, private: true };
    case "remove_scratch_repo":
      return null;
    case "memory_view":
      return fx.memoryView(String(args?.query ?? ""));
    case "task_state":
      return [];
    case "list_agents":
      return flags.noAgents ? [] : fx.agents;
    case "set_agent_access":
      return null;
    case "get_agent_usage":
      return fx.agentUsage(String(args?.agentId ?? ""));
    case "list_members":
      return flags.devices ? [...fx.members, fx.ltMember] : fx.members;
    case "workspace_members":
      return fx.serverMembers;
    case "relay_membership_status":
      if (flags.relayOff) return { state: "off", members: [], identified: false, community: true };
      return { state: fx.serverMembers.length ? "claimed" : "unclaimed", members: fx.serverMembers, identified: false, community: true };
    case "presence_list":
      return fx.presence;
    case "get_share_typing":
      return true;
    case "set_share_typing":
      return null;
    case "get_primary_open_to_members":
      return false;
    case "set_primary_open_to_members":
      return null;
    case "list_proposals":
      return flags.empty ? [] : fx.proposalsWithArchive(archiveState, hiddenState);
    case "dismiss_proposals": {
      const ids = (args?.proposalIds as string[]) ?? [];
      for (const id of ids) archiveState[id] = Boolean(args?.dismissed);
      return ids.length;
    }
    case "hide_proposals": {
      for (const id of (args?.proposalIds as string[]) ?? []) hiddenState[id] = Boolean(args?.hidden);
      return null;
    }
    case "list_archived_proposals":
      return flags.empty ? [] : fx.archivedProposals(archiveState, hiddenState);
    case "proposal_archive_days":
      return { days: archiveDays, canEdit: true };
    case "set_proposal_archive_days":
      archiveDays = Number(args?.days ?? 0) || null;
      return null;
    case "list_proposal_sets":
      return flags.empty ? [] : fx.proposalSets;
    case "list_skills":
      return fx.skills;
    case "list_mcp_servers":
      return flags.noAgents ? [] : fx.mcpServers;
    case "list_vaults":
      return fx.vaults;
    case "list_workflows":
      return fx.workflows;
    case "list_workflow_runs":
      return fx.workflowRuns;
    case "list_queued_work":
      return fx.queuedWork;
    case "list_chat_attention":
      return flags.empty ? [] : fx.chatAttention;
    case "list_workspace_hosts":
      return flags.noAgents ? [] : flags.devices ? [...fx.hosts, fx.ltHost] : fx.hosts;
    case "list_mention_states":
    case "list_all_mention_states":
      return [];
    case "get_workspace_trust":
    case "set_workspace_trust":
    case "trust_workspace":
      return { root: "/mock/repo", items: [] };
    case "get_sandbox_policy":
      return {
        policies: [
          {
            runtime: "ClaudeCode",
            tier: "seatbelt",
            home: "/Users/mock",
            entries: [
              { path: "<the turn's worktree>", access: "read-write", why: "the turn's own checkout (.git and the protected config read-only)" },
              { path: "<the turn's scratch dir and home>", access: "read-write", why: "TMPDIR and HOME for this turn; removed when it ends" },
              { path: "/Users/mock/.cargo/bin", access: "read", why: "toolchain: rustup proxies and cargo-installed tools" },
              { path: "/Users/mock", access: "denied", why: "your home dir: everything not listed above" },
              { path: "/Users/mock/.ssh", access: "denied", why: "credentials (never opened by a signed grant)" },
            ],
            shell: "the workspace Owner's turns only (the device owner's in the local workspace); other members' turns run without it",
            localServers: "off: no listening sockets and no connections to this machine's other servers (the Owner can turn it on for one agent)",
          },
        ],
        grants: {},
        agents: [{ id: "00000000-0000-4000-8000-0000000000a1", name: "coder", runtime: "ClaudeCode" }],
        canEditPaths: true,
        canEditShell: true,
        local: false,
        appliesHere: true,
        appliesByDefault: true,
        appliesSetting: null,
        appliesWhy: "applied: this device is the workspace Owner's (the default)",
        changed: false,
      };
    case "set_sandbox_grants":
    case "set_sandbox_grants_here":
    case "ack_sandbox_grants":
      return null;
    case "get_sandbox_switch":
    case "set_sandbox_switch":
    case "set_unsandboxed_turns_rule":
      return {
        unsandboxed: flags.unsandboxed,
        keep: false,
        sharedWorkspaces: false,
        setAt: flags.unsandboxed ? "2026-12-01T09:30:00Z" : "",
        via: flags.unsandboxed ? "touch-id" : "",
        guard: "data-dir-guard",
        tier: "seatbelt",
        warning:
          "Agents will run without the sandbox on this Mac. Your own agents, in turns you start, could read and change any of your files, use your keychain and logins, reach your network and other machines, and leave programs running after the turn. Ligus keeps its own keys and database out of their reach on this Mac. Agents still can't commit, and their edits still come back as proposals. Other people's agents, and turns other people start, always stay sandboxed. Turn this on only for agents and repositories you trust.",
        deviceHasSharedWorkspace: true,
        limit: "",
        presence: "touch-id",
        workspaceRule: "allowed",
        canSetRule: true,
        solo: false,
        reminderDue: false,
        resetNote: "",
      };
    case "ack_sandbox_reminder":
      return null;
    case "get_dearth_state":
      return { ...fx.dearth(flags.dearth), adminCount: flags.oneAdmin ? 1 : 2 };
    case "get_egress_presets":
      return {
        available: [
          {
            name: "package-registries",
            label: "Package registries",
            hosts: ["registry.npmjs.org", "crates.io", "static.crates.io", "index.crates.io", "pypi.org", "files.pythonhosted.org", "github.com", "api.github.com", "codeload.github.com", "objects.githubusercontent.com", "raw.githubusercontent.com"],
          },
          { name: "claude-connectors", label: "Claude connectors", hosts: ["mcp-proxy.anthropic.com"] },
        ],
        workspace: [],
        chat: null,
        host: [],
        restrictedBy: flags.lockdown ? "lockdown" : flags.dearth ? "dearth" : "",
      };
    case "set_workspace_egress_presets":
    case "set_chat_egress_presets":
    case "set_workspace_cli_user_config":
      return null;
    case "get_workspace_cli_user_config":
      return false;
    case "get_chat_lockdown":
      return fx.lockdown(flags.lockdown);
    case "list_guard_signals":
      return fx.guardSignals;
    case "get_hygiene_report":
    case "run_hygiene_now":
      return fx.hygiene;
    case "get_throttle_state":
      return fx.throttle;
    case "growth_suggestions":
      return fx.growth;
    case "flow_get_settings":
      return fx.flowSettings;
    case "flow_set_settings":
      return args?.settings;
    case "flow_handoffs":
      return flags.empty ? [] : fx.handoffs;
    case "flow_routing_report":
      return fx.routing;
    case "flow_queue_report":
      return fx.queue;
    case "flow_marks":
      return fx.marks;
    case "flow_zones":
      return fx.zones;
    case "flow_roster":
      return fx.roster;
    case "flow_board":
      return fx.board;
    case "flow_home":
      return fx.home;
    case "get_connection_settings":
      return fx.connection;
    case "get_agent_tool_settings":
      return { enabled: true, writeInPlace: false, runCommand: true };
    case "get_retrieval_settings":
      return { embedUrl: "", embedModel: "", rerankUrl: "", rerankModel: "", topK: 8, candidates: 40 };
    case "get_context_commands":
      return { summarizePrompt: "", compactPrompt: "", defaultPrompt: "Summarize the conversation so far." };
    case "get_utility_runtime":
      return null;
    case "list_providers":
      return fx.providers;
    case "list_provider_presets":
      return [];
    case "detect_cli_runtimes":
      return fx.clis;
    case "detect_providers":
      return [];
    case "detect_environment":
      return { claudeCode: true, codex: false, ollama: true, anthropicEnv: false, openaiEnv: false, gitName: "Zaz", gitEmail: "zaz@example.com" };
    case "my_profile":
      return { accountId: "6f1c2d3e-8a7b-4c1d-9e0f-112233445566", displayName: profile.name, avatarUrl: profile.avatar, safetyCode: "3f2a 91c0 77de 0b14 c2e8 5a6f 9d31 e047", gitEmail: "zaz@example.com" };
    case "set_display_name":
      profile.name = String(args?.name ?? profile.name);
      return null;
    case "set_avatar":
      profile.avatar = (args?.avatar as string | null) ?? null;
      return null;
    case "first_run_workspace":
      return { id: "ws-first", name: String(args?.name ?? "My workspace"), kind: "room", active: true, iconUrl: null };
    case "recovery_key_create":
      return "orbit maple harbor velvet canyon ember lattice quill meadow pilot raven sable tundra violet willow amber cobalt delta fjord garnet hazel indigo juniper kestrel";
    case "invite_link_hint":
      return false;
    case "security_status":
      return {
        // The first run (?scenario=onboarding) starts with no passkey yet.
        passkeys: flags.empty ? [] : [{ credentialId: "pk1", recovery: false }, { credentialId: "rk1", recovery: true }],
        rules: flags.rules3 ? 2 : 3,
        keyVersion: 2,
        secretBackend: "keychain",
        deviceConfirmed: true,
        isOwner: true,
        rules3Gaps: flags.rules3 ? ["Theo's phone 3c1e0f2a would stop counting until it confirms"] : [],
      };
    case "list_co_members":
      return [
        { accountId: "a1b2c3d4-0000-4000-8000-000000000002", displayName: "Maya", avatarUrl: null, safetyCode: "b7e1 04aa 3c9f 6d20 18ee 7f45 a0c3 5b92", keyConflict: false, devices: 2, workspaces: [{ id: "w-bees", name: "Bees" }], dmWorkspaceId: null, links: [{ provider: "forgejo", host: "codeberg.org", handle: "maya", subjectId: "48213", status: null }] },
        { accountId: "a1b2c3d4-0000-4000-8000-000000000003", displayName: "Theo", avatarUrl: null, safetyCode: "0c4d 8e21 f9a7 3b56 e102 4d8c 77a9 1f30", keyConflict: false, devices: 1, workspaces: [{ id: "w-bees", name: "Bees" }], dmWorkspaceId: null },
      ];
    case "list_dms":
      return [];
    case "my_identity_links":
      return [
        { linkId: "l-1", provider: "github", host: "github.com", handle: "zaz", subjectId: "1234567", method: "sshSig", issuedAt: "2026-11-14T12:00:00Z", expiresAt: "2027-11-14T12:00:00Z", workspaces: [{ id: "w-bees", name: "Bees" }], discoverable: false, status: { state: "verified", checkedAt: "2026-11-14T12:00:00Z", handle: "zaz" } },
      ];
    case "identity_link_statuses":
      return [
        { linkId: "l-2", provider: "forgejo", host: "codeberg.org", handle: "maya", subjectId: "48213", method: "sshSig", issuedAt: "2026-11-01T12:00:00Z", expiresAt: "2027-11-01T12:00:00Z", workspaces: [{ id: "w-bees", name: "Bees" }], discoverable: false, status: { state: "verified", checkedAt: "2026-11-14T12:00:00Z", handle: "maya" } },
      ];
    case "identity_link_settings":
      return { checkForges: true, forges: [] };
    case "list_pending_invites":
      return { contacts: "on", invites: [] };
    case "list_schedules":
      return fx.schedules;
    case "list_runtime_models": {
      const rid = String(args?.runtimeId ?? "");
      const l = fx.runtimeModels[rid] ?? { models: [], source: "none", complete: false, note: "This harness has no model list; type a model name." };
      return { ...l, unavailable: flags.modelProblem && rid === "rt-copilot" ? ["claude-opus-4.8"] : [] };
    }
    case "get_chat_model":
      return { runtimeId: chatRuntime(sid), model: chatModels[chatRuntime(sid)] ?? null, runtimeModel: "", choices: { ...chatModels }, appliesHere: true };
    case "set_chat_model": {
      const rid = String(args?.runtimeId ?? "");
      const m = (args?.model as string | null)?.trim();
      if (m) chatModels[rid] = m;
      else delete chatModels[rid];
      return null;
    }
    case "set_chat_runtime":
      chatRuntimes[sid] = String(args?.runtimeId ?? "");
      return null;
    case "chat_model_problem":
      return flags.modelProblem ? { runtimeId: "rt-copilot", model: "claude-opus-4.8", reason: "unavailable" } : null;
    case "list_claude_code_models":
      return [{ value: "default", label: "Default", description: "Recommended" }, { value: "opus", label: "Opus", description: null }];
    case "get_claude_code_model":
      return "default";
    case "detect_editors":
      return [{ id: "vscode", label: "VS Code" }];
    case "launch_health":
      return { macos: true, translocated: false, quarantined: false };
    case "list_membership_audit":
      return [];
    case "leave_workspace_check":
      return {
        state: "passkey",
        refusal: null,
        line: "Others see you as asked to leave until an Admin removes you, and this device stops syncing the workspace.",
        reminder: "Leaving isn't revoking: your other devices and anything they already copied keep their keys. Revoke a lost device in My devices.",
      };
    case "leave_workspace":
      return null;
    case "workspace_list_invites":
      return [];
    case "list_my_devices":
      return [
        { deviceId: "h-mac", label: "MacBook Pro", fingerprint: "a1b2-c3d4", thisDevice: true, revoked: false, lastSeen: null, phone: false, named: true, state: "active" },
        { deviceId: "p1", label: "Ana's iPhone", fingerprint: "e5f6-a7b8", thisDevice: false, revoked: false, lastSeen: null, phone: true, named: true, state: "active" },
        { deviceId: "c1", label: "Device 376b5d72", fingerprint: "7f3a-91c0", thisDevice: false, revoked: false, lastSeen: null, phone: false, named: false, state: "idle" },
        { deviceId: "f3b686ca", label: "Device f3b686ca", fingerprint: "2c41-88e0", thisDevice: false, revoked: false, lastSeen: null, phone: false, named: false, neverWritten: true, state: "pending", note: "Approved on November 12, 2026. It hasn't written anything yet." },
        ...(flags.devices ? fx.revokedDevices : []),
      ].map((d) => (deviceNames[d.deviceId] ? { ...d, label: deviceNames[d.deviceId], named: true } : d));
    case "rename_device":
      deviceNames[String(args?.deviceId)] = String(args?.label ?? "");
      if (!deviceNames[String(args?.deviceId)]) delete deviceNames[String(args?.deviceId)];
      return null;
    case "inspect_computer_request":
      return {
        deviceId: "c1",
        label: "lt on studio-mini",
        fingerprint: "7F3A-91C0-77DE-0B14-5E62",
        alreadyMine: false,
        revoked: false,
        someoneElses: null,
        previousMember: { memberId: "m-lt", displayName: "Ana (lt)" },
        thisDesktop: "2C41-88E0-1B9D-04AF-6E73",
      };
    case "add_computer":
      return {
        grant: "ligusgrant1:eyJlcGhlbWVyYWxQdWJsaWMiOiJ…sealed-to-the-computer…",
        expiresInMinutes: 30,
        thisDesktop: "2C41-88E0-1B9D-04AF-6E73",
        previousMember: { memberId: "m-lt", displayName: "Ana (lt)" },
      };
    case "remove_duplicate_member":
      return null;
    case "list_device_pairings":
      return [{ deviceId: "p1", hostId: "h1", hostLabel: "home-server", name: "Ana's iPhone", lastSeen: Math.floor(Date.now() / 1000) - 120, reportedAt: Math.floor(Date.now() / 1000) }];
    case "list_device_requests":
      return [];
    case "list_device_revocations":
      return flags.devices ? fx.revocationReports() : [];
    case "retry_device_revocation":
      return null;
    case "has_issuer_key":
      return false;
    case "p2p_my_code":
      return "LIG-7Q2-XK9";
    case "p2p_list_contacts":
      return [];
    case "lsp_servers":
      return [];
    case "list_workspace_tree":
      return [{ name: "src", path: "src", isDir: true }, { name: "README.md", path: "README.md", isDir: false }];
    case "list_workspace_files":
      return ["README.md", "src/main.rs", "src/lib.rs"];
    case "read_workspace_file":
      return "# Hello\n";
    case "read_recent_logs":
      return "2026-11-13T10:00:00Z INFO ligus: started\n";
    case "check_for_update":
    case "check_for_app_update":
      return null;
    case "export_config":
      return "";
    case "endpoint_is_private":
      return true;
    case "ollama_list_models":
      return { base: "http://localhost:11434", host: "localhost", models: [], pulling: [] };
    case "model_profile_hint":
      return null;
    case "forges_list":
      return [
        { id: "github:github.com", kind: "github", flavor: null, displayName: "GitHub", baseUrl: "https://github.com", authSource: "gh", hasRead: true, hasWrite: true, user: "ana", deviceFlow: false, openLabel: "Open draft PR", holder: "this device", available: true },
        { id: "gitea:codeberg.org", kind: "gitea", flavor: "codeberg", displayName: "Codeberg", baseUrl: "https://codeberg.org", authSource: "token", hasRead: true, hasWrite: false, user: null, deviceFlow: false, openLabel: "Open WIP PR", holder: "this device" },
      ];
    case "forges_repos":
      return { login: "ana", owners: ["ana"], repos: [{ repo: { owner: "ana", name: "hive-notes" }, description: "Bee notes", private: false, defaultBranch: "main", updatedAt: "2026-11-01", webUrl: "https://github.com/ana/ligus-notes", fork: false }], hasMore: false };
    case "request_apply_on_host":
      return "mock-apply-request";
    case "withdraw_apply_request":
      return null;
    case "phone_enroll_precheck":
      // ?phone=nobox shows the add-a-phone check with nothing to go through.
      return params.get("phone") === "nobox"
        ? {
            ready: false,
            missing: ["No box in this workspace. The phone reaches you through an always-on box (ligus serve)."],
            reasons: [
              { code: "noBox", text: "No box in this workspace. The phone reaches you through an always-on box (ligus serve).", blocking: true },
              { code: "noPasskey", text: "No passkey or recovery key for your account here. Adding a phone is approved with one.", blocking: true },
            ],
          }
        : {
            ready: true,
            missing: [],
            reasons: [
              { code: "noBoxOnline", text: "No box reachable right now: serve box was last seen 2 min ago. The phone's request goes through it, so start it first.", blocking: false },
            ],
          };
    default:
      if (cmd.startsWith("list_")) return [];
      return null;
  }
}

/// Agents' decision cards in the open chat (`&asks=…`).
function askExtras(cmd: string, args: Args, base: unknown): unknown {
  const pick = fx.demoAsks.filter((a) => flags.asks === "all" || a.demo === flags.asks);
  switch (cmd) {
    case "list_asks":
      return (args?.sessionId ?? "chat-1") === "chat-1" ? pick : base;
    case "list_chat_attention": {
      const live = pick.filter((a) => a.live);
      const rows = (base as typeof fx.chatAttention).filter((a) => a.sessionId !== "chat-1");
      const mine = (base as typeof fx.chatAttention).find((a) => a.sessionId === "chat-1") ?? { sessionId: "chat-1", openAsks: 0, paused: false, proposals: [] };
      return [
        ...rows,
        {
          ...mine,
          openAsks: live.filter((a) => a.eligible).length,
          asks: live.map((a) => ({ askId: a.askId, agentName: a.agentName, kind: a.kind, eligible: a.eligible, audience: a.eligible ? "you" : "Maya" })),
        },
      ];
    }
    default:
      return base;
  }
}

/// Extra things that need you, for previewing the Inbox (`&inbox=1`).
function inboxExtras(cmd: string, args: Args, base: unknown): unknown {
  switch (cmd) {
    case "list_asks":
      return args?.sessionId === "chat-3"
        ? [{ askId: "ask-1", agentName: "scout", question: "Retry cap: **30 s** or **60 s**?", options: ["30 s", "60 s"], expiresAtMs: Date.now() + 600_000, open: true }]
        : base;
    case "list_pending_invites":
      return { contacts: "on", invites: [{ relay: "wss://relay.example", seq: 7, isDm: false, workspaceName: "Hive scale data", founderName: "Maya", trust: "known", safetyCode: "b7e1 04aa 3c9f 6d20 18ee 7f45 a0c3 5b92" }] };
    case "list_device_requests":
      return [{ hostId: "h-box", label: "serve box" }];
    case "get_workspace_trust":
      return { root: "/mock/repo", items: [{ kind: "mcpServer", id: "hive-sensors", commandLine: "npx hive-sensors-mcp", source: "ligus.config.toml", digest: "d1", enabled: false }] };
    case "get_sandbox_policy":
      return { ...(base as object), changed: true, appliesHere: true, grants: { workspace: { readWrite: ["~/scratch"] } } };
    default:
      return base;
  }
}

/** Device names set with Rename in this mock session. */
const deviceNames: Record<string, string> = {};

/** The profile this mock session edits. */
const profile: { name: string; avatar: string | null } = { name: "Zaz", avatar: null };

export async function invoke<T>(cmd: string, args?: Args): Promise<T> {
  if (flags.loading && !["get_app_settings", "list_workspaces", "list_runtimes"].includes(cmd)) {
    return new Promise<T>(() => {});
  }
  if (flags.error && /^(list_|get_workspace_diffs|flow_)/.test(cmd)) {
    throw new Error(`${cmd}: relay unreachable (mock)`);
  }
  await new Promise((r) => setTimeout(r, 15));
  let out = handle(cmd, args);
  if (flags.asks) out = askExtras(cmd, args, out);
  return structuredClone(flags.inbox ? inboxExtras(cmd, args, out) : out) as T;
}

export function convertFileSrc(path: string): string {
  return path;
}

export function isTauri(): boolean {
  return false;
}

export class Channel<T> {
  onmessage: (m: T) => void = () => {};
}
