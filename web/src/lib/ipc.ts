// Typed wrappers around the Tauri IPC commands/events. Each corresponds to a
// `#[tauri::command]` (or emitted event) in `app`, typed with the ts-rs
// bindings generated from `ligus-proto`. This is the single seam the frontend
// uses to reach the Rust backend.
import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { shownWorkspace } from "@/lib/shownWorkspace";
import type { AppInfo } from "@/bindings/AppInfo";
import type { ChatSummaryDto } from "@/bindings/ChatSummaryDto";
import type { ChannelDto } from "@/bindings/ChannelDto";
import type { ChatSessionDto } from "@/bindings/ChatSessionDto";
import type { ChatStreamEvent } from "@/bindings/ChatStreamEvent";
import type { ChatActivityEvent } from "@/bindings/ChatActivityEvent";
import type { GitFileDiffDto } from "@/bindings/GitFileDiffDto";
import type { AppSettingsDto } from "@/bindings/AppSettingsDto";
import type { WorkspaceAgentDto } from "@/bindings/WorkspaceAgentDto";
import type { SkillDto } from "@/bindings/SkillDto";
import type { McpServerDto } from "@/bindings/McpServerDto";
import type { ProposalDto } from "@/bindings/ProposalDto";
import type { ArchivedProposalDto } from "@/bindings/ArchivedProposalDto";
import type { ProposalSetDto } from "@/bindings/ProposalSetDto";
import type { WorkspaceMemberDto } from "@/bindings/WorkspaceMemberDto";
import type { VaultSourceDto } from "@/bindings/VaultSourceDto";
import type { RuntimeSummaryDto } from "@/bindings/RuntimeSummaryDto";
import type { ContextTelemetryDto } from "@/bindings/ContextTelemetryDto";
import type { WorkflowDefinitionDto } from "@/bindings/WorkflowDefinitionDto";
import type { WorkflowRunDto } from "@/bindings/WorkflowRunDto";
import type { WorkflowRunEvent } from "@/bindings/WorkflowRunEvent";
import type { QueuedWorkDto } from "@/bindings/QueuedWorkDto";
import type { WorkspaceHostDto } from "@/bindings/WorkspaceHostDto";
import type { MentionStateDto } from "@/bindings/MentionStateDto";

export type { ChatSummaryDto } from "@/bindings/ChatSummaryDto";
export type { ChannelDto } from "@/bindings/ChannelDto";
export type { ChatSessionDto } from "@/bindings/ChatSessionDto";
export type { ChatMessageDto } from "@/bindings/ChatMessageDto";
export type { GitFileDiffDto } from "@/bindings/GitFileDiffDto";
export type { AppSettingsDto } from "@/bindings/AppSettingsDto";
export type { WorkspaceAgentDto } from "@/bindings/WorkspaceAgentDto";
export type { SkillDto } from "@/bindings/SkillDto";
export type { McpServerDto } from "@/bindings/McpServerDto";
export type { ProposalDto } from "@/bindings/ProposalDto";
export type { ApplyRequestDto } from "@/bindings/ApplyRequestDto";
export type { ImplementPreviewDto } from "@/bindings/ImplementPreviewDto";
import type { ImplementPreviewDto } from "@/bindings/ImplementPreviewDto";
export type { ReactionDto } from "@/bindings/ReactionDto";
export type { WorkspaceMemberDto } from "@/bindings/WorkspaceMemberDto";
export type { VaultSourceDto } from "@/bindings/VaultSourceDto";
export type { RuntimeSummaryDto } from "@/bindings/RuntimeSummaryDto";
export type { ContextTelemetryDto } from "@/bindings/ContextTelemetryDto";

export const getAppInfo = () => invoke<AppInfo>("get_app_info");

export const listChats = () => invoke<ChatSummaryDto[]>("list_chats");

export const createChat = (title: string) =>
  invoke<ChatSessionDto>("create_chat", { title });

// ── Channels (spec §11) ──────────────────────────────────────────────────────
export const listChannels = () => invoke<ChannelDto[]>("list_channels");

export const createChannel = (name: string, purpose?: string) =>
  invoke<ChannelDto>("create_channel", { name, purpose: purpose ?? null });

export const renameChannel = (channelId: string, name: string, purpose?: string) =>
  invoke<void>("rename_channel", { channelId, name, purpose: purpose ?? null });

export const reorderChannels = (channelIds: string[]) =>
  invoke<void>("reorder_channels", { channelIds });

export const archiveChannel = (channelId: string, archived: boolean) =>
  invoke<void>("archive_channel", { channelId, archived });

export const createChatInChannel = (channelId: string, title: string) =>
  invoke<ChatSessionDto>("create_chat_in_channel", { channelId, title });

export const moveChat = (chatId: string, channelId: string) =>
  invoke<void>("move_chat", { chatId, channelId });

export const getChat = (sessionId: string) =>
  invoke<ChatSessionDto | null>("get_chat", { sessionId });

export const getContextTelemetry = (sessionId: string) =>
  invoke<ContextTelemetryDto | null>("get_context_telemetry", { sessionId });

/// "Run here this time" for a person's own message whose turn waits (its
/// agent's host is offline or gone): runs that turn once on this device.
/// `useClaudeCode`: "Use Claude Code instead", for a turn that can't run
/// here as its agent asks (no key, or a runtime this device doesn't have).
export const runTurnHere = (sessionId: string, triggerId: string, useClaudeCode = false) =>
  invoke<void>("run_turn_here", { sessionId, triggerId, useClaudeCode });

/// `runHere`: "Run here this time" — a message to an agent pinned to a host
/// without the chat's repository runs on this device instead, once.
export const sendMessage = (sessionId: string, body: string, runHere?: boolean) =>
  invoke<void>("send_message", runHere ? { sessionId, body, runHere: true } : { sessionId, body });

/// Stop the in-flight turn for a session (the composer's Stop button). Aborts
/// generation and kills any CLI subprocess; safe no-op if nothing is running.
/** Stop the chat's turns, or only the one answering with `messageId`. */
export const stopTurn = (sessionId: string, messageId?: string) =>
  invoke<void>("stop_turn", { sessionId, messageId: messageId ?? null });

/// Force a chat out of a wedged "responding" state: aborts any in-flight turn,
/// frees the per-chat busy slot a stuck turn couldn't release, and clears a
/// lingering "generating" placeholder. Escape hatch for the stalled banner.
export const resetChatDispatch = (sessionId: string) =>
  invoke<void>("reset_chat_dispatch", { sessionId });

/// Replace the last assistant/agent turn with a fresh generation.
export const regenerate = (sessionId: string) =>
  invoke<void>("regenerate", { sessionId });

export const archiveChat = (sessionId: string, archived: boolean) =>
  invoke<void>("archive_chat", { sessionId, archived });

/// Rename a chat (the pencil affordance in the chat header).
export const renameChat = (sessionId: string, title: string) =>
  invoke<void>("rename_chat", { sessionId, title });

export const deleteChat = (sessionId: string) =>
  invoke<void>("delete_chat", { sessionId });

export const getWorkspaceDiffs = () =>
  invoke<GitFileDiffDto[]>("get_workspace_diffs");

export const getAppSettings = () => invoke<AppSettingsDto>("get_app_settings");
/// Record first-run progress in Ligus's data dir (settings.json), so it resets
/// with the data dir rather than living in the webview's storage.
export const markOnboarded = () => invoke<void>("mark_onboarded");
export const markTourSeen = () => invoke<void>("mark_tour_seen");
/// The first run's answer to "Is this your first device with Ligus?":
/// `first` (start here) or `link` (already uses Ligus on another device).
export type FirstRunPath = "first" | "link";
export const setFirstRunPath = (path: FirstRunPath) => invoke<void>("set_first_run_path", { path });
/// The person's first workspace, made once by the first run and made active.
/// Running the first run again reuses it instead of founding another.
export const firstRunWorkspace = (name: string) => invoke<WorkspaceInfoDto>("first_run_workspace", { name });
/// The invite guard: whether the join screen should hint "Looks like you
/// already use Ligus. Link this device instead." for this invite or short
/// code. A hint only; joining still works.
export const inviteLinkHint = (code: string) => invoke<boolean>("invite_link_hint", { code });

/// "I already use Ligus": this desktop links itself to the person's account
/// (`app/src/link_request_ui.rs`). `phase` says where it stands: idle,
/// waiting, code, approving, checking, confirmPerson, paste,
/// confirmApprover, linking, linked, noMailbox or failed.
export type LinkFlowDto = {
  phase: string;
  request: string | null;
  fingerprint: string | null;
  label: string | null;
  code: string | null;
  codeSpelled: string | null;
  claimedName: string | null;
  claimedFingerprint: string | null;
  personName: string | null;
  workspaceName: string | null;
  workspaceId: string | null;
  approverFingerprint: string | null;
  notice: string | null;
  error: string | null;
  canRetry: boolean;
  /// When the other device brings more than one workspace: each one, the
  /// first one first ("Linking 3 workspaces…"). Empty for one workspace.
  workspaces?: LinkWsDto[];
};
/// One workspace of a link that brings several. `state`: waiting, checking,
/// ready, linking, linked, failed (with `canRetry`) or notIncluded.
export type LinkWsDto = {
  workspaceId: string;
  name: string;
  state: string;
  error: string | null;
  canRetry: boolean;
};
export const linkRequestStatus = () => invoke<LinkFlowDto>("link_request_status");
/// Post this desktop's link request to the approval address the other
/// device shows, or to the one behind the short code it shows (`K7Q-4MX`),
/// typed for `relay` (the community relay when left out).
export const linkRequestStart = (address: string, relay?: string, name?: string) =>
  invoke<LinkFlowDto>("link_request_start", { address, ...(relay ? { relay } : {}), ...(name?.trim() ? { name: name.trim() } : {}) });

/// My devices > Add a computer: "Link a device: code K7Q-4MX"
/// (`app/src/link_code_ui.rs`). `state`: idle, posting, live, used (the
/// new device typed it: its request comes to the Inbox), expired, noRoutes
/// (the relay has no short codes: `address` is the approval address to give
/// instead) or failed (`error`).
export type LinkCodeDto = {
  state: string;
  workspaceId: string;
  code: string | null;
  codeSpelled: string | null;
  /// The code's relay when it isn't the community relay.
  relay: string | null;
  expiresAt: number | null;
  notice: string | null;
  error: string | null;
  address: string | null;
};
export const linkCodeShow = (workspaceId: string) => invoke<LinkCodeDto>("link_code_show", { workspaceId });
export const linkCodeStatus = () => invoke<LinkCodeDto>("link_code_status");
export const linkCodeClose = () => invoke<LinkCodeDto>("link_code_close");
export const onLinkCodeChanged = (cb: (v: LinkCodeDto) => void): Promise<UnlistenFn> =>
  listen<LinkCodeDto>("link-code://changed", (e) => cb(e.payload));
export const linkRequestCodesMatch = (matches: boolean) => invoke<LinkFlowDto>("link_request_codes_match", { matches });
export const linkRequestLinkAs = (yes: boolean) => invoke<LinkFlowDto>("link_request_link_as", { yes });
export const linkRequestCancel = () => invoke<LinkFlowDto>("link_request_cancel");
/// The paste path: a request to copy to the other device, then its code back.
export const linkRequestPaste = () => invoke<LinkFlowDto>("link_request_paste");
export const linkRequestOpenGrant = (grant: string) => invoke<LinkFlowDto>("link_request_open_grant", { grant });
export const linkRequestRedeem = () => invoke<LinkFlowDto>("link_request_redeem");
/// Try one workspace of a link again (a `failed` row with `canRetry`).
export const linkRequestRetry = (workspaceId: string) => invoke<LinkFlowDto>("link_request_retry", { workspaceId });
export const onLinkFlowChanged = (cb: (v: LinkFlowDto) => void): Promise<UnlistenFn> =>
  listen<LinkFlowDto>("link://changed", (e) => cb(e.payload));

/// Git branch + dirty count for the active workspace. Separate (lazy) command —
/// it shells out to git, so it's queried only where the pill is shown.
export interface GitStatus {
  branch: string | null;
  dirtyCount: number;
}
export const getGitStatus = () => invoke<GitStatus>("get_git_status");

export const listRuntimes = () => invoke<RuntimeSummaryDto[]>("list_runtimes");

export const addRuntime = (
  id: string,
  name: string,
  provider: string,
  location: string,
  endpoint: string,
  model: string,
  supportsTools: boolean,
  supportsEmbeddings: boolean,
  modelBaseUrl?: string | null,
  modelProviderId?: string | null,
  contextWindow?: number | null,
  keepAlive?: string | null,
  think?: boolean | null,
  maxToolRounds?: number | null,
  allowRemoteFileTools?: boolean | null,
  gateway?: string | null,
) =>
  invoke<void>("add_runtime", {
    id,
    name,
    provider,
    location,
    endpoint,
    model,
    supportsTools,
    supportsEmbeddings,
    modelBaseUrl: modelBaseUrl ?? null,
    modelProviderId: modelProviderId ?? null,
    contextWindow: contextWindow ?? null,
    keepAlive: keepAlive ?? null,
    think: think ?? null,
    maxToolRounds: maxToolRounds ?? null,
    allowRemoteFileTools: allowRemoteFileTools ?? null,
    gateway: gateway ?? null,
  });

/// Whether an endpoint's host is local or private (loopback, LAN, Tailscale,
/// link-local, *.local; not *.ts.net names, which Funnel can make public) —
/// Ligus's built-in file tools are only offered
/// to other endpoints with the runtime's explicit opt-in.
export const endpointIsPrivate = (endpoint: string) => invoke<boolean>("endpoint_is_private", { endpoint });

/// Ligus's built-in file tools for HTTP model runtimes (Settings → Permissions).
export type AgentToolSettings = {
  /// Offer read_file / list_dir / search (and edits where allowed).
  enabled: boolean;
  /// Allow edits when a turn runs in place (no isolated worktree).
  writeInPlace: boolean;
  /// Offer run_command (shell) where edits are allowed.
  runCommand: boolean;
};
export const getAgentToolSettings = () => invoke<AgentToolSettings>("get_agent_tool_settings");
export const setAgentToolSettings = (settings: AgentToolSettings) =>
  invoke<void>("set_agent_tool_settings", { settings });

/// Vault retrieval (Settings → Models). Empty embeddings URL/model = off, and
/// vaults are pasted into the system prompt as before. URLs take a base
/// (http://host:8080/v1) or the full /embeddings, /rerank endpoint.
export type RetrievalSettings = {
  embedUrl: string;
  embedModel: string;
  /// Optional; empty = rank by embedding similarity alone.
  rerankUrl: string;
  rerankModel: string;
  /// Passages added to each message.
  topK: number;
  /// Nearest chunks handed to the reranker.
  candidates: number;
};
export const getRetrievalSettings = () => invoke<RetrievalSettings>("get_retrieval_settings");
export const setRetrievalSettings = (settings: RetrievalSettings) =>
  invoke<void>("set_retrieval_settings", { settings });
/// Resolves with a short success line; rejects with what went wrong.
export const testRetrievalSettings = (settings: RetrievalSettings) =>
  invoke<string>("test_retrieval_settings", { settings });

/// Custom /summarize + /compact instructions ("" = using the built-in default,
/// which is returned so the UI can show it).
export interface ContextCommandsDto {
  summarizePrompt: string;
  compactPrompt: string;
  defaultPrompt: string;
}
export const getContextCommands = () =>
  invoke<ContextCommandsDto>("get_context_commands");
export const setContextCommands = (summarizePrompt: string, compactPrompt: string) =>
  invoke<void>("set_context_commands", { summarizePrompt, compactPrompt });

/// The "Quick tasks model": runtime id used for chat titles (null = same as
/// the chat's runtime).
export const getUtilityRuntime = () => invoke<string | null>("get_utility_runtime");
export const setUtilityRuntime = (runtimeId: string | null) =>
  invoke<void>("set_utility_runtime", { runtimeId });

export const removeRuntime = (runtimeId: string) =>
  invoke<void>("remove_runtime", { runtimeId });

export type RuntimeTestResult = {
  ok: boolean;
  latency_ms: number;
  reply: string;
  error: string | null;
  /// Native Ollama only: "tools · thinking · 40k max ctx" as reported by the server.
  capabilities?: string | null;
};

/// Preflight a runtime: sends a trivial prompt through the real dispatch path
/// and reports pass/fail + latency, so a CLI that hangs or isn't logged in shows
/// up here instead of as a silent "thinking forever" in chat.
export const testRuntime = (runtimeId: string) =>
  invoke<RuntimeTestResult>("test_runtime", { runtimeId });

// --- Ollama model management (Settings → Models → "Models on this server") ---

/// A model installed on an Ollama server, plus whether it's loaded right now.
export type OllamaModel = {
  name: string;
  sizeBytes: number;
  modifiedAt: string;
  family: string;
  parameterSize: string;
  quantization: string;
  loaded: boolean;
  loadedContextLength: number | null;
  expiresAt: string | null;
};
export type OllamaModels = {
  /// Normalized server base URL; `ollama://pull` events carry the same string.
  base: string;
  host: string;
  models: OllamaModel[];
  /// Models with a pull already in flight on this server.
  pulling: string[];
};
/// Which server: an existing Ollama runtime's id, or a bare endpoint (the
/// add-runtime form, before a runtime exists). Both omitted = the Ollama
/// provider's saved base URL, else localhost.
export type OllamaServerRef = { runtimeId?: string | null; endpoint?: string | null };
const serverArgs = (s: OllamaServerRef) => ({
  runtimeId: s.runtimeId ?? null,
  endpoint: s.endpoint ?? null,
});

/// Installed + loaded models on the server (`/api/tags` + `/api/ps`).
export const listOllamaModels = (server: OllamaServerRef) =>
  invoke<OllamaModels>("ollama_list_models", serverArgs(server));
/// Start pulling (or updating) a model in the background; progress arrives on
/// `onOllamaPull`. Rejects if that model is already being pulled there.
export const pullOllamaModel = (server: OllamaServerRef, model: string) =>
  invoke<void>("ollama_pull_model", { ...serverArgs(server), model });
/// Cancel an in-flight pull (already-downloaded layers stay; re-pull resumes).
export const cancelOllamaPull = (server: OllamaServerRef, model: string) =>
  invoke<void>("ollama_cancel_pull", { ...serverArgs(server), model });
/// Remove an installed model from the server.
export const deleteOllamaModel = (server: OllamaServerRef, model: string) =>
  invoke<void>("ollama_delete_model", { ...serverArgs(server), model });

/// Pull progress. `done` / `error` / `canceled` are terminal; before that
/// `status` is the server's phase and `completed`/`total` are bytes of the
/// layer currently downloading.
export type OllamaPullEvent = {
  base: string;
  model: string;
  status: string;
  total?: number;
  completed?: number;
  done: boolean;
  canceled: boolean;
  error?: string;
};
export const onOllamaPull = (cb: (e: OllamaPullEvent) => void): Promise<UnlistenFn> =>
  listen<OllamaPullEvent>("ollama://pull", (evt) => cb(evt.payload));

/// Validate a provider's key at entry (no runtime needed): pings the provider
/// with a chosen/default model and reports pass/fail + latency + error. `model`
/// is optional — omit to use a safe default just to check the key.
export const probeProvider = (kind: string, model?: string, key?: string, baseUrl?: string) =>
  invoke<RuntimeTestResult>("probe_provider", {
    kind,
    model: model ?? null,
    key: key ?? null,
    baseUrl: baseUrl ?? null,
  });

export const setChatRuntime = (sessionId: string, runtimeId: string) =>
  invoke<void>("set_chat_runtime", { sessionId, runtimeId });

/// One model a runtime's harness offers.
export interface ModelOptionDto {
  id: string;
  label?: string | null;
}
/// A runtime's models (read-only listing, no quota; cached five minutes).
/// `complete`: a model not on the list won't run (agy, Ollama, a local
/// OpenAI-compatible server); only complete lists are checked before sending.
export interface RuntimeModelsDto {
  models: ModelOptionDto[];
  source: "live" | "catalog" | "aliases" | "none";
  complete: boolean;
  note?: string | null;
  error?: string | null;
  /// Models that failed as unavailable on this device this session.
  unavailable: string[];
}
/// List a runtime's models: by `runtimeId`, or (the add-runtime form) by
/// `provider` + `endpoint`. `refresh` skips the cache.
export const listRuntimeModels = (q: { runtimeId?: string; provider?: string; endpoint?: string; refresh?: boolean }) =>
  invoke<RuntimeModelsDto>("list_runtime_models", {
    runtimeId: q.runtimeId ?? null,
    provider: q.provider ?? null,
    endpoint: q.endpoint ?? null,
    refresh: q.refresh ?? null,
  });

/// A chat's model choice on this device, for the chat's runtime.
export interface ChatModelDto {
  runtimeId: string;
  /// null = the runtime's own model.
  model: string | null;
  /// The runtime's own model ("" = the harness default).
  runtimeModel: string;
  /// Every runtime's choice for this chat on this device (runtime id → model).
  choices: Record<string, string>;
  /// This device answers the chat's untagged messages (else another
  /// member's device does, with its own model).
  appliesHere: boolean;
}
export const getChatModel = (sessionId: string) => invoke<ChatModelDto>("get_chat_model", { sessionId });
/// Pick the model for one of the chat's runtimes on this device; null = Default.
export const setChatModel = (sessionId: string, runtimeId: string, model: string | null) =>
  invoke<void>("set_chat_model", { sessionId, runtimeId, model });

/// Why the chat's next untagged turn here would fail on its model.
export interface ModelProblemDto {
  runtimeId: string;
  model: string;
  reason: "unavailable" | "notListed";
}
export const chatModelProblem = (sessionId: string) =>
  invoke<ModelProblemDto | null>("chat_model_problem", { sessionId });

/// A turn on this device failed because its model isn't available.
export interface ModelUnavailableEvent {
  sessionId: string;
  runtimeId: string;
  model: string;
  message: string;
}
export const onModelUnavailable = (cb: (e: ModelUnavailableEvent) => void): Promise<UnlistenFn> =>
  listen<ModelUnavailableEvent>("chat://model-unavailable", (evt) => cb(evt.payload));

/// Add the local user to a chat's roster on open (so People shows who's here).
export const ensureSelfMember = (sessionId: string) =>
  invoke<void>("ensure_self_member", { sessionId });

/// Cross-device dispatch: ask this device to answer a synced, unanswered user
/// message if it owns the responder (no-op otherwise). Safe to call on sync.
export const maybeRespond = (sessionId: string) =>
  invoke<void>("maybe_respond", { sessionId });

/// Raise a local notification if the newest synced message @-mentions you.
/// Deduped server-side; safe to call on every sync.
export const notifyMentions = (sessionId: string) =>
  invoke<void>("notify_mentions", { sessionId });

export interface PresenceDto {
  actorId: string;
  name: string;
  typing: boolean;
  sessionId: string;
}

/// Heartbeat the local user's presence (online + typing in `sessionId`) to the
/// relay, sealed under the workspace key. No-op when relay-less or keyless, and
/// only "not typing" is sent while "Share typing status" is off.
export const presencePing = (sessionId: string, typing: boolean) =>
  invoke<void>("presence_ping", { sessionId, typing });

/// Live presence for the workspace (excludes self + stale entries).
export const presenceList = () => invoke<PresenceDto[]>("presence_list");

/// Whether this device tells others when you're typing (Settings → Profile →
/// Privacy). Only that you're typing, sealed under the workspace key; never what.
export const getShareTyping = () => invoke<boolean>("get_share_typing");
export const setShareTyping = (enabled: boolean) => invoke<void>("set_share_typing", { enabled });
/// Whether other members may use this device's `@ligus` in shared chats.
export const getPrimaryOpenToMembers = () => invoke<boolean>("get_primary_open_to_members");
export const setPrimaryOpenToMembers = (enabled: boolean) => invoke<void>("set_primary_open_to_members", { enabled });

export const setWorkspaceRoot = (path: string) =>
  invoke<void>("set_workspace_root", { path });

export const addWorkspaceToList = (path: string) =>
  invoke<string[]>("add_workspace_to_list", { path });

export const pickWorkspaceFolder = () =>
  invoke<string | null>("pick_workspace_folder");

/// Read a workspace file (relative to the workspace root) to reference into a
/// chat. Path-safe + size-capped on the backend.
export const readWorkspaceFile = (path: string) =>
  invoke<string>("read_workspace_file", { path });

/// Repo-relative file paths in the workspace (git-tracked + untracked-not-ignored,
/// capped) for the @file picker's fuzzy search.
export const listWorkspaceFiles = () => invoke<string[]>("list_workspace_files");

/// Export a chat transcript to a Markdown file via a save dialog. Resolves to
/// the written path, or null if the user cancelled.
export const exportChat = (sessionId: string) =>
  invoke<string | null>("export_chat", { sessionId });

/// Save a theme file (Settings → Appearance → Export current theme) via a
/// save dialog. Resolves to the written path, or null if cancelled.
export const exportThemeFile = (fileName: string, contents: string) =>
  invoke<string | null>("export_theme", { fileName, contents });

/// Persist a composer attachment (base64 bytes) to disk; resolves to its
/// absolute path, embedded in the message as a `[Attached: ...]` marker.
export const saveAttachment = (name: string, dataBase64: string) =>
  invoke<string>("save_attachment", { name, dataBase64 });

/// Turn a composer attachment into the marker to embed (issue #118). In a
/// synced workspace whose attachment policy lets this person share, the file
/// is checked, sealed, uploaded and bound to a signed share, and this resolves
/// to `[Attachment: <id>]`. Otherwise (policy off, the default; no relay; your
/// own workspace) it is a device-local `[Attached: <path>]` marker that only
/// this device can open.
export const shareAttachment = (sessionId: string, path: string) =>
  invoke<string>("share_attachment", { sessionId, path });

export type TypeClass =
  | "text" | "image" | "audio" | "video" | "document" | "macroDocument" | "archive"
  | "diskImage" | "installer" | "executable" | "script" | "markup" | "unknown";

/// A shared file as the chat shows it (mirrors `AttachmentView`).
export interface SharedAttachmentView {
  id: string;
  name: string;
  size: number;
  contentType: string;
  sha256: string;
  author: string;
  sender: string;
  authorKind: string;
  deleted: boolean;
  blocked: boolean;
  mine: boolean;
  canDelete: boolean;
  nameClass: TypeClass;
  riskyByName: boolean;
  fromAgentOffer: boolean;
  /// The relay no longer has it and this device holds no verified copy
  /// (older desktops leave it out).
  expired?: boolean;
  /// The sharer's own messages that place it (the only ones that show it).
  messageIds: string[];
}

export interface ChatAttachments {
  shared: SharedAttachmentView[];
  /// `[Attached: <path>]` markers in this person's own messages.
  ownLocalPaths: string[];
}

export const listAttachments = (sessionId: string) =>
  invoke<ChatAttachments>("list_attachments", { sessionId });

export type ScanResult =
  | { verdict: "notConfigured" }
  | { verdict: "clean"; scanner: string }
  | { verdict: "infected"; scanner: string; detail: string }
  | { verdict: "failed"; scanner: string; detail: string };

export interface AttachmentCheck {
  id: string;
  sha256: string;
  name: string;
  size: number;
  sender: string;
  assessment: {
    detected: { ext: string; mime: string; class: TypeClass };
    nameExt: string;
    nameClass: TypeClass;
    mismatch: boolean;
    doubleExtension: boolean;
    risky: boolean;
    warnings: string[];
    preview: "image" | "text" | null;
  };
  archive: {
    entries: number;
    totalUncompressed: number;
    unsafeNames: string[];
    nestedArchives: number;
    riskyEntries: number;
    bomb: string | null;
    /// Entries Ligus couldn't open (encrypted, or an unsupported
    /// compression) and inner archives it couldn't list: their types weren't
    /// checked.
    opaqueEntries?: number;
  } | null;
  scan: ScanResult;
  blockedType: string | null;
  refused: string | null;
  needsConfirmation: boolean;
}

/// Download, verify against the signed reference and inspect (an explicit
/// action; nothing is opened or saved).
export const checkAttachment = (sessionId: string, attachmentId: string) =>
  invoke<AttachmentCheck>("check_attachment", { sessionId, attachmentId });

/// Save a checked file via a save dialog, quarantine-marked. `confirmed` is
/// the second confirmation for risky files. Resolves to the path, or null if
/// cancelled.
export const saveReceivedAttachment = (sessionId: string, attachmentId: string, confirmed: boolean) =>
  invoke<string | null>("save_received_attachment", { sessionId, attachmentId, confirmed });

export interface AttachmentPreview {
  kind: "image" | "text";
  mime: string;
  dataBase64: string;
}

/// An inert preview (raster image or plain text) of a checked file.
export const previewAttachment = (sessionId: string, attachmentId: string) =>
  invoke<AttachmentPreview>("preview_attachment", { sessionId, attachmentId });

export const deleteAttachment = (sessionId: string, attachmentId: string) =>
  invoke<void>("delete_attachment", { sessionId, attachmentId });

export const deleteMemberAttachments = (memberId: string) =>
  invoke<number>("delete_member_attachments", { memberId });

export interface AttachmentPolicy {
  enabled: boolean;
  minRole: "owner" | "admin" | "contributor" | "viewer";
  agents: boolean;
  services: boolean;
  maxBytes: number;
  allowedTypes?: string[];
  blockedTypes?: string[];
}

export interface AttachmentRulesView {
  policy: AttachmentPolicy;
  recommended: AttachmentPolicy;
  blocked: string[];
  canEdit: boolean;
  canShare: boolean;
  relay: boolean;
  localOnly: boolean;
  hardMaxBytes: number;
}

export const attachmentRules = () => invoke<AttachmentRulesView>("attachment_rules");
export const setAttachmentPolicy = (policy: AttachmentPolicy) =>
  invoke<void>("set_attachment_policy", { workspaceId: shownWorkspace(), policy });
export const blockAttachmentHash = (sha256: string) =>
  invoke<void>("block_attachment_hash", { workspaceId: shownWorkspace(), sha256 });
export const unblockAttachmentHash = (sha256: string) =>
  invoke<void>("unblock_attachment_hash", { workspaceId: shownWorkspace(), sha256 });

/// Read a local image attachment as a data: URL for inline preview. Rejects when
/// the file isn't present on this device (e.g. an attachment synced from another
/// device) so the UI can fall back to a filename chip.
export const readImageDataUrl = (path: string) =>
  invoke<string>("read_image_data_url", { path });

/// Tail of today's app log (internal errors/warnings/panics) for the Diagnostics
/// view.
export const readRecentLogs = (maxLines?: number) =>
  invoke<string>("read_recent_logs", { maxLines: maxLines ?? null });

/// Absolute path of the log directory (for "where are my logs" when sharing).
export const logDirPath = () => invoke<string | null>("log_dir_path");

export type MembershipAuditEntry = {
  action: "added" | "removed" | "left";
  member: string;
  role: string | null;
  by: string;
  at: string;
};

/// Workspace-join audit: who added/removed whom and when, from the signed config
/// log (newest first).
export const listMembershipAudit = () =>
  invoke<MembershipAuditEntry[]>("list_membership_audit");

export const removeWorkspaceFromList = (path: string) =>
  invoke<string[]>("remove_workspace_from_list", { path });

export const setDisplayName = (name: string) =>
  invoke<void>("set_display_name", { name });

/// Set (or clear, with null) the local user's avatar — a small `data:image` URL.
/// Rides the synced roster so every member sees it.
export const setAvatar = (avatar: string | null) =>
  invoke<void>("set_avatar", { avatar });

/// Set (or clear) an owned agent's avatar image and/or accent color.
export const setAgentAvatar = (
  sessionId: string,
  agentId: string,
  avatar: string | null,
  colorHex: string | null,
) => invoke<void>("set_agent_avatar", { sessionId, agentId, avatar, colorHex });

/// Git email used to attribute commits agents make on this user's behalf.
export const setGitEmail = (email: string) =>
  invoke<void>("set_git_email", { email });

/// Direct peer-to-peer (iroh): connect to friends by their peer code.
export interface ContactDto {
  peerId: string;
  label: string;
}
/// This device's shareable friend code (its P2P public key).
export const p2pMyCode = () => invoke<string>("p2p_my_code");
export const p2pListContacts = () => invoke<ContactDto[]>("p2p_list_contacts");
export const p2pAddContact = (code: string, label: string) =>
  invoke<void>("p2p_add_contact", { code, label });
export const p2pRemoveContact = (peerId: string) =>
  invoke<void>("p2p_remove_contact", { peerId });

/// Short, speakable pairing codes brokered through the relay.
export interface ShortCodeDto {
  code: string;
  expiresIn: number;
}
export interface RedeemResultDto {
  /** "peer" | "workspace" */
  kind: string;
  label: string;
}
/// Publish this device's friend code as a short code (e.g. "K7P2QX").
export const p2pShareCode = () => invoke<ShortCodeDto>("p2p_share_code");
/// Publish a workspace invite as a short code.
export const workspaceShareCode = (workspaceId: string) =>
  invoke<ShortCodeDto>("workspace_share_code", { workspaceId });
/// Resolve a short code and act on it (add peer / join workspace).
export const redeemShortCode = (code: string) =>
  invoke<RedeemResultDto>("redeem_short_code", { code });

export const openInEditor = () => invoke<void>("open_in_editor");

/// Both sides of one file's diff (HEAD blob vs working tree) for the
/// side-by-side editor. Binary files come back flagged and empty.
export interface FileDiffSidesDto {
  original: string;
  modified: string;
  isBinary: boolean;
}
export const getFileDiffSides = (path: string) =>
  invoke<FileDiffSidesDto>("get_file_diff_sides", { path });

/// Code editors installed on this machine (VS Code, Cursor, Zed, …).
export interface EditorDto {
  id: string;
  label: string;
}
export const detectEditors = () => invoke<EditorDto[]>("detect_editors");

/// Open a workspace file (or the root, when path is "") in a detected editor.
export const openPathInEditor = (editorId: string, path: string) =>
  invoke<void>("open_path_in_editor", { editorId, path });

/// Open an http(s) URL in the system browser (window.open doesn't reach the OS
/// browser from the Tauri webview).
export const openExternal = (url: string) =>
  invoke<void>("open_external", { url });

export type LaunchHealth = {
  macos: boolean;
  translocated: boolean;
  quarantined: boolean;
};

/// macOS signals that predict silent agent stalls (a quarantined/translocated
/// bundle can't persist the file-access grant Ligus's spawned CLIs need).
export const launchHealth = () => invoke<LaunchHealth>("launch_health");

/// Open the macOS Full Disk Access pane so the user can grant Ligus persistent
/// file access.
export const openFileAccessSettings = () =>
  invoke<void>("open_file_access_settings");

/// Your profile: the random account id made on first launch (never a
/// provider id), name, picture, safety code (eight groups of four hex
/// characters people compare out of band) and commit email.
export interface ProfileDto {
  accountId: string;
  displayName: string;
  avatarUrl: string | null;
  safetyCode: string | null;
  gitEmail: string;
}
export const myProfile = () => invoke<ProfileDto>("my_profile");

/// Organization sign-in through langstroth-auth (device code). The session's
/// short-lived relay token replaces the static relay access token while it is
/// valid. It grants relay access only, never workspace membership.
export interface LigusAuthStatusDto {
  authUrl: string;
  tenant: string;
  sub: string;
  workspaces: string[];
  accessExpiresAt: number;
  active: boolean;
}
export interface LigusAuthStartDto {
  userCode: string;
  verificationUri: string;
  verificationUriComplete: string | null;
  interval: number;
  expiresIn: number;
}
export const ligusAuthStatus = () => invoke<LigusAuthStatusDto | null>("ligus_auth_status");
export const ligusAuthStart = (url: string) => invoke<LigusAuthStartDto>("ligus_auth_start", { url });
/** "pending" | "slowDown" | "denied" | "expired" | "success" | "none" */
export const ligusAuthPoll = () => invoke<string>("ligus_auth_poll");
export const ligusAuthSignOut = () => invoke<void>("ligus_auth_sign_out");

/// What's installed/available on this machine, to drive first-run defaults.
export interface EnvDetectDto {
  claudeCode: boolean;
  codex: boolean;
  ollama: boolean;
  anthropicEnv: boolean;
  openaiEnv: boolean;
  gitName?: string | null;
  gitEmail?: string | null;
}
export const detectEnvironment = () => invoke<EnvDetectDto>("detect_environment");

/// A provider Ligus can reach right now (creds present or none needed), for the
/// one-click "detect & configure" setup flow.
export interface DetectedProviderDto {
  kind: string;
  label: string;
  source: string; // "saved" | "env" | "local" | "path"
  needsKey: boolean;
  addable: boolean; // can be turned into a runtime directly (hosted + ollama)
}
export const detectProviders = () => invoke<DetectedProviderDto[]>("detect_providers");

/// A subscription CLI agent on this machine (Google `agy`, GitHub `copilot`,
/// or a legacy `gemini` explained): installed, version, sign-in state, and
/// the exact login / install command. Detection never changes auth state;
/// `probe` also runs `agy models` (read-only) to confirm the Google sign-in.
export interface DetectedCliDto {
  id: string; // "antigravity" | "copilot" | "gemini"
  provider: string | null; // add_runtime provider; null = can't be driven
  label: string;
  binary: string;
  installed: boolean;
  path: string | null;
  version: string | null;
  login: "loggedIn" | "notLoggedIn" | "unknown";
  loginDetail: string;
  loginCommand: string;
  installCommand: string;
  supported: boolean;
  note: string;
  models: string[];
}
export const detectCliRuntimes = (probe = false) =>
  invoke<DetectedCliDto[]>("detect_cli_runtimes", { probe });

/// Portable config (ligus.toml): export the current runtime/agent/MCP setup +
/// defaults as TOML (no secrets), or import one to stamp a setup. import returns
/// a human summary.
export const exportConfig = () => invoke<string>("export_config");
export const importConfig = (tomlText: string) => invoke<string>("import_config", { tomlText });

/// LLM providers (connections): a backend kind + optional API key + base URL.
/// Runtimes (models) reference a provider for credentials/endpoint.
export interface ProviderDto {
  kind: string;
  name: string;
  needsKey: boolean;
  hasKey: boolean;
  supportsBaseUrl: boolean;
  baseUrl: string;
  note: string;
}
export const listProviders = () => invoke<ProviderDto[]>("list_providers");

/// A known OpenAI-compatible backend preset (Gemini, LM Studio, Groq, Azure, …)
/// for one-click runtime setup.
export interface ProviderPresetDto {
  label: string;
  provider: string; // the value `addRuntime` expects
  endpoint: string; // prefills the chat-completions URL
  needsKey: boolean;
  tools: boolean; // start the runtime with "Supports tools" on
}
export const listProviderPresets = () =>
  invoke<ProviderPresetDto[]>("list_provider_presets");

/// Ligus's defaults for a model family (role hint in the add-runtime form).
export interface ModelProfileDto {
  family: string;
  /// "agent" | "chat" | "utility" | "quality" | "embedding" | "rerank"; null
  /// when the family isn't a good default for any role.
  role: string | null;
  roleLabel: string | null;
  reasoning: "none" | "toggle" | "always-effort" | "always";
  tools: boolean;
  contextWindow: number;
  note: string;
}
/// The profile for a model id, or null when Ligus has none for its family.
export const modelProfileHint = (model: string) =>
  invoke<ModelProfileDto | null>("model_profile_hint", { model });
export const setProviderKey = (kind: string, key: string) =>
  invoke<void>("set_provider_key", { kind, key });
export const setProviderBaseUrl = (kind: string, baseUrl: string) =>
  invoke<void>("set_provider_base_url", { kind, baseUrl });

/// A server-side workspace member (relays with membership turned on only).
export interface MemberEntry {
  account: string; // the relay subject: "ligus:<account id>" or "<tenant>:<user>"
  login: string;
  role: "owner" | "admin" | "contributor" | "viewer";
  addedBy: string;
  addedAt: number;
}
/// Claim the active workspace's room on a membership-enforcing relay (caller →
/// Owner). Returns false on an open relay or if already claimed.
export const workspaceClaimMembership = () =>
  invoke<boolean>("workspace_claim_membership");
/// Server-side members of the active workspace (empty on open relays).
export const workspaceMembers = () => invoke<MemberEntry[]>("workspace_members");
/// Relay-side membership of the active workspace, as this device sees it.
export interface RelayMembershipDto {
  /// `off`: the relay has membership turned off. `unclaimed`: nobody claimed
  /// the workspace yet. `claimed`: the relay enforces `members`. `hidden`:
  /// claimed, and this device's relay token names no member.
  state: "off" | "unclaimed" | "claimed" | "hidden";
  members: MemberEntry[];
  /// This device's relay token names an account, so a claim can work.
  identified: boolean;
  /// The relay is the community relay (no sign-in there).
  community: boolean;
}
export const relayMembershipStatus = () => invoke<RelayMembershipDto>("relay_membership_status");
/// What removing a relay member did in the workspace.
export interface RelayRemoveResultDto {
  /** Whether the workspace key was rotated. */
  rotated: boolean;
  /** How many remaining devices the new key was sealed to. */
  recipients: number;
  /** What the relay entry named here. */
  target: "person" | "box" | "unmapped";
  /** It named no workspace member this device can match: it may still get
   *  the new key until its member is removed under Members. */
  unmapped: boolean;
  /** A box that never joined: its admission was closed. */
  closedAdmission: boolean;
}
/// Remove a member by relay subject (a person, or a box this device
/// bootstrapped), remove them from the workspace too, then rotate the key.
/// Caller must be Admin+.
export const workspaceRemoveMember = (account: string) =>
  invoke<RelayRemoveResultDto>("workspace_remove_member", { account });

/// A relay invite (metadata only; never the code).
export interface InviteEntry {
  id: string;
  role: string;
  createdBy: string;
  expiresAt: number; // unix secs; 0 = never
  maxUses: number; // 0 = unlimited
  uses: number;
  revoked: boolean;
}
/// A freshly-issued invite — `code` shown once.
export interface IssuedInvite {
  id: string;
  code: string;
  role: string;
  expiresAt: number;
  maxUses: number;
}
/// List the active workspace's relay invites (Admin+; empty otherwise).
export const workspaceListInvites = () => invoke<InviteEntry[]>("workspace_list_invites");
/// Issue an invite (Admin+); `code` is returned once. 0 = never/unlimited.
export const workspaceCreateInvite = (role: string, ttlSecs: number, maxUses: number) =>
  invoke<IssuedInvite | null>("workspace_create_invite", { role, ttlSecs, maxUses });
/// Revoke an invite by id (Admin+).
export const workspaceRevokeInvite = (inviteId: string) =>
  invoke<void>("workspace_revoke_invite", { inviteId });
/// Redeem an invite code to self-enroll in the active workspace; returns the
/// granted role, or null if refused.
export const workspaceJoinViaInvite = (code: string) =>
  invoke<string | null>("workspace_join_via_invite", { code });

/// Remote-agent bootstrap (relay admins with an issuer key). `hasIssuerKey`
/// gates the UI; `setRelayIssuerKey` stores the local Ed25519 seed;
/// `generateAgentBootstrap` mints the box a random relay identity
/// (`ligus-box:<id>`, never read as an account id), enrolls it, and returns
/// the copy-paste command.
export const hasIssuerKey = () => invoke<boolean>("has_issuer_key");
export const setRelayIssuerKey = (key: string) =>
  invoke<void>("set_relay_issuer_key", { key });
export const generateAgentBootstrap = (role: string, label: string, expDays: number) =>
  invoke<string>("generate_agent_bootstrap", { role, label, expDays });

// ── People: co-members, DMs, invites (no directory, no handles) ───────────

/// Someone you share a workspace with, keyed by their random account id.
/// Names aren't unique: the safety code tells two people apart.
export interface CoMemberDto {
  accountId: string;
  displayName: string;
  avatarUrl: string | null;
  safetyCode: string | null;
  /// The shared workspaces disagree about their account key: nothing is
  /// sealed to them.
  keyConflict: boolean;
  /// Another co-member's name looks like this one (case, look-alike letters
  /// from other scripts): tell them apart by safety code.
  lookAlike?: boolean;
  /// Devices whose keys are verified on a shared workspace.
  devices: number;
  workspaces: { id: string; name: string }[];
  dmWorkspaceId: string | null;
  /// Their linked accounts in the workspaces you share (opt-in claims).
  /// The status is this device's cached forge check; absent when none.
  links?: LinkChipDto[];
}
export const listCoMembers = () => invoke<CoMemberDto[]>("list_co_members");

// ── Linked accounts (identity links; IDENTITY-AND-FORGES §2) ───────────────

/// A link's status on this device. Never synced: every device asks the forge
/// itself (no token, never through the relay), at most once a day per link.
export type LinkStatus =
  | { state: "verified"; checkedAt: string; handle: string | null }
  | { state: "signatureOnly" }
  | { state: "stale"; checkedAt: string; reason: string }
  | { state: "unreachable"; lastVerifiedAt: string | null; reason: string }
  | { state: "expired" }
  | { state: "invalid"; reason: string }
  | { state: "selfAsserted" }
  | { state: "notChecked"; reason: string };

export type LinkMethod = "sshSig" | "keyPublished";

export interface LinkChipDto {
  provider: string;
  host: string;
  handle: string;
  subjectId: string;
  status: LinkStatus | null;
}

export interface LinkDto extends LinkChipDto {
  linkId: string;
  method: LinkMethod | string;
  issuedAt: string;
  expiresAt: string;
  workspaces: { id: string; name: string }[];
  /// Also on this device's contact card ("discoverable by this identity").
  discoverable: boolean;
}

export interface LinkDraftDto {
  linkId: string;
  provider: string;
  host: string;
  subjectId: string;
  handle: string;
  method: LinkMethod;
  /// One statement per workspace (and one for the contact card if chosen).
  statements: { workspaceId: string; workspaceName: string; statement: string }[];
  signCommand: string;
  namespace: string;
  /// Keys the forge lists for you that this machine's ssh-agent holds.
  agentKeys: string[];
  /// The `ssh-ed25519 …` line to add as a signing key (published-key method).
  accountKeyOpenssh: string | null;
}

export interface SelfHostedForge {
  provider: string;
  host: string;
  baseUrl: string;
}
export interface LinkSettingsDto {
  checkForges: boolean;
  forges: SelfHostedForge[];
}

export const identityLinkPrepare = (args: {
  provider: string;
  host: string;
  handle: string;
  workspaceIds: string[];
  method: LinkMethod;
  discoverable: boolean;
}) => invoke<LinkDraftDto>("identity_link_prepare", args);
export const identityLinkSignWithAgent = (linkId: string, publicKey: string) =>
  invoke<Record<string, string>>("identity_link_sign_with_agent", { linkId, publicKey });
export const identityLinkPublish = (linkId: string, signatures: Record<string, string>) =>
  invoke<{ published: string[]; status: LinkStatus }>("identity_link_publish", { linkId, signatures });
export const myIdentityLinks = () => invoke<LinkDto[]>("my_identity_links");
export const identityLinkStatuses = (accountId: string, force: boolean) =>
  invoke<LinkDto[]>("identity_link_statuses", { accountId, force });
export const identityLinkRemove = (linkId: string) => invoke<number>("identity_link_remove", { linkId });
export const identityLinkSettings = () => invoke<LinkSettingsDto>("identity_link_settings");
export const setIdentityLinkSettings = (settings: LinkSettingsDto) =>
  invoke<void>("set_identity_link_settings", { settings });

export interface DmDto {
  workspaceId: string;
  /// The other person's account id.
  account: string;
  name: string;
  avatarUrl: string | null;
  safetyCode: string | null;
  /// Earlier DMs with the same person, archived (read-only) because both of
  /// you opened one at the same time.
  archived: string[];
  /// The DM's invite while this device holds it for delivery.
  inviteDelivery: InviteDelivery | null;
}
export const listDms = () => invoke<DmDto[]>("list_dms");

/// A DM invite this device holds until the other person's contact id is
/// known, then delivers once. `waiting` (no contact id yet), `warning` (their
/// keys changed since: held until you confirm), `sending`, `delivered`,
/// `joined` (they used the link you shared), `expired`, `dismissed`, `failed`.
export interface InviteDelivery {
  state: "waiting" | "warning" | "sending" | "delivered" | "joined" | "expired" | "dismissed" | "failed";
  pending: boolean;
  delivered: boolean;
  deliveredAt: number | null;
  expiresAt: number;
  /// For `warning`: why, starting with "unverified recipient".
  warning: string | null;
}

export interface OpenDmDto {
  workspaceId: string;
  /// The DM invite, on creation. Hand it over yourself unless `delivered`.
  invite: string | null;
  delivered: boolean;
  /// Not delivered yet, but held: delivered once their device is reachable.
  pending: boolean;
  inviteDelivery: InviteDelivery | null;
  safetyCode: string | null;
}
/// Open (creating on first use) the DM with a co-member and switch to it.
export const openDm = (accountId: string) => invoke<OpenDmDto>("open_dm", { accountId });
/// The link of a DM invite held for delivery (to send it yourself meanwhile).
export const heldDmInvite = (workspaceId: string) => invoke<string>("held_dm_invite", { workspaceId });
/// After the unverified-recipient warning: deliver to their current keys.
/// `safetyCode` is the code shown and compared; refused if theirs changed
/// since.
export const confirmDmInvite = (workspaceId: string, safetyCode: string) =>
  invoke<InviteDelivery>("confirm_dm_invite", { workspaceId, safetyCode });
/// Stop waiting to deliver (the link still works by hand).
export const dismissDmInvite = (workspaceId: string) => invoke<InviteDelivery | null>("dismiss_dm_invite", { workspaceId });
/// A held DM invite changed (delivered, expired, warning…).
export const onDmInviteChanged = (cb: (e: { workspaceId: string; inviteDelivery: InviteDelivery }) => void): Promise<UnlistenFn> =>
  listen<{ workspaceId: string; inviteDelivery: InviteDelivery }>("dm-invite-changed", (evt) => cb(evt.payload));

export interface CoMemberInviteDto {
  invite: string;
  name: string;
  safetyCode: string | null;
  devices: number;
  /// Delivered to their drop box, sealed to their verified devices.
  delivered: boolean;
}
/// Invite a co-member to another workspace you administer.
export const coMemberInvite = (workspaceId: string, accountId: string) =>
  invoke<CoMemberInviteDto>("co_member_invite", { workspaceId, accountId });

/// `known`: a co-member and the key matches. `mismatch`: a co-member with a
/// different key (not from them). `unknown`: compare the safety code out of
/// band. `none`: the invite carries no safety code.
export type InviteTrust = "known" | "claimed" | "mismatch" | "unknown" | "none";

export interface InviteInfoDto {
  workspaceName: string;
  isDm: boolean;
  addressedToMe: boolean;
  founderAccount: string | null;
  founderName: string | null;
  safetyCode: string | null;
  trust: InviteTrust;
  alreadyJoined: boolean;
}
/// What an invite says about who sent it, before joining.
export const inspectInvite = (code: string) => invoke<InviteInfoDto>("inspect_invite", { code });
/// Join a DM from its invite; `confirmSafetyCode` after comparing codes with
/// someone you share no workspace with.
export const joinDm = (code: string, confirmSafetyCode: boolean) =>
  invoke<WorkspaceInfoDto>("join_dm", { code, confirmSafetyCode });

export const listAgents = (sessionId: string) =>
  invoke<WorkspaceAgentDto[]>("list_agents", { sessionId });

export const addAgent = (
  sessionId: string,
  name: string,
  runtimeId: string,
  role: string,
  /** The host it runs on; omitted or "" = this device. */
  hostId?: string,
) => invoke<void>("add_agent", { sessionId, name, runtimeId, role, hostId: hostId || null });

export const removeAgent = (sessionId: string, agentId: string) =>
  invoke<void>("remove_agent", { sessionId, agentId });

// ── Agent access controls: who may use an agent, its budgets, its usage ─────
export type { AgentUsageDto } from "@/bindings/AgentUsageDto";
export type { AgentUsageRowDto } from "@/bindings/AgentUsageRowDto";
import type { AgentUsageDto } from "@/bindings/AgentUsageDto";

/// Who may use an agent ("owner": only its owner, or Admins on a shared
/// agent; "everyone"), its daily budgets (`memberTurnsPerDay`: null = the
/// default, 0 = unlimited; `usdCentsPerDay`: null = no cap) and the owner's
/// "notify me" setting. The owner's alone (an Admin's on a shared agent).
export const setAgentAccess = (
  agentId: string,
  access: "owner" | "everyone",
  memberTurnsPerDay: number | null,
  usdCentsPerDay: number | null,
  notifyOnUse: boolean,
) => invoke<void>("set_agent_access", { agentId, access, memberTurnsPerDay, usdCentsPerDay, notifyOnUse });

/// The agent's usage as this device counted it, per member: today and this
/// month (UTC days). Its owner's only.
export const getAgentUsage = (agentId: string) => invoke<AgentUsageDto>("get_agent_usage", { agentId });

// ── Queued work (spec §12.5): unanswered agent mentions + host status ────────
export type { QueuedWorkDto } from "@/bindings/QueuedWorkDto";
export type { WorkspaceHostDto } from "@/bindings/WorkspaceHostDto";

/// Every unanswered agent mention in the active workspace, each tagged with its
/// agent's host status ("online" | "offline" | "device" | "unknown").
export const listQueuedWork = () => invoke<QueuedWorkDto[]>("list_queued_work");

/// What each chat of the active workspace is waiting on (open agent
/// questions, proposals awaiting a decision, a lockdown). Chats waiting on
/// nothing are left out. Feeds the sidebar's state chips and the palette.
export type { ChatAttention } from "@/lib/sessionState";
export const listChatAttention = () =>
  invoke<import("@/lib/sessionState").ChatAttention[]>("list_chat_attention");
/// Show how many things need you on the dock icon (macOS) and the tray
/// tooltip; 0 clears it.
export const setNeedsYouCount = (count: number) => invoke<void>("set_needs_you_count", { count });

/// The active workspace's registered hosts (devices + workers) with live state.
export const listWorkspaceHosts = () =>
  invoke<WorkspaceHostDto[]>("list_workspace_hosts");

/// Whether this computer lists its tools (names and sign-in state only) on
/// its host record, so members can place agents here.
export const getListTools = () => invoke<boolean>("get_list_tools");
/// "Run other people's agents on this computer" (host.toml
/// `run_others_agents`; off by default).
export const getRunOthersAgents = () => invoke<boolean>("get_run_others_agents");
export const setRunOthersAgents = (run: boolean) => invoke<void>("set_run_others_agents", { run });
export const setListTools = (list: boolean) => invoke<void>("set_list_tools", { list });

/// Reassign an agent to a host — "run on worker instead". Empty host = owner's
/// device.
export const setAgentHost = (agentId: string, hostId: string) =>
  invoke<void>("set_agent_host", { agentId, hostId });

// ── Mention highlights: chats where the local user was @-mentioned ───────────
export type { MentionStateDto } from "@/bindings/MentionStateDto";

/// Every chat in the active workspace where the local user has been mentioned,
/// with the position of the last mention. The sidebar compares it against a
/// per-chat read cursor (localStorage) to highlight unread mentions.
export const listMentionStates = () =>
  invoke<MentionStateDto[]>("list_mention_states");

/// Self-mention state across every known workspace (each DTO tagged with its
/// `workspaceId`), so the workspace switcher can flag a background workspace
/// holding an unread self-mention. Grouped client-side by `workspaceId`.
export const listAllMentionStates = () =>
  invoke<MentionStateDto[]>("list_all_mention_states");

export const listSkills = (sessionId: string) =>
  invoke<SkillDto[]>("list_skills", { sessionId });

export const addSkillInline = (
  sessionId: string,
  name: string,
  instructions: string,
  agentIds: string[] = [],
) => invoke<void>("add_skill_inline", { sessionId, name, instructions, agentIds });

export const installSkill = (
  sessionId: string,
  name: string,
  source: string,
  agentIds: string[] = [],
) => invoke<void>("install_skill", { sessionId, name, source, agentIds });

export const removeSkill = (sessionId: string, skillId: string) =>
  invoke<void>("remove_skill", { sessionId, skillId });

export const listMcpServers = () => invoke<McpServerDto[]>("list_mcp_servers");
/// List an enabled server's tools now; returns the ones that run shell
/// commands (such a server is offered only to turns that have the shell).
export const inspectMcpServer = (serverId: string) => invoke<string[]>("inspect_mcp_server", { serverId });

export const installMcpServer = (source: string) =>
  invoke<void>("install_mcp_server", { source });

export const removeMcpServer = (serverId: string) =>
  invoke<void>("remove_mcp_server", { serverId });

export const setMcpEnabled = (serverId: string, enabled: boolean) =>
  invoke<void>("set_mcp_enabled", { serverId, enabled });

export const listProposals = (sessionId: string) =>
  invoke<ProposalDto[]>("list_proposals", { sessionId });

export const createProposal = (
  sessionId: string,
  title: string,
  body: string,
  kind: string,
  requiredApprovals: number,
) => invoke<void>("create_proposal", { sessionId, title, body, kind, requiredApprovals });

export const voteProposal = (sessionId: string, proposalId: string, approved: boolean) =>
  invoke<ProposalDto | null>("vote_proposal", { sessionId, proposalId, approved });

/// Append a refinement note (comment or change request) to a proposal's thread.
export const refineProposal = (
  sessionId: string,
  proposalId: string,
  text: string,
  requestChanges: boolean,
) => invoke<ProposalDto | null>("refine_proposal", { sessionId, proposalId, text, requestChanges });

/// Send a proposal back to the agent to revise per the thread's feedback; the
/// agent produces a linked new version and this one is marked superseded.
export const requestProposalChanges = (sessionId: string, proposalId: string) =>
  invoke<void>("request_proposal_changes", { sessionId, proposalId });

/// Archive (or restore) proposals for everyone in the workspace. Archives
/// only: the proposals stay in the event log as a paper trail. A proposal that
/// still waits on someone is refused. Resolves to the number changed. (The
/// command keeps its old name, from when this was Dismiss.)
export const archiveProposals = (
  sessionId: string,
  proposalIds: string[],
  archived: boolean,
) => invoke<number>("dismiss_proposals", { sessionId, proposalIds, dismissed: archived });

/// Hide proposals for me on this device only, or show them again. Never synced.
export const hideProposals = (proposalIds: string[], hidden: boolean) =>
  invoke<void>("hide_proposals", { proposalIds, hidden });

/// Every archived or hidden-for-me proposal in the workspace, newest first.
export const listArchivedProposals = () => invoke<ArchivedProposalDto[]>("list_archived_proposals");

/// The workspace's auto-archive days in force (`days: null`: off), and whether
/// this person may change them (an Admin).
export type ProposalArchiveSetting = { days: number | null; canEdit: boolean };
export const proposalArchiveDays = () => invoke<ProposalArchiveSetting>("proposal_archive_days");

/// Set the workspace's auto-archive days (0 = off). An Admin's.
export const setProposalArchiveDays = (days: number) => invoke<void>("set_proposal_archive_days", { days });

export const toggleReaction = (sessionId: string, messageId: string, emoji: string) =>
  invoke<void>("toggle_reaction", { sessionId, messageId, emoji });

export const listMembers = (sessionId: string) =>
  invoke<WorkspaceMemberDto[]>("list_members", { sessionId });

export const addMember = (sessionId: string, displayName: string, role: string, title: string) =>
  invoke<void>("add_member", { sessionId, displayName, role, title });

export const removeMember = (sessionId: string, memberId: string) =>
  invoke<void>("remove_member", { sessionId, memberId });

export interface RevokeResultDto {
  /** Whether the workspace key was rotated (false if no relay / no recipients). */
  rotated: boolean;
  recipients: number;
}
/// Remove a member AND rotate the workspace key so they lose read access to new
/// messages (owner/admin only). Rotation is sealed to the remaining members.
export const removeAndRevoke = (sessionId: string, memberId: string) =>
  invoke<RevokeResultDto>("remove_and_revoke", { sessionId, memberId });

// ── My devices (a `ligus serve` box enrolled as one of your devices) ─────────

export interface DeviceCodeDto {
  deviceId: string;
  label: string;
  /** Compare with the box's terminal (`ligus serve enroll` prints it). */
  fingerprint: string;
  knownWorkspace: boolean;
  alreadyMine: boolean;
  revoked: boolean;
  /** The box's own pre-enrollment member, retired on approval if asked. */
  replacesMember: { memberId: string; displayName: string } | null;
}
export interface MyDeviceDto {
  deviceId: string;
  label: string;
  fingerprint: string;
  thisDevice: boolean;
  revoked: boolean;
  lastSeen: string | null;
  /** A phone (its certificate is the phone tier). */
  phone: boolean;
  /** The label is a real name, not the "Device 1a2b3c4d" fallback. */
  named: boolean;
  /** One quiet line when another member also certified this device's key, or it never finished linking. */
  note?: string;
  /** Approved here but it never wrote anything: offered as Remove. */
  neverWritten?: boolean;
  /** It receives the workspace key without quantum protection (it runs an older Ligus). */
  classicalKeys?: boolean;
  /** Pending (approved, nothing written), Active, Idle (no signature or beat for 30 days) or Revoked. */
  state?: DeviceState;
  /** Active here, already revoked in these other workspaces: a revocation to finish. */
  revokedIn?: string[];
  /** Revoked here, still active in these other workspaces: a revocation to finish. */
  activeIn?: string[];
}
export type DeviceState = "pending" | "active" | "idle" | "revoked";
export interface DeviceRequestDto {
  hostId: string;
  label: string;
}
export interface ApproveDeviceDto {
  retired: string | null;
  retireError: string | null;
}
/// Parse an enrollment code (`hivedev1:…`) to show before approving it.
export const inspectDeviceCode = (code: string) => invoke<DeviceCodeDto>("inspect_device_code", { code });
/// Approve a box as one of your devices (signs its certificate with your
/// account key); `retireMember` also removes its separate member.
export const approveDevice = (code: string, retireMember: boolean) =>
  invoke<ApproveDeviceDto>("approve_device", { code, retireMember });
export const listMyDevices = () => invoke<MyDeviceDto[]>("list_my_devices");
/** One workspace on the Revoke everywhere sheet: `active` (to revoke) or `revoked` (already). */
export interface RevokeRowDto {
  workspaceId: string;
  name: string;
  state: "active" | "revoked";
}
export interface RevokePlanDto {
  deviceId: string;
  rows: RevokeRowDto[];
}
/** One step: `revoked` (and on the relay), `waiting` (written here, not on the relay yet), `alreadyRevoked`, or `failed` (nothing written). */
export interface RevokeStepDto {
  workspaceId: string;
  state: "revoked" | "waiting" | "alreadyRevoked" | "failed";
  message: string | null;
}
/// Every workspace on this computer where the device is one of yours.
export const revokeEverywherePlan = (deviceId: string) => invoke<RevokePlanDto>("revoke_everywhere_plan", { deviceId });
/// Revoke it in one workspace (`index` of `total`, for the passkey sheet), then push.
export const revokeDeviceInWorkspace = (deviceId: string, workspaceId: string, index: number, total: number) =>
  invoke<RevokeStepDto>("revoke_device_in_workspace", { deviceId, workspaceId, index, total });
/// Send a `waiting` workspace's revocation to its relay again.
export const revokeRetrySync = (workspaceId: string) => invoke<RevokeStepDto>("revoke_retry_sync", { workspaceId });
/** "Show my device names here" in the workspace the view shows. */
export interface DeviceNamesDto {
  shown: boolean;
  choice: boolean | null;
  alone: boolean;
  local: boolean;
}
export const deviceNamesStatus = () => invoke<DeviceNamesDto>("device_names_status", { workspaceId: shownWorkspace() });
/// `on`: your choice; `null`: back to the default (on while you're alone here).
export const setDeviceNamesShown = (on: boolean | null) =>
  invoke<DeviceNamesDto>("set_device_names_shown", { workspaceId: shownWorkspace(), on });
/// Rename one of your devices: a synced name every member sees; empty clears it.
export const renameDevice = (deviceId: string, label: string) => invoke<void>("rename_device", { deviceId, label });

/// Another computer's link request (`liguslink1:`), as Add a computer shows it.
export interface ComputerRequestDto {
  deviceId: string;
  label: string;
  /** Compare with the computer's screen. */
  fingerprint: string;
  alreadyMine: boolean;
  revoked: boolean;
  /** Already in the workspace as someone else (their name): it signed as them. */
  someoneElses: string | null;
  /** Members who certified this computer's key without it acting for them: shown, never a refusal. */
  alsoCertifiedBy?: string[];
  /** The separate member this computer proved it was here. */
  previousMember: { memberId: string; displayName: string } | null;
  /** This desktop's fingerprint: the computer shows it when it redeems. */
  thisDesktop: string;
}
export interface ComputerGrantDto {
  /** `ligusgrant1:…`, sealed to the computer that asked. */
  grant: string;
  expiresInMinutes: number;
  thisDesktop: string;
  previousMember: { memberId: string; displayName: string } | null;
}
/// Check a computer's link request (nothing written).
export const inspectComputerRequest = (request: string) =>
  invoke<ComputerRequestDto>("inspect_computer_request", { request });
/// "Add a computer": certify it as one of your devices in the active
/// workspace (opens the passkey sheet) and get the grant to paste on it.
export const addComputer = (request: string, fingerprint: string) =>
  invoke<ComputerGrantDto>("add_computer", { request, fingerprint });
/// Remove the separate member a just-added computer was (its own passkey
/// confirmation).
export const removeDuplicateMember = (memberId: string) => invoke<void>("remove_duplicate_member", { memberId });

/// A phone's `ligusphone1:` code, checked (nothing written).
export interface PhoneCodeDto {
  /// The phone's workspace device id, as the phone presents it.
  deviceId: string;
  label: string;
  /// Compare with the phone's screen (Settings > This phone).
  fingerprint: string;
  standing: "new" | "alreadyMine" | "revoked" | "conflict";
  /// Why it can't be certified (revoked, conflict).
  problem: string | null;
  workspaceId: string;
}
/// Check a phone code: its signature, key and where the device stands here.
export const inspectPhoneCode = (code: string) => invoke<PhoneCodeDto>("inspect_phone_code", { code });
/// "Add this phone": certify the phone as one of your devices (the phone
/// tier). Opens the passkey sheet; refused without your passkey. Returns the
/// certified device id.
export const certifyPhoneCode = (code: string, fingerprint: string, workspaceId: string) =>
  invoke<string>("certify_phone_code", { code, fingerprint, workspaceId });
/// "Add a phone" by QR (the phone scans this desktop's code). The offer lives
/// in the app's memory only; the page gets the QR as an SVG image, never as
/// text.
export interface EnrollAccountDto {
  /// Who the phone will act as.
  displayName: string;
  role: string;
  workspaceName: string;
  /// Another current member here has the same display name.
  nameCollision: boolean;
}
export interface PhoneEnrollOfferDto {
  /// The QR code as an SVG drawn by the app (black on white).
  qrSvg: string;
  rid: string;
  /// Unix seconds.
  expiresAt: number;
  account: EnrollAccountDto;
}
export interface EnrollPhoneDto {
  deviceId: string;
  /// The name the phone gives itself.
  label: string;
  fingerprint: string;
  standing: "new" | "alreadyMine" | "revoked" | "conflict";
  problem: string | null;
  /// The box that relayed the phone's request.
  via: string;
  /// One of your devices already has this name.
  duplicateLabel: boolean;
  /// The phone reset its key and names the phone it was: one of yours.
  /// Adding it offers to remove that one in the same step.
  replaces?: { deviceId: string; label: string } | null;
}
export interface PhoneEnrollPollDto {
  state: "none" | "waiting" | "request" | "aborted" | "expired";
  rid: string | null;
  expiresAt: number | null;
  phone: EnrollPhoneDto | null;
  /// "Add this phone" is enabled once this reaches 0 (the 5-second hold).
  holdRemainingMs: number | null;
}
export interface PhoneEnrollApprovedDto {
  deviceId: string;
  label: string;
  /// The desktop keeps watching for other phones until then (Unix seconds).
  watchingUntil: number;
  /// The phone's previous device was removed in the same step.
  replaced?: boolean;
  /// Why it wasn't (the phone is added either way).
  replaceError?: string | null;
}
/// One precheck finding: a stable `code` the panel turns into a link to the
/// fix, the words, and whether it stops Show code.
export interface PhoneEnrollPrecheckReasonDto {
  code: "localWorkspace" | "noRelay" | "notYourDevice" | "noAccount" | "noPasskey" | "noBox" | "noBoxOnline" | (string & {});
  text: string;
  blocking: boolean;
}
export interface PhoneEnrollPrecheckDto {
  ready: boolean;
  /// The blocking reasons' texts.
  missing: string[];
  /// Every finding, blocking or not (absent from older builds).
  reasons?: PhoneEnrollPrecheckReasonDto[];
}
export interface TripwirePhoneDto {
  deviceId: string;
  label: string;
  fingerprint: string;
}
/// Another phone answered a code after its phone was added.
export interface PhoneEnrollTripwireDto {
  rid: string;
  added: TripwirePhoneDto;
  other: TripwirePhoneDto;
}
/// Can this desktop add a phone by QR now (workspace, relay, passkey)?
export const phoneEnrollPrecheck = () => invoke<PhoneEnrollPrecheckDto>("phone_enroll_precheck");
/// Show code: a new offer; the window is content protected while it shows.
export const phoneEnrollOfferStart = () => invoke<PhoneEnrollOfferDto>("phone_enroll_offer_start");
/// Show the same offer's QR again after it was hidden.
export const phoneEnrollOfferShow = () => invoke<PhoneEnrollOfferDto>("phone_enroll_offer_show");
/// Hide the QR (the window lost focus); the offer stays.
export const phoneEnrollOfferHide = () => invoke<void>("phone_enroll_offer_hide");
/// Close the offer.
export const phoneEnrollOfferCancel = () => invoke<void>("phone_enroll_offer_cancel");
/// Look for the phone's request (call again only after the last one settled).
export const phoneEnrollOfferPoll = () => invoke<PhoneEnrollPollDto>("phone_enroll_offer_poll");
/// Add this phone: certify it with your passkey (after the hold).
export const phoneEnrollOfferApprove = (rid: string, fingerprint: string, replacePrevious = false) =>
  invoke<PhoneEnrollApprovedDto>("phone_enroll_offer_approve", { rid, fingerprint, replacePrevious });
/// Not my phone: answer declined and close the offer.
export const phoneEnrollOfferDecline = (rid: string) => invoke<void>("phone_enroll_offer_decline", { rid });
export const onPhoneEnrollTripwire = (cb: (e: PhoneEnrollTripwireDto) => void): Promise<UnlistenFn> =>
  listen<PhoneEnrollTripwireDto>("phone-enroll://tripwire", (evt) => cb(evt.payload));
/// Hosts naming you as their owner that you haven't approved yet.
export const listDeviceRequests = () => invoke<DeviceRequestDto[]>("list_device_requests");
/// Revoke one of your devices: every member stops accepting its events.
export const revokeMyDevice = (deviceId: string) => invoke<void>("revoke_my_device", { deviceId });

/// A phone a serve box reports it has paired (its sealed, signed report).
export interface DevicePairingDto {
  deviceId: string;
  hostId: string;
  hostLabel: string;
  /** The pairing's name on that box. */
  name: string;
  /** When the phone last talked to that box (unix seconds, to the minute). */
  lastSeen: number | null;
  reportedAt: number;
}
/// The phones the workspace's boxes report they have paired.
export const listDevicePairings = () => invoke<DevicePairingDto[]>("list_device_pairings");

/// One of your phones whose pairing with a box ended while it stays your
/// device: the box unpaired it (`by: "box"`) or the phone forgot the box
/// (`by: "phone"`). The Inbox asks whether to remove the device too.
export interface UnpairedPhoneDto {
  deviceId: string;
  name: string;
  hostId: string;
  hostLabel: string;
  by: "box" | "phone";
  /** When the pairing ended (unix seconds, to the minute). */
  at: number;
}
export const listUnpairedPhones = () => invoke<UnpairedPhoneDto[]>("list_unpaired_phones");
/// Keep the device: don't ask again about this unpairing.
export const keepUnpairedPhone = (hostId: string, deviceId: string, at: number) =>
  invoke<void>("keep_unpaired_phone", { hostId, deviceId, at });

export type RevocationStepState = "pending" | "done" | "failed" | "not_applicable";
export interface RevocationStep {
  state: RevocationStepState;
  detail?: string;
  at: number;
  attempts: number;
}
/// What one serve box did about a revoked phone device (its sealed report).
export interface DeviceRevocationDto {
  hostId: string;
  hostLabel: string;
  reportedAt: number;
  /** "revoked: tunnel cut, push removed, session ended" (or what's left). */
  summary: string;
  complete: boolean;
  deviceId: string;
  name: string;
  revokedAt: number;
  tunnel: RevocationStep;
  push: RevocationStep;
  session: RevocationStep;
}
/// Phone revocation status reported by the boxes the phone was paired with.
export const listDeviceRevocations = () => invoke<DeviceRevocationDto[]>("list_device_revocations");
/// Ask those boxes to retry the unfinished steps now.
export const retryDeviceRevocation = (deviceId: string) => invoke<void>("retry_device_revocation", { deviceId });

export const setMemberRole = (sessionId: string, memberId: string, role: string) =>
  invoke<void>("set_member_role", { sessionId, memberId, role });

export const listVaults = (sessionId: string) =>
  invoke<VaultSourceDto[]>("list_vaults", { sessionId });

export const addVault = (
  sessionId: string,
  kind: string,
  reference: string,
  agentIds: string[] = [],
) => invoke<void>("add_vault", { sessionId, kind, reference, agentIds });

export const removeVault = (sessionId: string, url: string) =>
  invoke<void>("remove_vault", { sessionId, url });

export const previewVault = (url: string) => invoke<string>("preview_vault", { url });

/// Subscribe to streaming chat updates. Returns an unlisten function.
export const onChatStream = (
  cb: (e: ChatStreamEvent) => void,
): Promise<UnlistenFn> =>
  listen<ChatStreamEvent>("chat://stream", (evt) => cb(evt.payload));

/// Subscribe to live background-activity (tool calls, results, thinking) for a
/// running subprocess-agent turn. Ephemeral — shown under the generating bubble.
export const onChatActivity = (
  cb: (e: ChatActivityEvent) => void,
): Promise<UnlistenFn> =>
  listen<ChatActivityEvent>("chat://activity", (evt) => cb(evt.payload));

export type { ChatActivityEvent };

/// Real connection health for the relay sync loop, updated on every sync
/// attempt: `live` (last sync ok), `limited` (syncing, but the relay refused
/// this workspace's writes, e.g. "workspace full", or the room is truncated;
/// see `lastError`), `error` (last sync failed — see `lastError`), or
/// `offline` (not syncing / no relay).
export type ConnectionState = "live" | "limited" | "error" | "offline" | "needs_key";

export interface SyncStatusDto {
  relayConfigured: boolean;
  relayUrl: string;
  room: string;
  encrypted: boolean;
  /// Live health, so the UI reflects a dead relay / bad key instead of just
  /// "a URL is set".
  connectionState: ConnectionState;
  /// Actionable message from the last failed sync (null when healthy).
  lastError: string | null;
  /// Events of the active workspace held aside until this device can judge
  /// them (a certificate or admission not here yet, a disputed account key).
  /// They never stop sync and apply on their own once it arrives.
  heldEvents?: number;
  /// Signing devices among the held events.
  heldSigners?: number;
  /// Held events given up (past every cap and refetch try, or older than
  /// 30 days): missing on this device. One dropped by a cap is fetched
  /// again from the relay once what it waited for arrives.
  heldDropped?: number;
}

export const syncStatus = () => invoke<SyncStatusDto>("sync_status");

/// Whether sending in a chat waits for its workspace's founder (their signed
/// founding hasn't synced to this device yet). A state, not a failure.
export interface FounderStatusDto {
  waiting: boolean;
  founderName: string | null;
}
export const founderStatus = (sessionId: string) => invoke<FounderStatusDto>("founder_status", { sessionId });

export type RelayProbeStatus =
  | "ok"
  | "unauthorized"
  | "httpError"
  | "unreachable"
  | "unconfigured";

export interface RelayProbeDto {
  status: RelayProbeStatus;
  detail: string;
}

/// Actually hit the configured relay and report reachability + auth, as opposed
/// to `sync_status` which only reflects whether a URL is set.
export const probeRelay = () => invoke<RelayProbeDto>("probe_relay");

/// Probe a URL + token being entered (onboarding/settings), before saving it.
export const probeRelayAt = (url: string, accessToken: string | null) =>
  invoke<RelayProbeDto>("probe_relay_at", { url, accessToken });

export interface WorkspaceInfoDto {
  id: string;
  name: string;
  /** "local" | "room" */
  kind: string;
  active: boolean;
  /** Optional workspace icon as a `data:` URL; rail renders it over initials. */
  iconUrl?: string | null;
}

/// The selectable workspaces: "My workspace" (local) + any joined relay room.
export const listWorkspaces = () => invoke<WorkspaceInfoDto[]>("list_workspaces");

/// Scope the chat list to a workspace (local id or a joined room id).
export const setActiveWorkspace = (workspaceId: string) =>
  invoke<void>("set_active_workspace", { workspaceId });

/// Point the effective code dir at a chat's isolated worktree (or `null` to
/// revert to the active workspace's folder). No-op fallback on a non-git root.
export const setActiveChat = (sessionId: string | null) =>
  invoke<void>("set_active_chat", { sessionId });

/// Set a workspace icon (a `data:image/…` URL), or clear it with `null`.
export const setWorkspaceIcon = (workspaceId: string, icon: string | null) =>
  invoke<void>("set_workspace_icon", { workspaceId, icon });

/// Create a new team workspace (generates a room + E2EE key), switch to it.
/// `relayUrl`: the relay the creator picked ("" = none); omitted keeps the
/// currently configured relay.
export const createWorkspace = (name: string, relayUrl?: string) =>
  invoke<WorkspaceInfoDto>("create_workspace", { name, relayUrl: relayUrl ?? null });

/// Join a team workspace from an invite code (`hivews1:…`).
export const joinWorkspace = (invite: string) =>
  invoke<WorkspaceInfoDto>("join_workspace", { invite });

/// Shareable invite code for a workspace (bundles relay + room + key).
export const workspaceInvite = (workspaceId: string) =>
  invoke<string>("workspace_invite", { workspaceId });

/// A box's join request (`ligusjoin1:…` from `ligus admit request`), read
/// so the Admin can compare its fingerprint with the box's own.
export type BoxRequest = { fingerprint: string; label: string; accountId: string };
export const inspectBoxRequest = (request: string) => invoke<BoxRequest>("inspect_box_request", { request });

/// A box admission: `ligusadmit1:…` sealed to the box that asked, or a bearer
/// `hivews1:…` code for a Kubernetes Secret. Single use, expiring.
export type BoxAdmission = { code: string; sealed: boolean; expiresInMinutes: number };
/// Admit a `ligus serve` / `ligus worker` box as its own service member
/// (Admins; confirmed with a passkey).
export const admitBox = (workspaceId: string, request: string | null, ttlMinutes: number | null) =>
  invoke<BoxAdmission>("admit_box", { workspaceId, request, ttlMinutes });

// ── Code-match approval (docs/design/code-match-approval.md 7.2) ──────────

/// Who is checking a request, as this device reads the claims.
export type ApprovalClaimDto =
  | { state: "unclaimed" }
  | { state: "mine" }
  | { state: "claimedBy"; name: string }
  | { state: "contested"; name: string | null };

/// A live request in a workspace's approval mailbox that this device can approve.
export interface ApprovalDto {
  workspaceId: string;
  workspaceName: string;
  rid: string;
  /// `presence`: a passkey hand-off (another device of yours sent one
  /// drafted change for your passkey).
  kind: "box" | "computer" | "phone" | "presence";
  label: string;
  /// The 80-bit fingerprint (Details only).
  fingerprint: string;
  createdAt: number;
  expiresAt: number;
  /// The approval address's relay.
  relay: string;
  claim: ApprovalClaimDto;
  /// Live requests of the same group in this workspace ("2 devices are asking").
  parallel: number;
  /// The phase of this device's session for it, if one is open.
  phase: ApprovalPhase | null;
  /// The label looks like an existing device or member name.
  nameClash?: boolean;
  /// A hand-off: what the change does (rendered from the draft) and the code
  /// the terminal printed.
  summary?: string | null;
  code?: string | null;
}

/// A device-local Inbox fact kept for a day.
export interface ApprovalFactDto {
  /// The request's rid (what dismisses it).
  key: string;
  /// `notMe`: you said Not me to a hand-off (the Inbox offers My devices).
  kind: "mismatch" | "didntFinish" | "notMe";
  workspaceId: string;
  label: string;
  at: number;
  /// The Inbox line and its "?", worded by the runtime.
  text?: string;
  help?: string;
}

export interface ApprovalsDto {
  requests: ApprovalDto[];
  facts: ApprovalFactDto[];
}

export type ApprovalPhase =
  | "waiting"
  | "code"
  | "confirming"
  | "passkey"
  | "approved"
  | "mismatch"
  | "declined"
  | "expired"
  | "didntFinish"
  | "ended"
  | "failed";

/// An approval open on this device.
export interface ApprovalSessionDto {
  rid: string;
  workspaceId: string;
  kind: "box" | "computer" | "phone" | "presence";
  label: string;
  fingerprint: string;
  relay: string;
  createdAt: number;
  phase: ApprovalPhase;
  /// "K7Q4 M9X2": compared by eye, never copied.
  code: string | null;
  spelled: string | null;
  expiresAt: number | null;
  /// When the code appeared (the 3-second hold starts here).
  codeAt: number | null;
  message: string | null;
  /// A hand-off: what the change does, from the draft, and its event kind.
  summary?: string | null;
  changeKind?: string | null;
  /// A computer link: the person's other workspaces it brings.
  more?: ApprovalMoreDto[];
  /// Which passkey is up when there is more than one ("2 of 3").
  step?: string | null;
}

/// One more workspace a computer link brings. `state`: offered, skipped
/// (this device can't add the computer there), leftOut (too many at once),
/// notTaken (the computer keeps one workspace), adding, added, notAdded.
export interface ApprovalMoreDto {
  workspaceId: string;
  name: string;
  state: string;
  message: string | null;
}

/// A workspace's approval address (`ligusaddr1:`): not a secret.
export interface ApprovalAddressDto {
  address: string;
  relay: string;
  canReset: boolean;
}

export const listApprovals = () => invoke<ApprovalsDto>("list_approvals");
export const approvalDismissFact = (key: string) => invoke<void>("approval_dismiss_fact", { key });
export const getApprovalAddress = (workspaceId: string) => invoke<ApprovalAddressDto>("get_approval_address", { workspaceId });
export const resetApprovalAddress = (workspaceId: string) => invoke<ApprovalAddressDto>("reset_approval_address", { workspaceId });
/// Pasted request text that is a live request: run the code match for it.
export const approvalMatchPaste = (text: string) => invoke<{ workspaceId: string; rid: string } | null>("approval_match_paste", { text });
export const approvalSession = (rid: string) => invoke<ApprovalSessionDto | null>("approval_session", { rid });
export const approvalOpen = (workspaceId: string, rid: string) => invoke<ApprovalSessionDto>("approval_open", { workspaceId, rid });
export const approvalCodesMatch = (rid: string) => invoke<ApprovalSessionDto>("approval_codes_match", { rid });
export const approvalDontMatch = (rid: string) => invoke<ApprovalSessionDto>("approval_dont_match", { rid });
export const approvalExpire = (rid: string) => invoke<ApprovalSessionDto>("approval_expire", { rid });
export const approvalEnd = (workspaceId: string, rid: string) => invoke<void>("approval_end", { workspaceId, rid });
export const approvalDecline = (workspaceId: string, rid: string) => invoke<void>("approval_decline", { workspaceId, rid });
export const approvalForget = (rid: string) => invoke<void>("approval_forget", { rid });
export const onApprovalsChanged = (cb: () => void): Promise<UnlistenFn> => listen("approvals://changed", () => cb());
export const onApprovalSession = (cb: (s: ApprovalSessionDto) => void): Promise<UnlistenFn> =>
  listen<ApprovalSessionDto>("approvals://session", (evt) => cb(evt.payload));

/// An invite delivered to this device's contact drop box (sealed to it,
/// opened locally).
export type PendingInvite = {
  relay: string;
  seq: number;
  isDm: boolean;
  workspaceName: string;
  founderAccount: string | null;
  founderName: string | null;
  safetyCode: string | null;
  trust: InviteTrust;
  code: string;
};
export type PendingInvites = {
  /// "on" | "unsupported" (the relay has no contact routes: invites come as
  /// links and QR codes only) | "noRelay".
  contacts: string;
  invites: PendingInvite[];
};

/// Refresh this device's contact and read its drop boxes.
export const listPendingInvites = () => invoke<PendingInvites>("list_pending_invites");

/// Accept a delivered invite (a DM from someone you share no workspace with
/// needs `confirmSafetyCode` after comparing codes).
export const acceptPendingInvite = (invite: PendingInvite, confirmSafetyCode = false) =>
  invoke<WorkspaceInfoDto>("accept_pending_invite", {
    relay: invite.relay,
    seq: invite.seq,
    code: invite.code,
    confirmSafetyCode,
  });

/// Dismiss a delivered invite (deleted on the relay at the next read).
export const dismissPendingInvite = (invite: PendingInvite) =>
  invoke<void>("dismiss_pending_invite", { relay: invite.relay, seq: invite.seq });

/// Remove a team workspace from this device only (the rail); you stay a member.
export const removeWorkspace = (workspaceId: string) =>
  invoke<void>("remove_workspace", { workspaceId });

/// What leaving a workspace would do: "ready", "passkey" (your passkey
/// confirms it), "left" (already asked to leave) or "refused" (why, in
/// `refusal`). `line` and `reminder` are the confirmation's text.
export interface LeaveCheckDto {
  state: "ready" | "passkey" | "left" | "refused";
  refusal: string | null;
  line: string;
  reminder: string;
}
export const leaveWorkspaceCheck = (workspaceId: string) => invoke<LeaveCheckDto>("leave_workspace_check", { workspaceId });
/// Leave a team workspace: others see you as asked to leave, then it is
/// removed from this device. Not a revocation of any device.
export const leaveWorkspace = (workspaceId: string) => invoke<void>("leave_workspace", { workspaceId });

export type ClaudePermissionMode =
  | "default"
  | "acceptEdits"
  | "runCommands"
  | "bypassPermissions";

export interface ConnectionSettingsDto {
  relayUrl: string;
  room: string;
  hasWorkspaceKey: boolean;
  hasApiKey: boolean;
  /// Whether a relay access token (for a token-gated relay) is set.
  hasRelayAccessToken: boolean;
  permissionMode: ClaudePermissionMode;
}

export const getConnectionSettings = () =>
  invoke<ConnectionSettingsDto>("get_connection_settings");

/// Update connection settings. For `workspaceKey`/`apiKey`/`relayAccessToken`:
/// pass `null` to leave unchanged, "" to clear, or a value to set (secrets
/// aren't echoed back).
export const updateConnectionSettings = (args: {
  relayUrl: string;
  room: string;
  workspaceKey: string | null;
  apiKey: string | null;
  relayAccessToken: string | null;
  permissionMode: ClaudePermissionMode;
}) => invoke<ConnectionSettingsDto>("update_connection_settings", args);

/// Fires when the background relay sync applies remote events.
export const onWorkspaceSynced = (cb: () => void): Promise<UnlistenFn> =>
  listen("workspace://synced", () => cb());

/// Fires when the background relay sync fails. The payload is an actionable
/// error message (e.g. "unauthorized — check your relay token"), mirrored into
/// `sync_status`'s `lastError` / `connectionState: "error"`.
export const onSyncError = (cb: (message: string) => void): Promise<UnlistenFn> =>
  listen<string>("workspace://sync-error", (evt) => cb(evt.payload));

/// Fires once when this device syncs a removal of the local user from the active
/// workspace (an owner/admin removed them). Payload is the workspace id.
export const onWorkspaceRemoved = (cb: (workspaceId: string) => void): Promise<UnlistenFn> =>
  listen<string>("workspace://removed", (evt) => cb(evt.payload));

/// Fires when a system-tray menu item asks the UI to navigate. The payload is a
/// route string: `"friends"`, `"settings"`, or `"settings:<Tab>"`.
export const onTrayNavigate = (cb: (route: string) => void): Promise<UnlistenFn> =>
  listen<string>("tray://navigate", (evt) => cb(evt.payload));

/// Tint the native title bar to match the app background (Windows 11; no-op
/// elsewhere). Called by `applyTheme` on launch and every theme change.
export const setTitlebarColor = (r: number, g: number, b: number, dark: boolean) =>
  invoke<void>("set_titlebar_color", { r, g, b, dark });

/// Mirror the theme to the app data dir so `ligus serve` on this machine can
/// tell a paired phone which theme to follow ("Match host").
export const saveAppearance = (palette: string, mode: string) =>
  invoke<void>("save_appearance", { palette, mode });

/// Factory reset: wipe all local data (chats, identity, keys, settings,
/// workspaces) and relaunch the app. The backend defers the actual deletion to
/// the next launch (the DB file is open/locked) and restarts immediately.
export const resetLocalData = () => invoke<void>("reset_local_data");

/// Scheduled / triggered agents (Settings → Schedules).
export type ScheduleTrigger =
  | { kind: "interval"; every_secs: number }
  | { kind: "daily_at"; hour: number; minute: number };

export interface ScheduledAgent {
  id: string;
  enabled: boolean;
  label: string;
  workspaceId: string | null;
  runtimeId: string;
  prompt: string;
  trigger: ScheduleTrigger;
  lastRun: string | null;
}

export const listSchedules = () => invoke<ScheduledAgent[]>("list_schedules");
export const addSchedule = (args: {
  label: string;
  prompt: string;
  runtimeId?: string;
  workspaceId?: string;
  trigger: ScheduleTrigger;
}) => invoke<ScheduledAgent>("add_schedule", args);
export const removeSchedule = (id: string) => invoke<void>("remove_schedule", { id });
export const setScheduleEnabled = (id: string, enabled: boolean) =>
  invoke<void>("set_schedule_enabled", { id, enabled });

/// `/summarize` — post a model summary of the chat (transcript kept intact).
export const summarizeChat = (sessionId: string) => invoke<void>("summarize_chat", { sessionId });
/// `/compact` — collapse the conversation into a single summary checkpoint.
export const compactChat = (sessionId: string) => invoke<void>("compact_chat", { sessionId });

/// Add a remote HTTP MCP server by URL (e.g. a hosted server like Linear's).
/// `bearerToken` (optional) is a static token stored on this device only;
/// omit it to leave any saved token alone.
export const addRemoteMcpServer = (id: string, url: string, bearerToken?: string) =>
  invoke<void>("add_remote_mcp_server", { id, url, bearerToken });
/// Save (or clear, with "") a static bearer token for an HTTP MCP server. The
/// token stays on this device and is never read back — `McpServerDto` only
/// reports `hasBearerToken`. Resolves to whether a token is now set.
export const setMcpBearerToken = (serverId: string, token: string) =>
  invoke<boolean>("set_mcp_bearer_token", { serverId, token });
/// Connect a remote MCP server via OAuth 2.1 + PKCE (opens the browser).
export const authorizeMcpServer = (serverId: string, scope?: string) =>
  invoke<void>("authorize_mcp_server", { serverId, scope });

/// Carry out an approved proposal (agreement-gated): a structured command
/// runs its exact argv; anything else goes to the producing agent (or
/// `targetAgentId`) as the exact instruction the preview shows.
export const implementProposal = (sessionId: string, proposalId: string, targetAgentId?: string | null) =>
  invoke<void>("implement_proposal", { sessionId, proposalId, targetAgentId: targetAgentId ?? null });

/// "Apply on ‹host›": ask one host to apply an approved proposal. That host
/// applies it once and reports back; nobody else applies it meanwhile.
/// Returns the request id.
export const requestApplyOnHost = (sessionId: string, proposalId: string, hostDeviceId: string) =>
  invoke<string>("request_apply_on_host", { sessionId, proposalId, hostDeviceId });

/// Withdraw an open apply request (yours, or any as an Admin).
export const withdrawApplyRequest = (sessionId: string, requestId: string) =>
  invoke<void>("withdraw_apply_request", { sessionId, requestId });

/// What Implement will do, exactly (built by the same function that runs it).
export const getImplementPlan = (sessionId: string, proposalId: string, targetAgentId?: string | null) =>
  invoke<ImplementPreviewDto>("get_implement_plan", { sessionId, proposalId, targetAgentId: targetAgentId ?? null });

/// Who a decision card is put to.
export type AskAudienceDto = {
  kind: "people" | "room";
  memberIds?: string[];
  /// The named people's roster names, in order.
  names?: string[];
  minRole?: "contributor" | "admin" | "owner" | null;
};

/// What answering a grant card lets the host do (written only by the host).
export type AskEffectDto = {
  kind: "permission" | "secret" | string;
  tool: string;
  /// The agent's own description (unverified; shown as "… describes it as").
  title: string;
  /// The call's own content, verbatim: the command, the files and content.
  detail: string;
  cwd: string;
  hostDeviceId?: string | null;
  hostLabel: string;
  /// An answer needs the person's passkey.
  presenceRequired: boolean;
  standing: boolean;
  /// Too large to review on a card: Deny only.
  tooLarge: boolean;
  /// An access card's grant, in Ligus's words (never the agent's).
  access?: AccessViewDto | null;
};

/// One thing an access card grants, as Ligus words it.
export type AccessItemDto = {
  kind: "host" | "preset" | "web" | "github" | "mcp" | "shell" | "path" | string;
  /// "Reach www.amazon.com (site: amazon.com)".
  line: string;
  /// A host (punycode) and its registrable domain, which the card emphasizes.
  host?: string | null;
  site?: string | null;
  /// The agent found the host itself; the person didn't link it.
  agentFound: boolean;
  risks?: string[];
};

/// What an access card grants.
export type AccessViewDto = {
  items: AccessItemDto[];
  /// "This chat: @coder's turns you start here, on Ana's mbp, for 7 days".
  chatScope: string;
  chatDays: number;
  /// The viewer is an Admin or Owner: the card links to Settings, where
  /// workspace-wide access is set (never on the card itself).
  workspaceLink?: boolean;
};

export type AskOriginDto = { via: "subagent" | "chat" | "outside" | string; label: string; chatId?: string | null; runtime: string };

export type AskVoteDto = { memberId: string; name: string; deviceId?: string | null; atMs: number };

/// An agent's question in a chat, as the decision card draws it (the same
/// card every surface builds: ligus_runtime::ask_view).
export type AskDto = {
  askId: string;
  chatId: string;
  /// The asking turn (its reply message): the card sits there.
  turnId?: string | null;
  agentName: string;
  kind: "question" | "permission" | "secret" | "access";
  /// 2 for a card with the 0.4 rules, 0 for an older ligus_ask_human one.
  v: number;
  /// The agent's words, cleaned, plain text (never Markdown).
  question: string;
  options: string[];
  allowText: boolean;
  audience: AskAudienceDto;
  quorum: number;
  /// This person may answer it.
  eligible: boolean;
  effect?: AskEffectDto | null;
  origin?: AskOriginDto | null;
  tally: number[];
  expiresAtMs: number;
  open: boolean;
  /// Open and not expired: the buttons show.
  live: boolean;
  declined: boolean;
  answer?: string | null;
  answerText?: string | null;
  answeredBy: AskVoteDto[];
  olderAnswerUncounted: boolean;
  /// Posted by someone other than the agent or its host: theirs, never a grant.
  postedBy?: string | null;
  atMs: number;
  /// An access card that was allowed: for this turn or this chat.
  granted?: "turn" | "chat" | null;
  /// Who revoked an access grant, and when.
  revokedBy?: AskVoteDto | null;
};

/// One access grant (Settings → Guards → Access you've given agents).
export type AccessGrantDto = {
  workspaceId: string;
  chatId: string;
  chatTitle: string;
  grantId: string;
  agentName: string;
  scope: "turn" | "chat";
  items: string[];
  grantorId: string;
  grantorName: string;
  hostDeviceId: string;
  givenAtMs: number;
  expiresAtMs: number;
  inForce: boolean;
  ended?: string | null;
  /// This device applies it (it runs the agent).
  heldHere: boolean;
  /// You allowed it.
  mine: boolean;
};

/// Access-card grants you gave, and the ones this device applies.
export const listAccessGrants = (workspaceId?: string | null) => invoke<AccessGrantDto[]>("list_access_grants", { workspaceId: workspaceId ?? null });
/// Take back a grant you gave, everywhere (a signed answer).
export const revokeAccessGrant = (sessionId: string, grantId: string) => invoke<void>("revoke_access_grant", { sessionId, grantId });
/// Stop applying a grant on this device (writes nothing).
export const dropAccessGrant = (workspaceId: string, grantId: string) => invoke<void>("drop_access_grant", { workspaceId, grantId });
/// "Accept access grants from people using my agents" (this device only).
export const getAcceptAccessGrants = () => invoke<boolean>("get_accept_access_grants");
export const setAcceptAccessGrants = (enabled: boolean) => invoke<void>("set_accept_access_grants", { enabled });

/// The agents' questions in a chat, newest first.
export const listAsks = (sessionId: string) => invoke<AskDto[]>("list_asks", { sessionId });

/// What a person picked on a card.
export type AskChoice = { optionIndex?: number | null; text?: string; decline?: boolean };

/// Answer a card: an option, free text where allowed, or Not now. The answer
/// is bound to the signed question this device holds; a grant that needs it
/// asks for your passkey first.
export const answerAsk = (sessionId: string, askId: string, choice: AskChoice) =>
  invoke<void>("answer_ask", {
    sessionId,
    askId,
    optionIndex: choice.optionIndex ?? null,
    text: choice.text ?? null,
    decline: choice.decline ?? null,
  });

/// Check for an app update. Resolves to the new version if one is available,
/// null if up to date; rejects with a friendly message if the updater isn't
/// configured yet (#144).
export const checkForUpdate = () => invoke<string | null>("check_for_update");

/// Download + install the latest signed update in place and relaunch (VSCode
/// style). Resolves by relaunching on success; rejects if the updater isn't
/// configured / no signed release yet — so the caller can fall back to the
/// release page.
export const installUpdate = () => invoke<void>("install_update");

/// Download progress for `installUpdate`, streamed from the updater.
export interface UpdateProgress {
  downloaded?: number;
  total?: number | null;
  done?: boolean;
}
export const onUpdateProgress = (cb: (p: UpdateProgress) => void): Promise<UnlistenFn> =>
  listen<UpdateProgress>("update://progress", (e) => cb(e.payload));

/// Linear context source (#145 L3): pull issues from the connected Linear MCP
/// server as a block to insert into the composer.
export const linearIssuesContext = () => invoke<string>("linear_issues_context");

/// Store a remote MCP server's OAuth client credentials before connecting
/// (e.g. a Linear OAuth app's Client ID + secret). Secret stays local.
export const setMcpOauthClient = (serverId: string, clientId: string, clientSecret?: string) =>
  invoke<void>("set_mcp_oauth_client", { serverId, clientId, clientSecret });

/// Lightweight "is a newer published version available?" check (independent of
/// the auto-updater). Returns the update info, or null when current / dev / offline.
export interface AppUpdateInfo { tag: string; name: string; url: string; notes: string }
export const checkForAppUpdate = () => invoke<AppUpdateInfo | null>("check_for_app_update");

/// Selected Claude Code CLI model alias (`--model`); empty = the CLI default.
export const getClaudeCodeModel = () => invoke<string>("get_claude_code_model");
export const setClaudeCodeModel = (model: string) =>
  invoke<void>("set_claude_code_model", { model });

/// A model to offer for the local Claude Code CLI. `value` is passed to
/// `--model` verbatim (empty = the CLI's own default).
export interface ClaudeModelOption {
  value: string;
  label: string;
  description: string | null;
}
/// Base aliases merged with whatever Claude Code has cached as available for
/// this account (Fable, …), so the picker mirrors the CLI's own `/model` list.
/// Falls back to the base aliases if the CLI cache isn't present.
export const listClaudeCodeModels = () =>
  invoke<ClaudeModelOption[]>("list_claude_code_models");

/// Set the Primary Runtime's model (the default Anthropic model shown in
/// Settings → Models). Persisted; applies immediately.
export const setDefaultModel = (model: string) =>
  invoke<void>("set_default_model", { model });

/// Set which runtime new chats default to (the per-row "Set default" in
/// Settings → Models). Persisted; drives `isDefault` in listRuntimes.
export const setDefaultRuntime = (runtimeId: string) =>
  invoke<void>("set_default_runtime", { runtimeId });

// --- Agentic workflows -------------------------------------------------------

export type { WorkflowDefinitionDto } from "@/bindings/WorkflowDefinitionDto";
export type { WorkflowNodeDto } from "@/bindings/WorkflowNodeDto";
export type { WorkflowRunDto } from "@/bindings/WorkflowRunDto";
export type { WorkflowNodeRunDto } from "@/bindings/WorkflowNodeRunDto";

export const listWorkflows = (sessionId: string) =>
  invoke<WorkflowDefinitionDto[]>("list_workflows", { sessionId });

export const removeWorkflow = (sessionId: string, workflowId: string) =>
  invoke<void>("remove_workflow", { sessionId, workflowId });

/// Pause (`enabled: false`) or resume a workflow. A paused workflow stays
/// listed but can't start a run.
export const setWorkflowEnabled = (sessionId: string, workflowId: string, enabled: boolean) =>
  invoke<void>("set_workflow_enabled", { sessionId, workflowId, enabled });

/// The chat message for "Ask an agent to change this": the request plus the
/// current definition, marked so the agent's answer is filed as a revision.
/// Send it with `sendMessage`.
export const workflowChangeRequest = (sessionId: string, workflowId: string, request: string) =>
  invoke<string>("workflow_change_request", { sessionId, workflowId, request });

export const listWorkflowRuns = (sessionId: string) =>
  invoke<WorkflowRunDto[]>("list_workflow_runs", { sessionId });

/// Start a run; resolves to the run id. Stage turns stream into the chat.
export const startWorkflowRun = (sessionId: string, workflowId: string, input: string) =>
  invoke<string>("start_workflow_run", { sessionId, workflowId, input });

export const cancelWorkflowRun = (sessionId: string, runId: string) =>
  invoke<void>("cancel_workflow_run", { sessionId, runId });

/// Restart an interrupted run (e.g. after an app restart mid-run).
export const resumeWorkflowRun = (sessionId: string, runId: string) =>
  invoke<void>("resume_workflow_run", { sessionId, runId });

/// Hand a run this device drives to another online device (planned handover).
/// Resolves to the successor's device id.
export const handOverWorkflowRun = (sessionId: string, runId: string, successor?: string) =>
  invoke<string>("hand_over_workflow_run", { sessionId, runId, successor: successor ?? null });

export type { GuardSignalDto } from "@/bindings/GuardSignalDto";
export type { RunLeaseDto } from "@/bindings/RunLeaseDto";

/// Device-local guard signals (never synced; content-free), oldest first.
export const listGuardSignals = (afterRow?: number, kind?: string, limit?: number) =>
  invoke<import("@/bindings/GuardSignalDto").GuardSignalDto[]>("list_guard_signals", {
    afterRow: afterRow ?? null,
    kind: kind ?? null,
    limit: limit ?? null,
  });

// ── Workspace guards: Guarded mode (dearth, in code) ──
export type { DearthStateDto } from "@/bindings/DearthStateDto";
export type { PendingJoinDto } from "@/bindings/PendingJoinDto";
export type { EntranceDto } from "@/bindings/EntranceDto";

export const getDearthState = () =>
  invoke<import("@/bindings/DearthStateDto").DearthStateDto>("get_dearth_state");

/// Switch Guarded mode (Admin+). Lists are trimmed; empty entries dropped.
export const setDearthMode = (
  enabled: boolean,
  reason: string,
  broodPaths: string[],
  allowedMcpServers: string[],
) => invoke<void>("set_dearth_mode", { workspaceId: shownWorkspace(), enabled, reason, broodPaths, allowedMcpServers });

/// Approve a member or device waiting on Guarded mode's second approval.
export const approveJoin = (subject: string) => invoke<void>("approve_join", { workspaceId: shownWorkspace(), subject });

// ── Sandbox (Phase C): effective policy and signed grants ──

/// One line of a turn's effective filesystem policy.
export type SandboxPolicyEntry = { path: string; access: "denied" | "read" | "read-write"; why: string };
/// What an agent turn of one runtime may reach on this device, and why.
/// `localServers`: whether this agent's turns may run local servers here, and what that means on this tier.
export type EffectivePolicy = { runtime: string; tier: string; home: string | null; entries: SandboxPolicyEntry[]; shell: string; localServers: string };
/// Extra paths (`~/...` or absolute). Empty lists are omitted on the wire.
export type PathGrants = { readOnly?: string[]; readWrite?: string[] };
/// One agent's grants: paths, the shell for other members' turns, and
/// local servers (listen and connect on this machine; both the Owner's).
export type AgentGrant = PathGrants & { shell?: boolean; localServers?: boolean };
/// The signed sandbox grants in force (workspace config log).
export type SandboxGrants = { workspace?: PathGrants; agents?: Record<string, AgentGrant> };
export type SandboxAgent = { id: string; name: string; runtime: string };
export type SandboxPolicyDto = {
  policies: EffectivePolicy[];
  grants: SandboxGrants;
  agents: SandboxAgent[];
  canEditPaths: boolean;
  canEditShell: boolean;
  local: boolean;
  /// Whether this device applies the signed grants (the policies show what
  /// applies here), its default, its own choice, and why.
  appliesHere: boolean;
  appliesByDefault: boolean;
  appliesSetting: boolean | null;
  appliesWhy: string;
  /// The signed grants changed since you last looked.
  changed: boolean;
};

/// The effective sandbox policy on this device (for one agent, or every
/// runtime the workspace's agents use) and the signed grants in force.
export const getSandboxPolicy = (agentId?: string | null) =>
  invoke<SandboxPolicyDto>("get_sandbox_policy", { agentId: agentId ?? null });

/// Replace the workspace's sandbox grants (signed; the desktop asks for a
/// passkey). Admin to change paths; only the Owner changes a shell grant.
export const setSandboxGrants = (grants: SandboxGrants) => invoke<void>("set_sandbox_grants", { workspaceId: shownWorkspace(), grants });

/// Apply the active workspace's signed grants on this device (`true`/`false`),
/// or go back to the default (`null`: on for the Owner's own devices only).
export const setSandboxGrantsHere = (apply: boolean | null) => invoke<void>("set_sandbox_grants_here", { workspaceId: shownWorkspace(), apply });

/// You have seen the signed grants as they are now (the change notice goes).
export const ackSandboxGrants = () => invoke<void>("ack_sandbox_grants", { workspaceId: shownWorkspace() });

// ── Egress presets (device-local, off by default) ──
export type { EgressPresetsDto } from "@/bindings/EgressPresetsDto";
export type { EgressPresetDto } from "@/bindings/EgressPresetDto";

/// Presets that exist, what the active workspace (and `sessionId`'s chat)
/// has on, and whether a guard overrides them for that chat.
export const getEgressPresets = (sessionId?: string | null) =>
  invoke<import("@/bindings/EgressPresetsDto").EgressPresetsDto>("get_egress_presets", { sessionId: sessionId ?? null });

/// Whether the active workspace's CLI agents use the user's own CLI setup
/// (Claude Code: user settings, hooks, plugins, skills) on this device.
export const getWorkspaceCliUserConfig = () => invoke<boolean>("get_workspace_cli_user_config");

/// Opt the active workspace's CLI agents into (or out of) the user's own
/// CLI setup on this device. Off by default.
export const setWorkspaceCliUserConfig = (enabled: boolean) => invoke<void>("set_workspace_cli_user_config", { workspaceId: shownWorkspace(), enabled });

/// "Let agents use my GitHub login on this device" (Settings → Code hosts)
/// and which login it would use; never the token.
export type GithubLoginForAgents = { enabled: boolean; source: string | null; detail: string };
export const getGithubLoginForAgents = () => invoke<GithubLoginForAgents>("get_github_login_for_agents");
export const setGithubLoginForAgents = (enabled: boolean) => invoke<void>("set_github_login_for_agents", { enabled });

/// Turn presets on for the active workspace on this device (`[]` = off).
export const setWorkspaceEgressPresets = (presets: string[]) =>
  invoke<void>("set_workspace_egress_presets", { workspaceId: shownWorkspace(), presets });

/// Override the workspace for one chat: `null` = follow the workspace,
/// `[]` = off for this chat.
export const setChatEgressPresets = (sessionId: string, presets: string[] | null) =>
  invoke<void>("set_chat_egress_presets", { sessionId, presets });

// ── Workspace guards: chat lockdown (self-medication) ──
export type { ChatLockdownDto } from "@/bindings/ChatLockdownDto";
export type { LockdownSignalDto } from "@/bindings/LockdownSignalDto";

export const getChatLockdown = (sessionId: string) =>
  invoke<import("@/bindings/ChatLockdownDto").ChatLockdownDto>("get_chat_lockdown", { sessionId });
/// Clear a chat's lockdown (a human member; re-checked on every device).
/// Clear exactly the lockdown signals the person was shown, each named by
/// its `raiseEventId`: one raised since stays in force.
export const clearChatLockdown = (sessionId: string, raiseIds: string[]) =>
  invoke<void>("clear_chat_lockdown", { sessionId, raiseIds });
/// Lock a chat down by hand.
export const lockChat = (sessionId: string) => invoke<void>("lock_chat", { sessionId });

// ── Workspace guards: hygiene ──
export type { HygieneReportDto } from "@/bindings/HygieneReportDto";
export const getHygieneReport = () =>
  invoke<import("@/bindings/HygieneReportDto").HygieneReportDto>("get_hygiene_report");
/// Sweep leftover worktrees and stale proposals now.
export const runHygieneNow = () =>
  invoke<import("@/bindings/HygieneReportDto").HygieneReportDto>("run_hygiene_now");

// ── Workspace guards: staggered throttles ──
export type { ThrottleStateDto } from "@/bindings/ThrottleStateDto";
export const getThrottleState = () =>
  invoke<import("@/bindings/ThrottleStateDto").ThrottleStateDto>("get_throttle_state");

// ── Nuc workspaces: growth suggestions from occupancy ──
export type { GrowthSuggestionDto } from "@/bindings/GrowthSuggestionDto";
export const growthSuggestions = () =>
  invoke<import("@/bindings/GrowthSuggestionDto").GrowthSuggestionDto[]>("growth_suggestions");

/// Fires whenever a workflow run's persisted state changes.
export const onWorkflowRun = (
  cb: (e: WorkflowRunEvent) => void,
): Promise<UnlistenFn> =>
  listen<WorkflowRunEvent>("workflow://run", (evt) => cb(evt.payload));

// ── Code editor + embedded terminal (feat/editor-view) ───────────────────────
// DTOs are declared inline here (not imported from @/bindings) to avoid a race
// with the backend package that generates those bindings; shapes match the
// IPC contract exactly.

/// One directory entry in the lazy workspace tree (`path` is repo-relative).
export interface FsEntryDto {
  name: string;
  path: string;
  isDir: boolean;
}
/// A chunk of PTY output for terminal `id` (UTF-8, lossy-decoded on the backend).
export interface TerminalOutput {
  id: string;
  data: string;
}
/// A terminal's child process exited; `code` is null when killed by a signal.
export interface TerminalExit {
  id: string;
  code: number | null;
}
/// Debounced batch of repo-relative paths the workspace watcher saw change.
export interface FsChanged {
  paths: string[];
}

/// One directory level of the workspace tree (lazy). `relDir` null/"" = root;
/// returns dirs-first, name-sorted, with `.git` skipped.
export const listWorkspaceTree = (relDir?: string | null) =>
  invoke<FsEntryDto[]>("list_workspace_tree", { relDir: relDir ?? null });

/// Overwrite or create a file (within root; parent dirs created as needed).
export const writeWorkspaceFile = (path: string, contents: string) =>
  invoke<void>("write_workspace_file", { path, contents });

/// Create a new file (`isDir=false`) or directory (`isDir=true`) within root.
export const createWorkspaceEntry = (path: string, isDir: boolean) =>
  invoke<void>("create_workspace_entry", { path, isDir });

/// Rename/move an entry within root.
export const renameWorkspaceEntry = (from: string, to: string) =>
  invoke<void>("rename_workspace_entry", { from, to });

/// Remove a file, or a directory recursively (within root only).
export const deleteWorkspaceEntry = (path: string) =>
  invoke<void>("delete_workspace_entry", { path });

/// Spawn a shell in a PTY (default cwd = workspace root); resolves to its id.
export const terminalOpen = (cwd: string | null, cols: number, rows: number) =>
  invoke<string>("terminal_open", { cwd: cwd ?? null, cols, rows });

/// Write bytes (as a string) to the PTY master.
export const terminalWrite = (id: string, data: string) =>
  invoke<void>("terminal_write", { id, data });

/// Resize the PTY viewport.
export const terminalResize = (id: string, cols: number, rows: number) =>
  invoke<void>("terminal_resize", { id, cols, rows });

/// Kill the child and drop the terminal.
export const terminalClose = (id: string) =>
  invoke<void>("terminal_close", { id });

/// Fires (debounced) when files under the workspace root change on disk.
export const onFsChanged = (cb: (e: FsChanged) => void): Promise<UnlistenFn> =>
  listen<FsChanged>("workspace://fs-changed", (evt) => cb(evt.payload));

/// Streaming PTY output for any open terminal (filter by `id` on the frontend).
export const onTerminalOutput = (
  cb: (e: TerminalOutput) => void,
): Promise<UnlistenFn> =>
  listen<TerminalOutput>("terminal://output", (evt) => cb(evt.payload));

/// Fires when a terminal's child process exits.
export const onTerminalExit = (cb: (e: TerminalExit) => void): Promise<UnlistenFn> =>
  listen<TerminalExit>("terminal://exit", (evt) => cb(evt.payload));

// ── Language servers (LSP) ───────────────────────────────────────────────────
// A thin bridge to the backend's LSP process manager. The backend owns the
// child processes + Content-Length framing; the frontend speaks JSON-RPC over
// these wrappers (see `@/lib/lsp`). DTOs are declared inline (not imported from
// `@/bindings`) to avoid a race with the backend package that generates them;
// the shapes match the IPC contract exactly.

/// One entry in the language-server registry. `available` is whether the
/// server's command was resolvable on PATH at discovery time.
export interface LspServerDto {
  id: string;
  language: string;
  command: string;
  available: boolean;
}

/// The registry of known language servers with their PATH availability.
export const lspServers = () => invoke<LspServerDto[]>("lsp_servers");

/// Start (or reuse a running) session for a server id; resolves to its session
/// id. Rejects if the server isn't available.
export const lspStart = (serverId: string) =>
  invoke<string>("lsp_start", { serverId });

/// Send one complete JSON-RPC message string to a session's stdin (the backend
/// prepends the Content-Length framing).
export const lspSend = (sessionId: string, body: string) =>
  invoke<void>("lsp_send", { sessionId, body });

/// Kill a session's child process and drop it.
export const lspStop = (sessionId: string) =>
  invoke<void>("lsp_stop", { sessionId });

/// One inbound JSON-RPC message (raw JSON string) from a language server.
export interface LspMessage {
  sessionId: string;
  body: string;
}
/// A language-server process exited; `code` is null when killed by a signal.
export interface LspExit {
  sessionId: string;
  code: number | null;
}

/// Subscribe to inbound JSON-RPC messages from any language server (filter by
/// `sessionId` on the frontend). Returns an unlisten function.
export const onLspMessage = (cb: (e: LspMessage) => void): Promise<UnlistenFn> =>
  listen<LspMessage>("lsp://message", (evt) => cb(evt.payload));

/// Subscribe to language-server process exits. Returns an unlisten function.
export const onLspExit = (cb: (e: LspExit) => void): Promise<UnlistenFn> =>
  listen<LspExit>("lsp://exit", (evt) => cb(evt.payload));

// ── Proposal sets ───────────────────────────────────────────────────────────
// Competing alternatives scored blind by agent scouts; a person decides after
// a pre-flight (see the Review pane's set view).

export type { ProposalSetDto } from "@/bindings/ProposalSetDto";
export type { SetAlternativeDto } from "@/bindings/SetAlternativeDto";

export const listProposalSets = (sessionId: string) =>
  invoke<ProposalSetDto[]>("list_proposal_sets", { sessionId });

/// Send one scout turn per alternative that still needs assessments this round.
/// Resolves to the number of scout turns sent.
export const sendScouts = (sessionId: string, setId: string) =>
  invoke<number>("send_scouts", { sessionId, setId });

/// The "fast ↔ careful" dial, or explicit knobs.
export const tuneProposalSet = (
  sessionId: string,
  setId: string,
  knobs: { dial?: string; agentQuorum?: number; requiredApprovals?: number; qualityBar?: number },
) =>
  invoke<ProposalSetDto>("tune_proposal_set", {
    sessionId,
    setId,
    dial: knobs.dial ?? null,
    agentQuorum: knobs.agentQuorum ?? null,
    requiredApprovals: knobs.requiredApprovals ?? null,
    qualityBar: knobs.qualityBar ?? null,
  });

/// New evidence: advance the round so scout support decays and scouts re-evaluate.
export const advanceProposalSetRound = (sessionId: string, setId: string) =>
  invoke<ProposalSetDto>("advance_proposal_set_round", { sessionId, setId });

export const withdrawSetAlternative = (sessionId: string, setId: string, proposalId: string) =>
  invoke<ProposalSetDto>("withdraw_set_alternative", { sessionId, setId, proposalId });

export const closeProposalSet = (sessionId: string, setId: string) =>
  invoke<ProposalSetDto>("close_proposal_set", { sessionId, setId });

/// Phase one of the two-phase commit: run and record the pre-flight.
export const preflightProposalSet = (sessionId: string, setId: string, proposalId: string) =>
  invoke<ProposalSetDto>("preflight_proposal_set", { sessionId, setId, proposalId });

/// Phase two: apply the alternative whose pre-flight passed and decide the set.
export const applyProposalSet = (sessionId: string, setId: string, proposalId: string) =>
  invoke<ProposalSetDto>("apply_proposal_set", { sessionId, setId, proposalId });

/// Revert an applied file change (reverse patch + commit in the chat's worktree).
export const revertProposal = (sessionId: string, proposalId: string) =>
  invoke<void>("revert_proposal", { sessionId, proposalId });

// ── S1: trust this workspace ──
/// A runtime or MCP server the open repository ships. Inert until this
/// device enables its exact digest (a changed command is a new digest).
export type WorkspaceTrustItem = {
  kind: "mcpServer" | "runtime";
  id: string;
  commandLine: string;
  source: string;
  digest: string;
  enabled: boolean;
};
export type WorkspaceTrust = { root: string; items: WorkspaceTrustItem[] };

export const getWorkspaceTrust = () => invoke<WorkspaceTrust>("get_workspace_trust");
export const setWorkspaceTrust = (digest: string, enabled: boolean) =>
  invoke<WorkspaceTrust>("set_workspace_trust", { digest, enabled });
export const trustWorkspace = () => invoke<WorkspaceTrust>("trust_workspace");

// ── Passkeys and workspace keys (Phase 0, Track B) ─────────────────────────

export type PasskeyDto = { credentialId: string; recovery: boolean };
export type SecurityStatusDto = {
  passkeys: PasskeyDto[];
  /** Workspace rules version (2 = passkey presence enforced). */
  rules: number;
  /** The newest authorized workspace key version (0 = the passphrase key). */
  keyVersion: number;
  /** Where this device keeps Ligus's secrets ("keychain", "file", …). */
  secretBackend: string;
  /// This device counts on the workspace (rules v2: a new device of an
  /// account with a passkey needs Confirm this device).
  deviceConfirmed: boolean;
  /** This account is an Owner here (only an Owner switches the rules). */
  isOwner?: boolean;
  /** Rules 3's readiness list: devices whose certificate would stop counting. */
  rules3Gaps?: string[];
  /** This account is an Admin or Owner here. */
  isAdmin?: boolean;
  /** The workspace requires quantum-safe key delivery. */
  pqRequired?: boolean;
  /** Devices that still receive the workspace key without quantum protection. */
  pqGaps?: string[];
};
/** What the "Confirm with passkey" sheet shows while a ceremony runs. `via`:
 * `browser` (the hand-off page is open), `native` (the system passkey dialog
 * is up), `dismissed` (the system dialog closed, or couldn't open twice). */
export type PresencePromptDto = {
  kind: string;
  summary: string;
  digestShort: string;
  op: "get" | "create";
  via?: "browser" | "native" | "dismissed";
};

export const securityStatus = () => invoke<SecurityStatusDto>("security_status");
export const passkeyRegister = (label: string) => invoke<void>("passkey_register", { label });
export const recoveryKeyCreate = () => invoke<string>("recovery_key_create");
export const passkeyRemove = (credentialId: string) => invoke<void>("passkey_remove", { workspaceId: shownWorkspace(), credentialId });
export const workspaceRulesSet = (version: number) => invoke<void>("workspace_rules_set", { workspaceId: shownWorkspace(), version });
/** Require (or stop requiring) quantum-safe key delivery; turning it on rotates the key. Returns the devices the new key reached. */
export const quantumSafeDeliverySet = (on: boolean) => invoke<number>("quantum_safe_delivery_set", { workspaceId: shownWorkspace(), on });
// ── Workspace rules (rules 4: workspace model v3, 15.2; rules 5: 0.6; app/src/rules4_ui.rs) ─────

export type DeviceBuildDto = { name: string; person: string; build: string | null };
export type EndpointRuntimeDto = {
  runtimeId: string;
  name: string;
  agents: { id: string; name: string }[];
  /** This person can move the address to this computer (rules 4). */
  movableHere: boolean;
};
export type PinOfferDto = { agentId: string; name: string; label: string; mine: boolean };
export type Rules4StatusDto = {
  rules: number;
  /** The newest rules this build enforces: what an upgrade switches to. */
  latest: number;
  isOwner: boolean;
  /** What switching to `latest` changes, one plain line each (empty: on it already). */
  changes: string[];
  /** The readiness list, one plain line each (empty: nothing to say). */
  readiness: string[];
  oldDevices: DeviceBuildDto[];
  unknownDevices: DeviceBuildDto[];
  /** What goes read-only, for one sentence ("lt on Mac", "2 of Ben's devices"): never another person's device name. */
  readOnly?: string[];
  endpointRuntimes: EndpointRuntimeDto[];
  /** Rules 4: agents a person here may pin to what their runtime runs. */
  pins: PinOfferDto[];
};
export const workspaceRules4Status = () => invoke<Rules4StatusDto>("workspace_rules4_status", { workspaceId: shownWorkspace() });
/** The Owner's switch to the newest rules: one passkey, never back. `true` when it switched. */
export const workspaceRulesUpgrade = () => invoke<boolean>("workspace_rules_upgrade", { workspaceId: shownWorkspace() });
/** Move a runtime's model server address to this computer (rules 4); returns how many agents moved. */
export const runtimeEndpointMove = (runtimeId: string) => invoke<number>("runtime_endpoint_move", { workspaceId: shownWorkspace(), runtimeId });
/** Agents this chat still carries an old copy of (Admins, rules 4). */
export const chatOldAgentCopies = (sessionId: string) => invoke<{ id: string; name: string }[]>("chat_old_agent_copies", { sessionId });
/** Confirm this device on the active workspace with your passkey (rules v2). */
export const deviceConfirm = () => invoke<boolean>("device_confirm");
/** Let a member register a first passkey again (an Admin's re-grant, confirmed with your passkey). */
export const passkeyRegrant = (memberId: string) => invoke<void>("passkey_regrant", { workspaceId: shownWorkspace(), memberId });
export const rotateWorkspaceKey = () => invoke<{ rotated: boolean; recipients: number }>("rotate_workspace_key");
export const presenceCancel = () => invoke<void>("presence_cancel");
/** Use the browser hand-off instead of the system passkey dialog. */
export const presenceUseBrowser = () => invoke<void>("presence_use_browser");
/** Confirm the pending request with the recovery key's 24 words (signed on this device, never stored).
 * `digest` is the short digest the sheet shows: the key answers only that request. */
export const presenceUseRecovery = (words: string, digest: string) => invoke<void>("presence_use_recovery", { words, digest });
export const onPresenceRequested = (cb: (p: PresencePromptDto) => void): Promise<UnlistenFn> =>
  listen<PresencePromptDto>("presence://requested", (e) => cb(e.payload));
export const onPresenceDone = (cb: (ok: boolean) => void): Promise<UnlistenFn> =>
  listen<boolean>("presence://done", (e) => cb(e.payload));

// ── Code hosts (forges): Settings → Code hosts and the repo picker ─────────
// Tokens go from this window to this device's backend and its OS secret
// store, and nowhere else: never synced, never sent to the relay.

export type ForgeConnection = {
  id: string;
  kind: "github" | "gitlab" | "gitea";
  flavor?: string | null;
  displayName: string;
  baseUrl: string;
  authSource: "gh" | "token" | "oauth" | "none";
  hasRead: boolean;
  hasWrite: boolean;
  user?: string | null;
  deviceFlow: boolean;
  openLabel: string;
  holder: string;
  available?: boolean;
  reason?: string | null;
  /** Marked internal on this device: a loopback, private or link-local address is allowed. */
  internal?: boolean;
};

export type ForgeRepo = {
  repo: { owner: string; name: string };
  description: string;
  private: boolean;
  defaultBranch: string;
  updatedAt: string;
  webUrl: string;
  fork: boolean;
};

export type ForgeDeviceStart = { userCode: string; verificationUri: string; expiresIn: number };
export type ForgeDeviceStatus = { id: string; state: "pending" | "done" | "denied" | "expired" | "error"; error?: string | null };

export const forgesList = (check = false) => invoke<ForgeConnection[]>("forges_list", { check });
export const forgesAdd = (kind: string, baseUrl: string, auth?: string, clientId?: string, internal?: boolean) =>
  invoke<ForgeConnection>("forges_add", { kind, baseUrl, auth, clientId, internal });
export const forgesRemove = (id: string) => invoke<void>("forges_remove", { id });
export const forgesSetToken = (id: string, purpose: "read" | "write", token: string) =>
  invoke<ForgeConnection>("forges_set_token", { id, purpose, token });
export const forgesTest = (id: string) => invoke<ForgeConnection>("forges_test", { id });
export const forgesDeviceStart = (id: string) => invoke<ForgeDeviceStart>("forges_device_start", { id });
export const forgesDeviceStatus = () => invoke<ForgeDeviceStatus>("forges_device_status");
export const forgesRepos = (id: string, q?: string, owner?: string, page?: number) =>
  invoke<{ login: string; owners: string[]; repos: ForgeRepo[]; hasMore: boolean }>("forges_repos", { id, q, owner, page });
export const forgesClone = (id: string, repo: string, parent: string) => invoke<string>("forges_clone", { id, repo, parent });

// ── Workspace repositories (repos-and-checkouts) ─────────────────────────

/// One other host's coverage of a repo (never a path).
export interface RepoHostCoverage {
  hostId: string;
  label: string;
  kind: "device" | "worker";
  online: boolean;
  /// "present" | "cloning" | "missing" | "error" | "unknown"
  state: string;
  viaFork: boolean;
}

export interface WorkspaceRepoDto {
  id: string;
  name: string;
  canonical: string;
  forgeKind: string;
  defaultBranch: string;
  removed: boolean;
  /// This device: its own checkout path, and folders a scan found.
  /// `viaAlias`: the checkout matches only through an accepted synced alias.
  here: {
    state: string;
    code: string;
    viaFork: boolean;
    viaAlias?: boolean;
    path: string | null;
    found: string[];
    /// A fork checkout: the parent project, the fork, and the branch Sync my fork keeps current.
    fork?: { upstream: string; fork: string; branch: string } | null;
  };
  hosts: RepoHostCoverage[];
  /// Same claimed history as this other repo, different canonical.
  lookalikeOf?: string | null;
  /// Synced aliases (other spellings of this repo), and whether this device
  /// accepted each. Names only: they never change where git connects.
  aliases?: RepoAliasDto[];
  /// A scratch repository (the "scratch" tag).
  scratch?: boolean;
  /// This device's scratch entry for it (removal date, notice), when this
  /// device made it.
  scratchInfo?: ScratchRepoDto | null;
}

/// One synced alias and whether a person on this device accepted it.
export interface RepoAliasDto {
  alias: string;
  accepted: boolean;
}

/// One synced host alias (an SSH host a forge serves from → its host).
export interface HostAliasDto {
  alias: string;
  host: string;
  accepted: boolean;
}

export interface WorkspaceReposDto {
  repos: WorkspaceRepoDto[];
  canAdmin: boolean;
  /// The bound folder's remote, when it isn't a workspace repo yet.
  suggestion: { canonical: string; name: string; viaFork: boolean; path: string } | null;
  hostLabel: string;
  coverageReporting: boolean;
  scanRoots: string[];
  hostAliases?: HostAliasDto[];
}

export interface ChatWorkspaceRepoDto {
  id: string;
  name: string | null;
  canonical: string | null;
  removed: boolean;
  baseBranch: string;
  basePinned: boolean;
  /// The pinned base in force (40 or 64 hex), when one is pinned.
  baseCommit?: string | null;
  /// This person may move the pinned base (an Admin, or the chat's creator).
  canRepin?: boolean;
  /// "present" | "cloning" | a refusal code ("no_checkout", "remote_mismatch", …)
  here: { state: string; reason: string };
  /// The chat's agents pinned to another host that says it has no checkout
  /// of this repo (the composer's warning).
  pinnedElsewhere?: PinnedElsewhere[];
  /// A scratch repository (the "scratch" tag).
  scratch?: boolean;
  /// This device's scratch entry for it, when this device made it.
  scratchInfo?: ScratchRepoDto | null;
}

export interface PinnedElsewhere {
  agentId: string;
  agentName: string;
  hostId: string;
  hostLabel: string;
  /// This device has the repo, runs the agent's runtime, and the agent is yours.
  canRunHere: boolean;
}

export const listWorkspaceRepos = () => invoke<WorkspaceReposDto>("list_workspace_repos");
export const addWorkspaceRepo = (input: string, opts: { name?: string; kind?: string; branch?: string; path?: string } = {}) =>
  invoke<{ id: string; canonical: string; name: string }>("add_workspace_repo", {
    input,
    name: opts.name ?? null,
    kind: opts.kind ?? null,
    branch: opts.branch ?? null,
    path: opts.path ?? null,
  });
export const renameWorkspaceRepo = (repoId: string, name: string, branch?: string) =>
  invoke<void>("rename_workspace_repo", { repoId, name, branch: branch ?? null });
export const removeWorkspaceRepo = (repoId: string) => invoke<void>("remove_workspace_repo", { repoId });
/// Admin, with a passkey: replace a repo's synced aliases.
export const setRepoAliases = (repoId: string, aliases: string[]) => invoke<string[]>("set_repo_aliases", { workspaceId: shownWorkspace(), repoId, aliases });
/// Admin, with a passkey: map a host alias to a repository host ("" clears it).
export const setHostAlias = (alias: string, host: string) => invoke<void>("set_host_alias", { workspaceId: shownWorkspace(), alias, host });
/// This device only: use a synced alias here (or stop using it).
/// `target`: the repo id or host shown with the alias; the device refuses if
/// the workspace has since pointed the alias elsewhere.
export const acceptRepoAlias = (alias: string, accept: boolean, target?: string) =>
  invoke<string>("accept_repo_alias", { workspaceId: shownWorkspace(), alias, accept, target: target ?? null });
export const bindRepoCheckout = (repoId: string, path: string) => invoke<void>("bind_repo_checkout", { repoId, path });
export const unbindRepoCheckout = (repoId: string, path: string) => invoke<void>("unbind_repo_checkout", { repoId, path });
export const rescanRepos = (root?: string) => invoke<number>("rescan_repos", { root: root ?? null });
/// What Sync my fork did: `upToDate`, `updated`, `wouldUpdate` (dry run) or `forkAhead`.
export interface ForkSyncDto {
  state: "upToDate" | "updated" | "wouldUpdate" | "forkAhead";
  upstream: string;
  fork: string;
  branch: string;
  before: string;
  after: string;
  behind: number;
  dryRun: boolean;
}
/// Sync my fork: fast-forward the fork's default branch on the code host to
/// upstream's, never forced (an error when it diverged).
export const syncForkCheckout = (repoId: string, dryRun = false) => invoke<ForkSyncDto>("sync_fork_checkout", { repoId, dryRun });
export const setRepoCoverageReporting = (on: boolean | null) => invoke<void>("set_repo_coverage_reporting", { workspaceId: shownWorkspace(), on });
export const chatWorkspaceRepo = (sessionId: string) => invoke<ChatWorkspaceRepoDto | null>("chat_workspace_repo", { sessionId });
export const setChatWorkspaceRepo = (sessionId: string, repoId: string | null, baseBranch = "") =>
  invoke<void>("set_chat_workspace_repo", { sessionId, repoId, baseBranch });
/// "Clone into…": clone a workspace repo by id into `parent` through this
/// device's connection to its host, and bind it here.
export const cloneWorkspaceRepo = (repoId: string, parent: string) =>
  invoke<{ path: string; rootMatches: boolean | null }>("clone_workspace_repo", { repoId, parent });
/// Move the chat's pinned base (Admin or the chat's creator, with presence):
/// to `commit`, or with none to the latest of its base branch on this device.
export const repinChatBase = (sessionId: string, commit?: string) =>
  invoke<string>("repin_chat_base", commit ? { sessionId, commit } : { sessionId });
/// Open the chat's folder for its repository with the OS's default handler.
export const openChatCheckout = (sessionId: string) => invoke<string>("open_chat_checkout", { sessionId });
/// After an apply conflict: a follow-up turn asking the proposal's agent to rebase it.
export const askAgentToRebase = (sessionId: string, proposalId: string) =>
  invoke<void>("ask_agent_to_rebase", { sessionId, proposalId });

// ── Scratch repositories (app/src/scratch_ui.rs) ─────────────────────────
// A throwaway git repository a chat works in, made on this device. Unkept
// ones are removed after the cleanup days without activity, with a notice
// `noticeDays` before.

export interface ScratchRepoDto {
  id: string;
  name: string;
  /// The folder's name under the scratch root ("spike-1a2b3c4d").
  folder: string;
  /// This device's own path.
  path: string;
  state: "live" | "kept" | "removed";
  repoId: string | null;
  /// Unix seconds.
  createdAt: number;
  lastActivity: number;
  /// When the cleanup removes it (unix seconds), or null (kept, or cleanup off).
  removeAt: number | null;
  noticeFrom: number | null;
  /// Inside the notice window: show "will be removed on …".
  notice: boolean;
  chats: number;
  /// The private repository's URL once published.
  published: string | null;
}

export interface ScratchSettingsDto {
  root: string;
  rootIsDefault: boolean;
  /// Days without activity before removal; 0 off; null the default (14).
  cleanupDays: number | null;
  noticeDays: number;
  maxPerHost: number;
  maxPerMember: number;
  live: number;
}

export interface ScratchReposDto {
  scratch: ScratchRepoDto[];
  settings: ScratchSettingsDto;
}

export const listScratchRepos = () => invoke<ScratchReposDto>("list_scratch_repos");
/// "New scratch repo" (Admin, as adding any repository): for `sessionId`, or
/// none from Settings. Binds it here and sets it as the chat's repository.
export const createScratchRepo = (sessionId?: string | null, name?: string | null) =>
  invoke<ScratchRepoDto & { repoId: string }>("create_scratch_repo", { sessionId: sessionId ?? null, name: name ?? null });
/// "Keep it as a repo": move it to `path` (an absolute folder that doesn't
/// exist yet) and drop the scratch flag.
export const keepScratchRepo = (id: string, path: string, name?: string | null) =>
  invoke<ScratchRepoDto & { workspaceFlagDropped: boolean }>("keep_scratch_repo", { id, path, name: name ?? null });
/// Publish a kept scratch repository to GitHub as a private repository.
/// `confirm` repeats `owner/name` exactly as the confirmation showed it.
export const publishScratchRepo = (id: string, owner: string, name: string, confirm: string, forge?: string | null) =>
  invoke<{ url: string; private: true }>("publish_scratch_repo", { id, owner, name, confirm, forge: forge ?? null });
export const removeScratchRepo = (id: string) => invoke<void>("remove_scratch_repo", { id });
/// `cleanupDays` 0 = off; `resetDays` back to the default; `root` "" = the default root.
export const setScratchSettings = (opts: { cleanupDays?: number | null; resetDays?: boolean | null; root?: string | null }) =>
  invoke<ScratchReposDto>("set_scratch_settings", {
    cleanupDays: opts.cleanupDays ?? null,
    resetDays: opts.resetDays ?? null,
    root: opts.root ?? null,
  });

// ── Guided setup (`ligus_runtime::setup`; app/src/setup_ui.rs) ────────────

export type SetupFlowId = "agent" | "tool" | "folder" | "box" | "phone" | "invite" | "relay";
export type SetupFlowDef = {
  id: SetupFlowId;
  title: string;
  summary: string;
  /// One line behind the (i).
  why: string;
  keywords: string;
  minRole: string | null;
  personSteps: boolean;
};
/// `fix`: a disabled choice a picker keeps shown, dimmed with its hint
/// (where the harness can't run at all), and what to do instead.
export type SetupChoice = { value: string; label: string; hint?: string; disabled?: boolean; fix?: string };
export type SetupField = {
  id: string;
  label: string;
  type: "text" | "choice" | "multi" | "suggest" | "secret" | "path" | "toggle";
  options?: SetupChoice[];
  required: boolean;
  default?: string;
  help?: string;
  /// Shown only when another field has one of these values.
  when?: [string, string[]];
  /// One line under the field for the current inputs ("Turns run on box-1.").
  note?: string;
};
export type SetupStep = { id: string; title: string; kind: "input" | "person" | "verify"; fields?: SetupField[]; where?: string };
export type SetupCheck = { id: string; title: string; status: "ok" | "warn" | "fail" | "skip"; detail: string; fix?: string; notes?: string[] };
export type SetupForm = {
  flow: SetupFlowDef;
  preflight: SetupCheck[];
  blocked: boolean;
  steps: SetupStep[];
  /// The one button's label ("Add @coder").
  action?: string;
  /// Passkey confirmations the run will ask for (2: "Confirm 1 of 2").
  confirmations?: number;
};
export type SetupStatus = { flow: SetupFlowDef; progress: "done" | "waiting" | "todo" | "unavailable"; detail: string };
/// A run: a `ligus.checks.v1` report plus the flow's outcome.
export type SetupOutcome = {
  schema: string;
  command: string;
  ok: boolean;
  exitCode: number;
  checks: SetupCheck[];
  next: string[];
  flow: SetupFlowId;
  done: boolean;
  dryRun: boolean;
  results: Record<string, string>;
};

export const setupFlows = () => invoke<SetupFlowDef[]>("setup_flows");
export const setupStatus = () => invoke<SetupStatus[]>("setup_status");

// ── Set up Ligus: the checklist every surface shows (`ligus.setup.v1`) ──────
/// "home" shows only when this device's relay or base branch differs from the
/// workspace home an Admin published.
export type SetupRowId = "you" | "passkey" | "device" | "sandbox" | "devices" | "phone" | "box" | "agents" | "workspace" | "home" | "cleanup";
/// done ✓, notSetUp ○ (grey: never chosen), attention • (amber). Never red.
export type SetupRowState = "done" | "notSetUp" | "attention";
export interface SetupRowAction {
  id: string;
  label: string;
}
export interface SetupRow {
  id: SetupRowId;
  title: string;
  state: SetupRowState;
  detail: string;
  action?: SetupRowAction;
  /// The fix the action shows, steps included (the sandbox row).
  fix?: string;
}
export type LeftoverKind =
  | "memberLeft"
  | "memberRetired"
  | "devicePending"
  | "deviceIdle"
  | "deviceRevoked"
  | "formerHost"
  | "legacyAgent"
  | "unpairedPhone"
  | "relayRoster";
export interface CleanupItem {
  /// `kind:id`, also the Remove from view key.
  key: string;
  kind: LeftoverKind;
  id: string;
  label: string;
  detail: string;
  action: { id: "remove" | "removeFromView"; label: string; passkey: boolean; confirm: string };
}
export interface SetupChecklist {
  schema: string;
  rows: SetupRow[];
  cleanup: CleanupItem[];
}
/// The rows for the active workspace (local and cheap: no network).
export const setupChecklist = () => invoke<SetupChecklist>("setup_checklist");
/// Remove a Clean up item from view on this device (`show`: bring it back).
export const setupHide = (key: string, show = false) => invoke<void>("setup_hide", { key, show });
/// Remove a former member's (or a revoked device's) host record: Admin, passkey.
export const setupRemoveHost = (hostId: string) => invoke<void>("setup_remove_host", { hostId });
export const setupForm = (flow: SetupFlowId, inputs: Record<string, string>) => invoke<SetupForm>("setup_form", { flow, inputs });
/// `secrets` are the masked fields: sent once, never stored by the page.
export const setupRun = (flow: SetupFlowId, inputs: Record<string, string>, secrets: Record<string, string>, dryRun = false) =>
  invoke<SetupOutcome>("setup_run", { flow, inputs, secrets, dryRun });
export const setupCancel = (flow: SetupFlowId) => invoke<void>("setup_cancel", { flow });
/// While a run asks for the passkey: which confirmation of how many, and what.
export type SetupConfirming = { step: number; of: number; what: string };
export const onSetupConfirming = (cb: (e: SetupConfirming) => void): Promise<UnlistenFn> =>
  listen<SetupConfirming>("setup-confirming", (evt) => cb(evt.payload));
