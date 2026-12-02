import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  getConnectionSettings,
  updateConnectionSettings,
  getAgentToolSettings,
  setAgentToolSettings,
  launchHealth,
  openFileAccessSettings,
  getAppInfo,
  openExternal,
  type AgentToolSettings,
  type ClaudePermissionMode,
} from "@/lib/ipc";
import { InfoTip, Button, ListRow, RowList, Section, SelectField, Switch } from "@/components/ui";
import { toast, errMsg } from "@/components/Toast";
import { confirmThen } from "@/lib/confirm";

/// Permissions — the one page to audit what agents may reach: the Claude Code
/// permission mode, and the built-in file tools offered to HTTP model runtimes
/// (local models over Ollama / an OpenAI-compatible server). Every control is
/// backed by an enforcement path (D18 — no dead toggles) and writes through
/// immediately.
export function PermissionsSection() {
  const qc = useQueryClient();
  const conn = useQuery({ queryKey: ["connection-settings"], queryFn: getConnectionSettings });
  const c = conn.data;
  const permissionMode: ClaudePermissionMode = c?.permissionMode ?? "default";

  const save = useMutation({
    mutationFn: (mode: ClaudePermissionMode) =>
      updateConnectionSettings({
        relayUrl: c?.relayUrl ?? "",
        room: c?.room ?? "",
        // null = leave every secret unchanged; we only touch the mode here.
        workspaceKey: null,
        apiKey: null,
        relayAccessToken: null,
        permissionMode: mode,
      }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["connection-settings"] }),
    onError: (e) => toast.error(`Couldn't set permission mode: ${errMsg(e)}`),
  });

  // Granting unattended shell execution deserves at least the friction a data
  // reset gets — confirm before switching into bypass mode (a plain dropdown
  // pick was writing it through instantly).
  const setMode = (v: ClaudePermissionMode) => {
    // Granting unattended shell (runCommands or bypass) deserves the same friction
    // a data reset gets — the agent will run commands with no approval prompt.
    if (v === "bypassPermissions") {
      confirmThen(
        "Bypass all permissions? The claude agent will be able to edit files, run shell " +
          "commands, and use every tool in this workspace with no approval prompt. Only enable " +
          "this if you fully trust the agents and tasks running here.",
        () => save.mutate(v),
      );
      return;
    }
    if (v === "runCommands") {
      confirmThen(
        "Let the agent run commands? The claude agent will be able to edit files and run shell " +
          "commands (builds, tests, git) in this workspace with no approval prompt. Other tools " +
          "like web access stay gated.",
        () => save.mutate(v),
      );
      return;
    }
    save.mutate(v);
  };

  const agentTools = useQuery({ queryKey: ["agent-tool-settings"], queryFn: getAgentToolSettings });
  const tools: AgentToolSettings = agentTools.data ?? { enabled: true, writeInPlace: false, runCommand: false };
  const saveTools = useMutation({
    mutationFn: (next: AgentToolSettings) => setAgentToolSettings(next),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["agent-tool-settings"] }),
    onError: (e) => toast.error(`Couldn't save tool settings: ${errMsg(e)}`),
  });
  const setTools = (patch: Partial<AgentToolSettings>) => {
    const next = { ...tools, ...patch };
    // Unattended shell access and unreviewed edits get the same friction as
    // the Claude Code modes above.
    if (patch.runCommand) {
      confirmThen(
        "Let local models run shell commands? A model with tools on will be able to run any " +
          "command (builds, tests, git, network) in the turn's folder with no approval prompt. In an " +
          "isolated chat worktree its file changes still come back for review, but a command can " +
          "reach anything your user account can.",
        () => saveTools.mutate(next),
      );
      return;
    }
    if (patch.writeInPlace) {
      confirmThen(
        "Let local models edit files in place? Where a turn can't run in an isolated worktree " +
          "(the folder isn't a git repository), the model will change your files directly, with no " +
          "review step.",
        () => saveTools.mutate(next),
      );
      return;
    }
    saveTools.mutate(next);
  };

  const health = useQuery({ queryKey: ["launch-health"], queryFn: launchHealth });
  const openFileAccess = useMutation({
    mutationFn: () => openFileAccessSettings(),
    onError: (e) => toast.error(`Couldn't open settings: ${errMsg(e)}`),
  });

  const info = useQuery({ queryKey: ["app-info"], queryFn: getAppInfo });
  const tier = info.data?.sandboxTier;

  return (
    <Section title="Permissions">
      {(tier === "landlock" || tier === "unconfined") && (
        <div
          className="space-y-2 rounded-2xl border p-3"
          style={{ borderColor: "var(--ligus-line)", background: "var(--ligus-mist)" }}
        >
          <div className="text-sm font-medium">
            {tier === "landlock" ? "Agent sandbox: Landlock (no namespaces)" : "No agent sandbox"}
          </div>
          <p className="text-xs" style={{ color: tier === "unconfined" ? "var(--ligus-danger-ink)" : "var(--ligus-warm-ink)" }}>
            {tier === "landlock"
              ? "Agents run under Landlock and seccomp without bubblewrap's namespaces: a weaker sandbox than bubblewrap. "
              : "CLI agent turns (at any tier), commands, MCP servers and pre-flight tests are refused on this device; chat with an HTTP model (no local tools) still runs. "}
            {info.data?.sandboxSummary}
          </p>
          {(info.data?.sandboxNotes ?? []).length > 0 && (
            <ul className="list-disc space-y-1 pl-4 text-xs text-ink-soft">
              {info.data?.sandboxNotes.map((n) => <li key={n}>{n}</li>)}
            </ul>
          )}
          <Button size="sm" onClick={() => void openExternal("https://docs.langstroth.ai/operate/ops/linux-sandbox/")}>
            About the Linux sandbox tiers
          </Button>
        </div>
      )}
      {health.data?.macos && (
        <div className="space-y-2 border-b pb-3" style={{ borderColor: "var(--ligus-line)" }}>
          <div className="flex items-center gap-1.5">
            <div className="text-sm font-medium">macOS file access</div>
            <InfoTip
              label="macOS file access"
              help="permissions.macos-file-access" text="Agents run local CLIs (Claude Code, Codex) that read your workspace files. macOS attributes that access to Ligus and may put up a folder-permission modal a turn silently waits on."
            />
          </div>
          <p className="text-xs text-ink-soft">
            Grant Ligus <strong>Full Disk Access</strong> so agent turns don't stall on a hidden prompt.
          </p>
          {health.data?.translocated && (
            <p className="text-xs" style={{ color: "var(--ligus-danger-ink)" }}>
              Ligus is running from a temporary location (App Translocation), so permission grants
              won't stick. Move Ligus to <code>/Applications</code> and reopen it — or install via{" "}
              <code>brew install --cask langstroth-ai/ligus/ligus-app</code>.
            </p>
          )}
          {health.data?.quarantined && !health.data?.translocated && (
            <p className="text-xs" style={{ color: "var(--ligus-warm-ink)" }}>
              This copy still carries the “downloaded from the internet” quarantine flag, which can
              keep permissions from persisting. Installing via Homebrew avoids it.
            </p>
          )}
          <Button size="sm" onClick={() => openFileAccess.mutate()}>
            Open Full Disk Access settings
          </Button>
        </div>
      )}
      <div className="flex items-center gap-1.5">
        <label className="block text-xs text-ink-soft">Claude Code permission mode</label>
        <InfoTip
          label="Claude Code permission mode"
          help="permissions.claude-mode" text="Sets the claude CLI's permission mode (it runs headless, so it can't show an approval prompt), and the same tier for the subscription CLIs agy (Google Antigravity) and copilot (GitHub Copilot), mapped to their own flags. Other agents gate file access their own way: aider/pi via their flags, and API/MCP-backed agents via built-in-tool consent and per-tool MCP trust."
        />
      </div>
      <SelectField
        value={permissionMode}
        onChange={(v) => setMode(v as ClaudePermissionMode)}
        ariaLabel="Claude Code permission mode"
        disabled={!c}
      >
        <option value="default">Read-only — blocks file edits (no approval prompt)</option>
        <option value="acceptEdits">Edit files — write files, but not run commands</option>
        <option value="runCommands">Edit files &amp; run commands — build, test, git (recommended for coding)</option>
        <option value="bypassPermissions">Bypass all permissions — edits, commands, and every tool</option>
      </SelectField>
      {permissionMode === "default" ? (
        <p className="text-xs text-ink-soft">
          The <code>claude</code> agent's file writes are blocked.
        </p>
      ) : (
        <p className="text-xs" style={{ color: "var(--ligus-warm-ink)" }}>
          The <code>claude</code> agent can modify files
          {permissionMode === "runCommands" ? " and run shell commands (build, test, git)" : ""}
          {permissionMode === "bypassPermissions" ? " and run any command or tool" : ""} in your
          workspace without asking.
        </p>
      )}
      <div className="mt-4 space-y-2">
        <div className="flex items-center gap-1.5">
          <div className="text-sm font-medium">Local model file tools</div>
          <InfoTip
            label="Local model file tools"
            help="permissions.local-model-tools" text="Local or self-hosted model runtimes (Ollama, or a Custom / Ligus daemon endpoint such as a llama.cpp server; never hosted APIs like OpenAI or OpenRouter) with Supports tools on get Ligus's built-in tools: read_file, list_dir and search, plus edit_file and write_file when the turn runs in the chat's isolated git worktree. Their changes come back as a proposal in the Review pane, never straight into your folder."
          />
        </div>
        <RowList label="Local model file tools">
          <ListRow
            title="Offer built-in file tools to local models"
            trailing={
              <Switch
                on={tools.enabled}
                onChange={(v) => setTools({ enabled: v })}
                label="Built-in file tools"
                disabled={!agentTools.data}
              />
            }
          />
          <ListRow
            title="Edit outside an isolated worktree"
            tip="Folders that aren't git repositories"
            trailing={
              <Switch
                on={tools.writeInPlace}
                onChange={(v) => setTools({ writeInPlace: v })}
                label="Edit files in place"
                disabled={!agentTools.data || !tools.enabled}
              />
            }
          />
          <ListRow
            title={
              <>
                Allow <code>run_command</code>
              </>
            }
            meta="builds and tests, only where edits are allowed"
            trailing={
              <Switch
                on={tools.runCommand}
                onChange={(v) => setTools({ runCommand: v })}
                label="Run commands"
                disabled={!agentTools.data || !tools.enabled}
              />
            }
          />
        </RowList>
        {tools.enabled && tools.runCommand && (
          <p className="text-xs" style={{ color: "var(--ligus-warm-ink)" }}>
            Local models can run any shell command in the turn's folder without asking. A command is
            not sandboxed: it can reach the network and anything your account can.
          </p>
        )}
        {tools.enabled && tools.writeInPlace && (
          <p className="text-xs" style={{ color: "var(--ligus-warm-ink)" }}>
            Outside a git repository, local models edit your files directly with no review step.
          </p>
        )}
      </div>
    </Section>
  );
}
