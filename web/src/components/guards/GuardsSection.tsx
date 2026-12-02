import { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  approveJoin,
  getDearthState,
  getHygieneReport,
  getThrottleState,
  runHygieneNow,
  setDearthMode,
  type DearthStateDto,
  type HygieneReportDto,
  type ThrottleStateDto,
} from "@/lib/ipc";
import { toast, errMsg } from "@/components/Toast";
import { Badge, Button, EmptyHint, ErrorState, Field, FormDisclosure, LinkButton, LoadingState, Section, type Tone } from "@/components/ui";
import { IconShield } from "@/lib/icons";
import { EgressPresetsPanel } from "./EgressPresetsPanel";
import { CliUserConfigPanel } from "./CliUserConfigPanel";
import { AccessGrantsPanel } from "./AccessGrantsPanel";

const STATE_TONE: Record<string, Tone> = {
  open: "neutral",
  allowed: "success",
  closed: "danger",
  refused: "danger",
};

const lines = (s: string) =>
  s
    .split(/[\n,]/)
    .map((x) => x.trim())
    .filter(Boolean);

/// Settings → Guards: Guarded mode (`dearth` in code: the workspace's tight entrance), the
/// joins waiting on its second approval, and the opt-in network presets
/// (for the workspace and, when one is open, the current chat).
export function GuardsSection({
  chat,
  onOpenPeople,
}: {
  chat?: { id: string; title: string } | null;
  /// Opens the People pane, where an Admin changes a member's role.
  onOpenPeople?: () => void;
} = {}) {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["dearth-state"], queryFn: getDearthState });
  const d = q.data;
  return (
    <div className="space-y-2">
      {q.isError && <ErrorState text="Couldn't load Guarded mode." onRetry={() => void q.refetch()} />}
      {q.isPending && <LoadingState rows={2} label="Loading guards" />}
      {d && <DearthPanel d={d} onOpenPeople={onOpenPeople} onChanged={() => qc.invalidateQueries({ queryKey: ["dearth-state"] })} />}
      <EgressPresetsPanel chat={chat} />
      <AccessGrantsPanel />
      <CliUserConfigPanel />
      <ThrottlePanel />
      <HygienePanel />
    </div>
  );
}

/// Guarded mode's "?": what it is for, and where the name comes from.
export const GUARDED_INFO =
  "A tighter workspace for a risky stretch: a leaked invite, an untrusted repository or a new worker host. An Admin turns it on and off. The name comes from the hive: when nectar runs short (a dearth), a colony turns defensive and posts more guard bees at its entrance.";

/// One effect of Guarded mode, and why it doesn't apply right now (empty
/// when it does). Exported for tests.
export function guardedEffects(d: DearthStateDto): { text: string; idle: string; addAdmin?: boolean }[] {
  const mcp = d.allowedMcpServers.length;
  // With one Admin the two-Admin rule is at its strictest, not idle: nobody
  // new gets in. Say that first, at normal ink, with the way out.
  const oneAdmin = d.adminCount < 2;
  return [
    oneAdmin
      ? {
          text: d.canManage
            ? "No one new can join while it's on — you're the only Admin."
            : "No one new can join while it's on — this workspace has only one Admin.",
          idle: "",
          addAdmin: d.canManage,
        }
      : { text: "New members and devices need two different Admins to approve.", idle: "" },
    {
      text:
        mcp === 0
          ? "Agents get no MCP servers, web or shell tools; runtimes Ligus can't confine are refused."
          : `Agents reach only the ${mcp === 1 ? "allowed MCP server" : `${mcp} allowed MCP servers`}, with no web or shell tools; runtimes Ligus can't confine are refused.`,
      idle: "",
    },
    {
      text: "Changes to protected paths need a person's approval before they apply.",
      idle: d.broodPaths.length === 0 ? "No protected paths are set (More options)." : "",
    },
    { text: "Everyone in the workspace sees a banner.", idle: "" },
  ];
}

function DearthPanel({ d, onChanged, onOpenPeople }: { d: DearthStateDto; onChanged: () => void; onOpenPeople?: () => void }) {
  const [reason, setReason] = useState(d.reason);
  const [brood, setBrood] = useState(d.broodPaths.join("\n"));
  const [allowed, setAllowed] = useState(d.allowedMcpServers.join("\n"));
  const [showSettings, setShowSettings] = useState(false);
  useEffect(() => {
    setReason(d.reason);
    setBrood(d.broodPaths.join("\n"));
    setAllowed(d.allowedMcpServers.join("\n"));
  }, [d.reason, d.broodPaths.join("\n"), d.allowedMcpServers.join("\n")]);

  const save = useMutation({
    mutationFn: (enabled: boolean) => setDearthMode(enabled, reason, lines(brood), lines(allowed)),
    onSuccess: (_, enabled) => {
      toast.success(enabled ? "Guarded mode is on" : "Guarded mode is off");
      onChanged();
    },
    onError: (e) => toast.error(errMsg(e)),
  });
  const approve = useMutation({
    mutationFn: (subject: string) => approveJoin(subject),
    onSuccess: () => {
      toast.success("Approved");
      onChanged();
    },
    onError: (e) => toast.error(errMsg(e)),
  });

  const field = "w-full rounded-lg border px-2.5 py-1.5 text-[13px]";
  const fieldStyle = { borderColor: "var(--ligus-line)", background: "var(--ligus-panel)", color: "var(--ligus-ink)" };
  return (
    <>
      <Section id="guarded-mode" title="Guarded mode" help="guards.dearth-mode" info={GUARDED_INFO}>
        <div
          className="rounded-xl border p-3"
          data-testid="guarded-card"
          style={{ borderColor: "var(--ligus-line)", background: "var(--ligus-panel)" }}
        >
          <div className="flex flex-wrap items-start gap-3">
            <span
              aria-hidden
              className="grid h-8 w-8 shrink-0 place-items-center rounded-lg"
              style={{ background: "var(--ligus-mist)", color: d.enabled ? "var(--ligus-ink)" : "var(--ligus-ink-soft)" }}
            >
              <IconShield size={16} />
            </span>
            <div className="min-w-0 flex-1">
              <div className="text-[13.5px] font-semibold" data-testid="guarded-heading">
                Guarded mode · {d.enabled ? "On" : "Off"}
              </div>
              <p className="mt-0.5 text-xs leading-[1.5] text-ink-soft">
                {d.enabled
                  ? `On since ${d.setAt ? new Date(d.setAt).toLocaleString() : "now"}${d.setBy ? `, by ${d.setBy}` : ""}.`
                  : "For a risky stretch, like a leaked invite or an untrusted repository."}
              </p>
            </div>
            {d.canManage && (
              <Button variant="primary" disabled={save.isPending} onClick={() => save.mutate(!d.enabled)}>
                {d.enabled ? "Turn off" : "Turn on"}
              </Button>
            )}
          </div>
          <ul className="mt-2.5 list-disc space-y-1 pl-[3.6rem] text-xs leading-[1.5]" data-testid="guarded-effects">
            {guardedEffects(d).map((e) => (
              <li key={e.text} data-idle={e.idle ? "" : undefined} className={e.idle ? "text-ink-soft" : ""}>
                {e.text}
                {e.idle && <span className="block">{e.idle}</span>}
                {e.addAdmin && onOpenPeople && (
                  <span className="block">
                    <LinkButton onClick={onOpenPeople} title="Open People to change a member's role">
                      Add a second Admin
                    </LinkButton>
                  </span>
                )}
              </li>
            ))}
          </ul>
        </div>
        {!d.canManage && <p className="text-xs text-ink-soft">Only Admins and Owners can change this.</p>}
        {d.canManage && (
          <Field label="Reason (shown on the banner)">
            <input
              className={field}
              style={fieldStyle}
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              placeholder="e.g. invite link leaked"
            />
          </Field>
        )}
        <FormDisclosure label="More options: allowed servers and protected paths" open={showSettings} onToggle={() => setShowSettings((v) => !v)}>
        <div className="space-y-3">
        <div className="grid gap-3 md:grid-cols-2">
          <Field label="Allowed MCP servers" hint="One per line.">
            <textarea
              className={`${field} font-mono`}
              style={fieldStyle}
              rows={4}
              value={allowed}
              disabled={!d.canManage}
              onChange={(e) => setAllowed(e.target.value)}
            />
          </Field>
          <Field label="Protected paths" hint="Globs, one per line.">
            <textarea
              className={`${field} font-mono`}
              style={fieldStyle}
              rows={4}
              value={brood}
              disabled={!d.canManage}
              onChange={(e) => setBrood(e.target.value)}
            />
          </Field>
        </div>
        {d.enabled && d.canManage && (
          <div>
            <Button disabled={save.isPending} onClick={() => save.mutate(true)}>
              Save changes
            </Button>
          </div>
        )}
        </div>
        </FormDisclosure>
      </Section>

      {d.pending.length > 0 && (
        <Section title="Waiting for a second approval">
          <ul className="ligus-rowlist">
            {d.pending.map((p) => (
              <li key={p.subject} className="ligus-listrow flex items-center justify-between gap-2 px-1 text-[13px]">
                <span className="min-w-0">
                  <span className="font-medium">{p.name}</span>{" "}
                  <span className="text-xs text-ink-soft">
                    {p.kind}, {p.kind === "device" ? "owned" : "added"} by {p.addedBy || "unknown"}
                  </span>
                </span>
                {p.canApprove ? (
                  <Button disabled={approve.isPending} onClick={() => approve.mutate(p.subject)}>
                    Approve
                  </Button>
                ) : (
                  <span className="text-xs text-ink-soft">needs another Admin</span>
                )}
              </li>
            ))}
          </ul>
        </Section>
      )}

      <Section title="Entrances">
        <ul className="ligus-rowlist" data-testid="entrances">
          {d.entrances.map((e) => (
            <li key={`${e.kind}:${e.name}`} className="ligus-listrow flex items-center justify-between gap-2 px-1 text-[13px]">
              <span>
                {e.name} <span className="text-xs text-ink-soft">{e.kind}</span>
              </span>
              <Badge tone={STATE_TONE[e.state] ?? (d.enabled ? "warn" : "neutral")}>{e.state}</Badge>
            </li>
          ))}
        </ul>
      </Section>
    </>
  );
}

/// One-line summary of a sweep. Exported for tests.
export function hygieneSummary(r: HygieneReportDto): string {
  if (!r.ranAt) return "No sweep has run since Ligus started.";
  if (!r.repoBound) return "No git repository is bound to this workspace on this device; nothing to sweep.";
  const n = r.turnWorktreesRemoved + r.chatCheckoutsRemoved + (r.parkedWorktreesRemoved ?? 0);
  return `${n} leftover worktree${n === 1 ? "" : "s"} removed, ${r.staleProposals.length} stale proposal${r.staleProposals.length === 1 ? "" : "s"} set aside.`;
}

function HygienePanel() {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["hygiene-report"], queryFn: getHygieneReport });
  const run = useMutation({
    mutationFn: runHygieneNow,
    onSuccess: (r) => {
      qc.setQueryData(["hygiene-report"], r);
      toast.success(hygieneSummary(r));
    },
    onError: (e) => toast.error(errMsg(e)),
  });
  const r = q.data;
  return (
    <Section
      title="Hygiene"
      help="guards.hygiene" info="Every few hours Ligus removes worktrees agents left behind (saving any unfinished edits as a patch), removes the checkouts of deleted or archived chats (their branches are kept), and sets aside proposals whose changes no longer apply to their chat's branch."
      action={
        <Button disabled={run.isPending} onClick={() => run.mutate()}>
          Sweep now
        </Button>
      }
    >
      {r && (
        <p className="text-[13px]" data-testid="hygiene-summary">
          {hygieneSummary(r)}
          {r.ranAt ? ` Last sweep ${new Date(r.ranAt).toLocaleString()}.` : ""}
        </p>
      )}
      {r && r.staleProposals.length > 0 && (
        <ul className="space-y-1 text-[13px]">
          {r.staleProposals.map((p) => (
            <li key={p.proposalId} className="flex items-center gap-2">
              <Badge tone="warn">stale</Badge> {p.title}
            </li>
          ))}
        </ul>
      )}
    </Section>
  );
}

/// Tone for a window's fill against the thresholds. Exported for tests.
export function windowTone(pct: number, t: ThrottleStateDto): "ok" | "warn" | "bad" {
  if (pct >= t.workflowPct) return "bad";
  if (pct >= t.backgroundPct) return "warn";
  return "ok";
}

const TONE: Record<string, Tone> = { ok: "success", warn: "warn", bad: "danger" };

function ThrottlePanel() {
  const q = useQuery({ queryKey: ["throttle-state"], queryFn: getThrottleState, refetchInterval: 15000 });
  const t = q.data;
  if (q.isPending) return <LoadingState rows={1} label="Loading plan windows" />;
  if (!t) return null;
  return (
    <Section
      title="Plan windows"
      help="guards.plan-windows" info={`Near a subscription's usage limit, agents back off in steps instead of all stopping at once: scheduled runs pause from about ${t.backgroundPct}%, workflow stages and agent hand-offs from about ${t.workflowPct}% (each agent at a slightly different point). Your own requests always run.`}
    >
      {t.windows.length === 0 ? (
        <div data-testid="no-windows">
          <EmptyHint text="No plan windows reported yet" />
        </div>
      ) : (
        <ul className="ligus-rowlist" data-testid="windows">
          {t.windows.map((w) => {
            const tone = TONE[windowTone(w.effectivePct, t)];
            return (
              <li key={w.runtime} className="ligus-listrow px-1 text-[13px]">
                <div className="flex items-center justify-between gap-2">
                  <span>
                    <span className="font-medium">{w.runtime}</span>
                    {w.window ? <span className="text-xs text-ink-soft"> · {w.window.replace("_", " ")}</span> : null}
                  </span>
                  <span className="flex items-center gap-2">
                    {w.resetsAt ? <span className="text-xs text-ink-soft">resets {new Date(w.resetsAt).toLocaleTimeString()}</span> : null}
                    <Badge tone={tone}>{w.reported ? `${w.effectivePct}%` : w.status}</Badge>
                  </span>
                </div>
                {w.reported && (
                  <div className="mt-1.5 h-1 overflow-hidden rounded-full" style={{ background: "color-mix(in srgb, var(--ligus-ink) 10%, transparent)" }} aria-hidden>
                    <div
                      className="h-full rounded-full"
                      style={{
                        width: `${Math.min(100, Math.max(0, w.effectivePct))}%`,
                        background: tone === "danger" ? "var(--ligus-danger)" : tone === "warn" ? "var(--ligus-warn)" : "var(--ligus-success)",
                      }}
                    />
                  </div>
                )}
              </li>
            );
          })}
        </ul>
      )}
      {t.deferred.length > 0 && (
        <ul className="space-y-1 text-[13px]" data-testid="deferred">
          {t.deferred.map((d) => (
            <li key={`${d.priority}:${d.what}`} className="flex flex-wrap items-center gap-2">
              <Badge tone="warn">waiting</Badge> {d.what} ({d.runtime} at {d.utilizationPct}%, pauses at {d.thresholdPct}%)
            </li>
          ))}
        </ul>
      )}
    </Section>
  );
}
