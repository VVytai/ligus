import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { FormDisclosure, InfoTip, Section, SelectField, Switch } from "@/components/ui";
import { InfoField } from "@/components/settings/shared";
import { toast, errMsg } from "@/components/Toast";
import { getFlowSettings, setFlowSettings, type FlowSettings, type RouteMode, type StopUpstream } from "@/lib/flow";
import type { HelpId } from "@/lib/helpLinks";

/// Settings → Flow: routing, hand-offs and backpressure. Device-local; a
/// routing decision a device records carries its mode, so every device
/// honours the same pick for a given message.
export function FlowSection() {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["flow-settings"], queryFn: getFlowSettings });
  const save = useMutation({
    mutationFn: (next: FlowSettings) => setFlowSettings(next),
    onSuccess: (s) => qc.setQueryData(["flow-settings"], s),
    onError: (e) => toast.error(`Couldn't save flow settings: ${errMsg(e)}`),
  });
  // Tuning knobs stay folded under "More options" until asked for.
  const [moreRouting, setMoreRouting] = useState(false);
  const [moreQueue, setMoreQueue] = useState(false);
  const s = q.data;
  if (!s) return null;
  const set = (patch: Partial<FlowSettings>) => save.mutate({ ...s, ...patch });
  return (
    <>
      <Section title="Routing">
        <InfoField
          label="Route un-addressed messages"
          help="flow.routing" info="Shadow logs what the router would pick while the primary still answers (see Flow → Routing). Live lets the pick answer. An @mention always wins."
        >
          <SelectField value={s.routeMode} onChange={(v) => set({ routeMode: v as RouteMode })} ariaLabel="Routing mode">
            <option value="off">Off</option>
            <option value="shadow">Shadow (log only)</option>
            <option value="live">Live</option>
          </SelectField>
        </InfoField>
        <FormDisclosure label="More options" open={moreRouting} onToggle={() => setMoreRouting((v) => !v)}>
        <div className="flex flex-col gap-3">
        <InfoField label="Outcome half-life (days)" help="flow.half-life" info="How fast old outcomes stop counting in an agent's score.">
          <NumberInput value={s.halfLifeDays} min={1} max={180} onChange={(v) => set({ halfLifeDays: v })} label="Outcome half-life" />
        </InfoField>
        <InfoField
          label="Cool-down after a failure (minutes)"
          help="flow.cooldown" info="A rate limit, an exhausted plan window, a provider outage or an unreachable server takes the route out of rotation at once; other errors after a repeat. 0 = never."
        >
          <NumberInput value={s.cooldownMinutes} min={0} max={1440} onChange={(v) => set({ cooldownMinutes: v })} label="Cool-down minutes" />
        </InfoField>
        <InfoField
          label="Exploration share (%)"
          help="flow.exploration" info="Between these bounds, the router sends some decisions to an agent other than the top scorer so weaker agents can recover. Higher when the best known agent is weak or slipping."
        >
          <div className="flex items-center gap-2">
            <NumberInput value={Math.round(s.epsilonMin * 100)} min={0} max={50} onChange={(v) => set({ epsilonMin: v / 100, epsilonMax: Math.max(s.epsilonMax, v / 100) })} label="Minimum exploration %" />
            <span className="text-xs text-ink-soft">to</span>
            <NumberInput value={Math.round(s.epsilonMax * 100)} min={0} max={50} onChange={(v) => set({ epsilonMax: v / 100, epsilonMin: Math.min(s.epsilonMin, v / 100) })} label="Maximum exploration %" />
          </div>
        </InfoField>
        </div>
        </FormDisclosure>
      </Section>
      <Section title="Review queue">
        <Row label="Ask more reviewers" help="flow.ask-reviewers" hint="When the queue backs up, notify members who could approve and haven't voted (at most hourly).">
          <Switch on={s.recruitApprovers} onChange={(v) => set({ recruitApprovers: v })} label="Ask more reviewers" />
        </Row>
        <Row
          label="Take queued stages when idle"
          help="flow.idle-host" hint="A workflow stage waiting over a minute for a busy or offline host runs on this device instead, if it is idle and has the agent's runtime."
        >
          <Switch on={s.offerIdleHost} onChange={(v) => set({ offerIdleHost: v })} label="Take queued stages when idle" />
        </Row>
        <FormDisclosure label="More options" open={moreQueue} onToggle={() => setMoreQueue((v) => !v)}>
        <div className="flex flex-col gap-3">
        <InfoField label="Queue limit" help="flow.queue-limit" info="Open proposals waiting for review above which the gate counts as full.">
          <NumberInput value={s.queueLimit} min={1} max={100} onChange={(v) => set({ queueLimit: v })} label="Queue limit" />
        </InfoField>
        <InfoField label="Long wait (minutes)" help="flow.long-wait" info="A proposal waiting longer than this counts as a long wait.">
          <NumberInput value={s.longWaitMinutes} min={5} max={10080} onChange={(v) => set({ longWaitMinutes: v })} label="Long wait minutes" />
        </InfoField>
        <InfoField
          label="Stop-upstream note"
          help="flow.stop-upstream" info="While the queue is full, agents are told to finish or refine open proposals before opening new ones. A/B applies it in half the chats so you can compare."
        >
          <SelectField value={s.stopUpstream} onChange={(v) => set({ stopUpstream: v as StopUpstream })} ariaLabel="Stop-upstream note">
            <option value="on">On</option>
            <option value="ab">A/B (half the chats)</option>
            <option value="off">Off</option>
          </SelectField>
        </InfoField>
        </div>
        </FormDisclosure>
      </Section>
      <Section title="Agents">
        <Row
          label="Agents pick up work on their own"
          help="flow.task-board" hint="When an open item's stimulus crosses an agent's threshold, hand it over without asking (one at a time, only for agents that run on this device). Off: the board suggests and you hand items over."
        >
          <Switch on={s.boardAutoPickup} onChange={(v) => set({ boardAutoPickup: v })} label="Task board auto pickup" />
        </Row>
        <Row label="Marks in agent context" help="flow.marks" hint="Show active claims, locks and review markers to every agent turn, and teach agents to leave their own.">
          <Switch on={s.marksInContext} onChange={(v) => set({ marksInContext: v })} label="Marks in agent context" />
        </Row>
        <Row
          label="Reuse turn worktrees"
          help="flow.reuse-worktrees" hint="Keep a finished turn's isolated worktree, with its build output and dependency caches, for the chat's next turn (up to two per chat). Tracked changes and stray files are cleared first."
        >
          <Switch on={s.reuseWorktrees} onChange={(v) => set({ reuseWorktrees: v })} label="Reuse turn worktrees" />
        </Row>
        <Row label="Hand-off cards and context parcels" help="flow.handoffs" hint="Record what an agent hands on, and give the receiver the sender's summary.">
          <Switch on={s.handoffCards} onChange={(v) => set({ handoffCards: v })} label="Hand-off cards" />
        </Row>
      </Section>
    </>
  );
}

/// A settings row: label and control on one line. `hint` (the explanation)
/// sits behind an InfoTip beside the label; `note` is the rare short line that
/// must stay visible (a security or privacy consequence).
export function Row({
  label,
  hint,
  help,
  note,
  children,
}: {
  label: string;
  /// The explanation behind the "?", and its docs section.
  hint?: string;
  help?: HelpId;
  note?: string;
  children: React.ReactNode;
} & ({ hint?: undefined } | { hint: string; help: HelpId })) {
  return (
    <div className="ligus-listrow flex items-center justify-between gap-3 border-t px-1 first:border-t-0" style={{ borderColor: "var(--ligus-line)" }}>
      <div>
        <div className="flex items-center gap-1.5 text-[13px]">
          <span>{label}</span>
          {hint && help && <InfoTip label={label} text={hint} help={help} />}
        </div>
        {note && (
          <div className="text-[11px]" style={{ color: "var(--ligus-ink-soft)" }}>
            {note}
          </div>
        )}
      </div>
      {children}
    </div>
  );
}

export function NumberInput({
  value,
  onChange,
  min,
  max,
  step = 1,
  label,
}: {
  value: number;
  onChange: (v: number) => void;
  min: number;
  max: number;
  step?: number;
  label: string;
}) {
  return (
    <input
      type="number"
      aria-label={label}
      className="w-28 rounded-xl border px-3 py-1.5 text-sm"
      style={{ borderColor: "var(--ligus-line)", backgroundColor: "var(--ligus-mist)", color: "var(--ligus-ink)" }}
      value={value}
      min={min}
      max={max}
      step={step}
      onChange={(e) => {
        const v = Number(e.target.value);
        if (Number.isFinite(v)) onChange(Math.min(max, Math.max(min, v)));
      }}
    />
  );
}
