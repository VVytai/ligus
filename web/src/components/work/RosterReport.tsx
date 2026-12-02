import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { EmptyHint, ErrorState, Section, SelectField, Switch, LoadingState } from "@/components/ui";
import { toast, errMsg } from "@/components/Toast";
import { CAREER_LABEL, rosterReport, setAgentProfile, type Career, type RosterReport, type RosterRow } from "@/lib/flow";

/// Agents under automatic assignment (experimental, a diagnostic): a new
/// agent gets low-risk work until it has a record, and the strongest one
/// reviews first while the review queue is long. A person can pin either.
export function RosterReportSection() {
  const q = useQuery({ queryKey: ["flow-roster"], queryFn: rosterReport });
  if (q.isError) return <ErrorState text="Couldn't load the agents." onRetry={() => void q.refetch()} />;
  if (!q.data) return <LoadingState rows={2} label="Loading the agents" />;
  const save = (row: RosterRow, patch: { career?: Career | null; boardOptOut?: boolean }) => {
    if (!row.agentId) return;
    const career = patch.career !== undefined ? patch.career : (row.profile?.career ?? null);
    setAgentProfile(row.agentId, career, row.profile?.thresholdBias ?? 0, patch.boardOptOut ?? row.profile?.boardOptOut ?? false)
      .then(() => q.refetch())
      .catch((e) => toast.error(`Couldn't save: ${errMsg(e)}`));
  };
  return <RosterView report={q.data} onChange={save} />;
}

export function RosterView({
  report,
  onChange,
}: {
  report: RosterReport;
  onChange: (row: RosterRow, patch: { career?: Career | null; boardOptOut?: boolean }) => void;
}) {
  const d = report.diversity;
  return (
    <div className="space-y-4">
      <div className="px-1 text-xs text-ink-soft">
        {d.agents} agent{d.agents === 1 ? "" : "s"} · {d.runtimes} runtime{d.runtimes === 1 ? "" : "s"} · {d.providers} provider
        {d.providers === 1 ? "" : "s"}
      </div>
      <Section
        title="Agents"
        help="flow.careers" info="A new agent gets low-risk work (reviews, docs, tests) until it has 5 decided proposals with at least 60% approved. While the review queue is long, the strongest agent reviews first. Like bees that start inside the hive and forage later."
      >
        {report.agents.length === 0 ? (
          <EmptyHint text="No named agents yet." />
        ) : (
          <ul className="ligus-rowlist text-xs">
            {report.agents.map((a) => (
              <RosterItem key={a.agentId ?? a.name} a={a} onChange={onChange} />
            ))}
          </ul>
        )}
      </Section>
    </div>
  );
}

/// One agent: name and what work it gets on one line; the pin and the
/// unassigned-work switch open with the row.
function RosterItem({
  a,
  onChange,
}: {
  a: RosterRow;
  onChange: (row: RosterRow, patch: { career?: Career | null; boardOptOut?: boolean }) => void;
}) {
  const [open, setOpen] = useState(false);
  return (
    <li className="px-1">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        aria-expanded={open}
        className="ligus-listrow -mx-1 flex w-full min-w-0 items-baseline gap-1.5 rounded-lg px-1 text-left hover:bg-[color:var(--ligus-overlay)]"
      >
        <span className="shrink-0 font-semibold">{a.name}</span>
        <span className="min-w-0 truncate" style={{ color: "var(--ligus-ink-soft)" }}>
          {CAREER_LABEL[a.career]} · {a.why} · {a.approved}/{a.judged} approved
        </span>
      </button>
      {open && (
        <div className="space-y-1.5 pb-2">
          <SelectField
            value={a.profile?.career ?? "auto"}
            onChange={(v) => onChange(a, { career: v === "auto" ? null : (v as Career) })}
            ariaLabel={`Work for ${a.name}`}
          >
            <option value="auto">Automatic</option>
            <option value="probation">Always: low-risk work only</option>
            <option value="proposer">Always: any work</option>
            <option value="reviewer">Always: reviewing first</option>
          </SelectField>
          <div className="flex items-center justify-between gap-2">
            <span>Picks up unassigned work</span>
            <Switch
              on={!(a.profile?.boardOptOut ?? false)}
              onChange={(v) => onChange(a, { boardOptOut: !v })}
              label={`Unassigned work for ${a.name}`}
            />
          </div>
        </div>
      )}
    </li>
  );
}
