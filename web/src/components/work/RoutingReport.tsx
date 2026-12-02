import { useQuery } from "@tanstack/react-query";
import { useRowMenu } from "@/components/RowMenu";
import { ErrorState, EmptyHint, InfoTip, Section, LoadingState } from "@/components/ui";
import { REASON_LABEL, clearRouteStop, minutesLeft, pct, routingReport, type RoutingReport } from "@/lib/flow";
import { toast, errMsg } from "@/components/Toast";
import { onWorkspaceSynced } from "@/lib/ipc";
import { useEffect, type ReactNode } from "react";

/// Small key/value tile for the experimental reports.
export function Stat({ label, value, hint }: { label: string; value: ReactNode; hint?: string }) {
  return (
    <div className="px-1 py-1" data-tip={hint}>
      <div className="text-[11px] font-semibold text-ink-soft">{label}</div>
      <div className="mt-0.5 text-[15px] font-semibold tabular-nums">{value}</div>
    </div>
  );
}

export const Muted = ({ children }: { children: ReactNode }) => <p className="text-xs leading-[1.5] text-ink-soft">{children}</p>;

/// The automatic-assignment report (experimental, a diagnostic): who it
/// picked for messages that named nobody, the records it picks by, and
/// agents paused after errors. Only shown while the experiment is on.
export function RoutingReportSection() {
  const report = useQuery({ queryKey: ["flow-routing"], queryFn: () => routingReport(14) });
  useEffect(() => {
    let un: (() => void) | undefined;
    void onWorkspaceSynced(() => void report.refetch()).then((u) => (un = u));
    return () => un?.();
  }, [report]);
  if (report.isError) return <ErrorState text="Couldn't load the assignment report." onRetry={() => void report.refetch()} />;
  const r = report.data;
  if (!r) return <LoadingState rows={2} label="Loading the assignment report" />;
  const clear = (route: string) =>
    clearRouteStop(route)
      .then(() => report.refetch())
      .catch((e) => toast.error(`Couldn't resume it: ${errMsg(e)}`));
  return <RoutingReportView report={r} onClearStop={clear} />;
}

export function RoutingReportView({ report: r, onClearStop }: { report: RoutingReport; onClearStop?: (route: string) => void }) {
  return (
    <div className="space-y-4">
      <div className="flex items-center gap-1.5">
        <Muted>Messages that name nobody are answered by the agent with the best record for that kind of work.</Muted>
        <InfoTip
          label="automatic assignment"
          help="flow.routing" text="Experimental. Each reply it picks says so in the chat. An @mention always wins. Like scout bees, a small share of picks goes to an agent other than the best known one, so a weaker agent can show it improved."
        />
      </div>
      <div className="grid grid-cols-2 gap-2">
        <Stat label="Picks (14 d)" value={r.decisions} />
        <Stat label="Not the primary" value={pct(r.offPrimaryShare)} hint="Share of picks that went to an agent other than the primary" />
      </div>

      {r.stops.length > 0 && (
        <Section
          title="Paused after errors"
          help="flow.cooldown" info="After a rate limit, an exhausted plan window, a provider outage or an unreachable server, an agent isn't picked for a while. Resume one from its ⋯."
        >
          <ul className="ligus-rowlist text-xs">
            {r.stops.map((st) => (
              <StopItem key={st.route} st={st} onClearStop={onClearStop} />
            ))}
          </ul>
        </Section>
      )}

      <Section
        title="Trying other agents"
        help="flow.exploration" info={`On average ${pct(r.exploration.meanEpsilon)} of picks tried another agent; more when the best known agent is weak, new or slipping.`}
      >
        <Muted>
          {pct(r.exploration.share)} of picks went to an agent other than the best known one.
          {r.exploration.exploredJudged > 0 &&
            ` ${r.exploration.exploredWins} of ${r.exploration.exploredJudged} of those succeeded` +
              (r.exploration.incumbentRate != null ? `, against ${pct(r.exploration.incumbentRate)} for the best known one.` : ".")}
        </Muted>
      </Section>

      <Section title="Results by setup">
        {r.arms.length === 0 ? (
          <EmptyHint text="No results yet." />
        ) : (
          <table className="w-full text-xs" aria-label="Results by setup">
            <thead>
              <tr className="text-left text-ink-soft">
                <th className="py-1 font-medium">Setup</th>
                <th className="font-medium">Turns</th>
                <th className="font-medium">Approved</th>
                <th className="font-medium">Rate</th>
                <th className="font-medium">Turns each</th>
                <th className="font-medium">Local</th>
              </tr>
            </thead>
            <tbody>
              {r.arms.map((a) => (
                <tr key={a.arm} className="border-t" style={{ borderColor: "var(--ligus-line)" }}>
                  <td className="py-1">{a.arm}</td>
                  <td>{a.turns}</td>
                  <td>{a.accepted}</td>
                  <td>{pct(a.acceptanceRate)}</td>
                  <td>{a.turnsPerAccepted == null ? "—" : a.turnsPerAccepted.toFixed(1)}</td>
                  <td>{pct(a.localShare)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Section>

      <Section
        title="Records"
        help="flow.scores" info="From measured results only: approvals, revisions, stage results, failed turns and test runs. Never an agent's own claims."
      >
        {r.scores.length === 0 ? (
          <EmptyHint text="No decided proposals yet." />
        ) : (
          <table className="w-full text-xs" aria-label="Records">
            <thead>
              <tr className="text-left text-ink-soft">
                <th className="py-1 font-medium">Kind of work</th>
                <th className="font-medium">Agent</th>
                <th className="font-medium">Record</th>
                <th className="font-medium">Trend</th>
                <th className="font-medium">Results</th>
              </tr>
            </thead>
            <tbody>
              {r.scores.map((s) => (
                <tr key={`${s.taskClass}:${s.agent}`} className="border-t" style={{ borderColor: "var(--ligus-line)" }}>
                  <td className="py-1">{s.taskClass}</td>
                  <td>{s.agentName}</td>
                  <td>{pct(s.score)}</td>
                  <td data-tip={`recent ${pct(s.recent)}`}>{s.recent < s.score - 0.05 ? "falling" : s.recent > s.score + 0.05 ? "rising" : "steady"}</td>
                  <td>{s.outcomes}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Section>

      <Section title="Recent picks">
        {r.recent.length === 0 ? (
          <EmptyHint text="Nothing picked yet." />
        ) : (
          <ul className="ligus-rowlist text-xs">
            {r.recent.slice(0, 20).map((d) => (
              <li key={`${d.sessionId}:${d.atMs}`} className="ligus-listrow px-1">
                <span className="font-medium">{d.taskClass}</span> · {d.mode === "live" ? "picked" : "would have picked"}{" "}
                <span className="font-medium">{d.wouldPick}</span>
                {d.wouldPick !== d.preferred && <> (best record: {d.preferred})</>}
                <span style={{ color: "var(--ligus-ink-soft)" }}> · {REASON_LABEL[d.reason]}</span>
              </li>
            ))}
          </ul>
        )}
      </Section>
    </div>
  );
}

function StopItem({
  st,
  onClearStop,
}: {
  st: { route: string; name: string; reason: string; untilMs: number };
  onClearStop?: (route: string) => void;
}) {
  const menu = useRowMenu(`Actions for paused ${st.name}`, onClearStop ? [{ label: "Resume", onSelect: () => onClearStop(st.route) }] : []);
  return (
    <li className="ligus-listrow flex items-center justify-between gap-2 px-1" {...menu.rowProps}>
      <span className="min-w-0 truncate">
        <span className="font-medium">{st.name}</span> · {st.reason.replace(/_/g, " ")} · {minutesLeft(st.untilMs)} min left
      </span>
      {menu.button}
      {menu.menu}
    </li>
  );
}
