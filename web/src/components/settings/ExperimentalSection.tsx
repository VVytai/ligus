import { useState } from "react";
import { FormDisclosure, Section, Switch } from "@/components/ui";
import { InfoField, NumberInput, Row } from "@/components/settings/shared";
import { assignmentOn, useDeviceWorkSettings } from "@/components/settings/deviceWorkSettings";
import { RoutingReportSection } from "@/components/work/RoutingReport";
import { RosterReportSection } from "@/components/work/RosterReport";

/// Settings → Experimental: automatic assignment, off by default. When it's
/// off nothing is picked and nothing is recorded. When it's on, a message
/// that names nobody may be answered by the chat's agent with the best record
/// for that kind of work (each such reply says so), and its reports and
/// tuning show here as diagnostics. This device's choice.
export function ExperimentalSection() {
  const [s, set] = useDeviceWorkSettings();
  const [tuning, setTuning] = useState(false);
  if (!s) return null;
  const on = assignmentOn(s);
  return (
    <>
      <Section title="Assignment">
        <Row
          label="Automatic assignment"
          help="experimental.assignment"
          hint="When a message names nobody, the chat's agent with the best record for that kind of work answers instead of the primary, and each such reply says it was picked automatically. An @mention always wins. Off: the primary answers and nothing is recorded. This device's choice."
        >
          <Switch on={on} onChange={(v) => set({ routeMode: v ? "live" : "off" })} label="Automatic assignment" />
        </Row>
        {on && (
          <Row
            label="Agents pick up unassigned work on their own"
            help="flow.task-board"
            hint="Failing tests and Please review notes go to a free agent without asking, one at a time, only for agents that run on this device. Off: Review lists them and you hand them over."
          >
            <Switch on={s.boardAutoPickup} onChange={(v) => set({ boardAutoPickup: v })} label="Agents pick up unassigned work" />
          </Row>
        )}
        {on && (
          <FormDisclosure label="Tuning" open={tuning} onToggle={() => setTuning((v) => !v)}>
            <div className="flex flex-col gap-3">
              <InfoField label="Forget old results after (days)" help="flow.half-life" info="How fast old results stop counting in an agent's record (half-life).">
                <NumberInput value={s.halfLifeDays} min={1} max={180} onChange={(v) => set({ halfLifeDays: v })} label="Outcome half-life" />
              </InfoField>
              <InfoField
                label="Pause after errors (minutes)"
                help="flow.cooldown"
                info="A rate limit, an exhausted plan window, a provider outage or an unreachable server pauses an agent at once; other errors after a repeat. 0 = never."
              >
                <NumberInput value={s.cooldownMinutes} min={0} max={1440} onChange={(v) => set({ cooldownMinutes: v })} label="Pause minutes" />
              </InfoField>
              <InfoField
                label="Try other agents (%)"
                help="flow.exploration"
                info="Between these bounds, some picks go to an agent other than the best known one so a weaker agent can show it improved. Higher when the best known agent is weak or slipping."
              >
                <div className="flex items-center gap-2">
                  <NumberInput
                    value={Math.round(s.epsilonMin * 100)}
                    min={0}
                    max={50}
                    onChange={(v) => set({ epsilonMin: v / 100, epsilonMax: Math.max(s.epsilonMax, v / 100) })}
                    label="Minimum share %"
                  />
                  <span className="text-xs text-ink-soft">to</span>
                  <NumberInput
                    value={Math.round(s.epsilonMax * 100)}
                    min={0}
                    max={50}
                    onChange={(v) => set({ epsilonMax: v / 100, epsilonMin: Math.min(s.epsilonMin, v / 100) })}
                    label="Maximum share %"
                  />
                </div>
              </InfoField>
            </div>
          </FormDisclosure>
        )}
      </Section>
      {on && (
        <Section title="Assignment report">
          <RoutingReportSection />
        </Section>
      )}
      {on && <RosterReportSection />}
    </>
  );
}
