import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { FormDisclosure, Section, SelectField, Switch } from "@/components/ui";
import { InfoField, NumberInput, Row } from "@/components/settings/shared";
import { useDeviceWorkSettings } from "@/components/settings/deviceWorkSettings";
import { BACKLOG_HELP } from "@/components/work/ReviewBacklog";
import { toast, errMsg } from "@/components/Toast";
import { proposalArchiveDays, setProposalArchiveDays } from "@/lib/ipc";

/// The choices offered (days; 0 = off). A workspace set elsewhere (lt, an
/// older choice) to another number still shows it.
export const ARCHIVE_DAY_CHOICES = [0, 1, 3, 7, 14, 30, 90];

export function archiveDaysLabel(d: number): string {
  if (d === 0) return "Off";
  return d === 1 ? "After 1 day" : `After ${d} days`;
}

/// Settings → Review: when settled proposals (applied, rejected, replaced by
/// a revision) leave the inbox for Archived proposals. A workspace setting on
/// the config log; an Admin changes it. Nothing is deleted and no device
/// writes anything when a proposal ages out.
export function ReviewSection() {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["proposal-archive-days"], queryFn: proposalArchiveDays });
  const save = useMutation({
    mutationFn: (days: number) => setProposalArchiveDays(days),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["proposal-archive-days"] });
      void qc.invalidateQueries({ queryKey: ["proposals"] });
      void qc.invalidateQueries({ queryKey: ["archived-proposals"] });
    },
    onError: (e) => toast.error(`Couldn't save: ${errMsg(e)}`),
  });
  if (q.isError) {
    return (
      <>
      <Section title="Archiving">
        <p role="alert" className="text-sm" style={{ color: "var(--ligus-danger-ink)" }}>
          Couldn't load the setting: {errMsg(q.error)}
        </p>
      </Section>
      <ReviewBackupSection />
      </>
    );
  }
  if (!q.data) return <ReviewBackupSection />;
  const days = q.data.days ?? 0;
  const choices = ARCHIVE_DAY_CHOICES.includes(days) ? ARCHIVE_DAY_CHOICES : [...ARCHIVE_DAY_CHOICES, days].sort((a, b) => a - b);
  return (
    <>
    <Section title="Archiving">
      <InfoField
        label="Auto-archive settled proposals"
        help="review.archive" info="Applied, rejected and replaced proposals move to Archived proposals after this long, for everyone in the workspace. Nothing waiting on a decision is archived. An Admin changes it."
      >
        <SelectField
          value={String(days)}
          onChange={(v) => save.mutate(Number(v))}
          disabled={!q.data.canEdit || save.isPending}
          ariaLabel="Auto-archive settled proposals"
        >
          {choices.map((d) => (
            <option key={d} value={d}>
              {archiveDaysLabel(d)}
            </option>
          ))}
        </SelectField>
      </InfoField>
    </Section>
    <ReviewBackupSection />
    </>
  );
}

/// When reviews back up: the queue limit Review's backed-up line uses, and
/// what happens while it's full. Plus whether agents see working notes.
/// This device's choices (workers and ligus serve use the defaults).
export function ReviewBackupSection() {
  const [s, set] = useDeviceWorkSettings();
  const [more, setMore] = useState(false);
  if (!s) return null;
  return (
    <>
      <Section title="When reviews back up" help="flow.review-queue" info={`${BACKLOG_HELP} These are this device's choices.`}>
        <Row label="Queue limit" help="flow.queue-limit" hint="More changes waiting for review than this, and Review shows a line at the top.">
          <NumberInput value={s.queueLimit} min={1} max={100} onChange={(v) => set({ queueLimit: v })} label="Queue limit" />
        </Row>
        <Row
          label="Ask agents to finish open work first when the queue is full"
          help="flow.stop-upstream"
          hint="While the queue is full, agents are asked to finish or improve their open proposals before opening new ones. Nothing is posted in the chat."
        >
          <Switch
            on={s.stopUpstream !== "off"}
            onChange={(v) => set({ stopUpstream: v ? "on" : "off" })}
            label="Ask agents to finish open work first when the queue is full"
          />
        </Row>
        <FormDisclosure label="More options" open={more} onToggle={() => setMore((v) => !v)}>
          <div className="flex flex-col gap-3">
            <InfoField label="Long wait (minutes)" help="flow.long-wait" info="A change waiting longer than this counts as waiting too long.">
              <NumberInput value={s.longWaitMinutes} min={5} max={10080} onChange={(v) => set({ longWaitMinutes: v })} label="Long wait minutes" />
            </InfoField>
          </div>
        </FormDisclosure>
      </Section>
      <Section title="Working notes">
        <Row
          label="Show working notes to agents"
          help="notes.for-agents"
          hint="Agents see the active Working on, Don't touch and Please review notes before they start, and can leave their own. This device's choice."
        >
          <Switch on={s.marksInContext} onChange={(v) => set({ marksInContext: v })} label="Show working notes to agents" />
        </Row>
      </Section>
    </>
  );
}
