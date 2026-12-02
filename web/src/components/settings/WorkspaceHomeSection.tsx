import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Button, ListRow, RowList, Section } from "@/components/ui";
import { confirmDialog } from "@/components/Dialog";
import { toast, errMsg } from "@/components/Toast";
import { homeReport, publishBeacon, type HomeReport } from "@/lib/flow";

/// Settings → Folder & Git → Workspace home: the relay and base branch an
/// Admin published as the workspace's home, so another device can tell when
/// it differs (Set up Ligus shows a row then). Publishing shares the relay
/// address and branch name, never a token or passphrase.
export function WorkspaceHomeSection() {
  const q = useQuery({ queryKey: ["flow-home"], queryFn: homeReport, retry: false });
  if (!q.data) return null;
  return (
    <WorkspaceHomeView
      report={q.data}
      onPublish={() =>
        publishBeacon("", false)
          .then(() => {
            toast.success("Published this device's setup as the workspace home.");
            return q.refetch();
          })
          .catch((e) => toast.error(`Couldn't publish: ${errMsg(e)}`))
      }
    />
  );
}

export function WorkspaceHomeView({ report: r, onPublish }: { report: HomeReport; onPublish: () => void }) {
  const [busy, setBusy] = useState(false);
  const b = r.beacon;
  const publish = async () => {
    const ok = await confirmDialog(
      `Publish this device's relay (${r.localRelayUrl || "none, local only"}) and base branch (${r.localBaseBranch || "HEAD"}) as the workspace home? Other devices compare themselves with it. Admins only.`,
      { title: "Publish as workspace home", confirmLabel: "Publish" },
    );
    if (!ok) return;
    setBusy(true);
    try {
      await onPublish();
    } finally {
      setBusy(false);
    }
  };
  return (
    <Section
      title="Workspace home"
      help="flow.home"
      info="The relay and base branch an Admin published as this workspace's home. When this device differs, Set up Ligus says so. Publishing shares the relay address and branch name, never a token or passphrase."
      action={
        <Button size="sm" disabled={busy} onClick={() => void publish()}>
          {b ? "Publish this device's setup…" : "Publish as home…"}
        </Button>
      }
    >
      {b ? (
        <RowList label="Workspace home">
          <ListRow title="Relay" meta={b.relayUrl || "none (local only)"} />
          <ListRow title="Chats start from" meta={b.baseBranch || "HEAD"} />
          <ListRow title={`Published by ${b.updatedBy}`} meta={b.note || undefined} />
        </RowList>
      ) : (
        <p className="text-xs text-ink-soft">Not published yet.</p>
      )}
      {r.mismatches.length > 0 && (
        <ul className="mt-2 space-y-1 text-xs" data-testid="home-mismatches">
          {r.mismatches.map((m) => (
            <li key={m} className="flex items-start gap-1.5">
              <span aria-hidden className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full" style={{ background: "var(--ligus-warn-ink)" }} />
              {m}
            </li>
          ))}
        </ul>
      )}
    </Section>
  );
}
