import { useEffect, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { InfoTip } from "@/components/ui";
import { toast, errMsg } from "@/components/Toast";
import { askReviewers, backlogLine, queueReport, type QueueReport } from "@/lib/flow";
import { onWorkspaceSynced } from "@/lib/ipc";

/// The "?" behind the backed-up line. The bee story lives here, not in labels.
export const BACKLOG_HELP =
  "More changes wait for review than the queue limit (Settings → Review). While it's full, agents are asked to finish or improve what's open before starting new work. Ask reviewers notifies members who could approve and haven't yet. Why this works: when foragers wait too long to unload nectar, honeybees do a tremble dance that slows collecting and recruits more receivers. Ligus does the same when reviews back up.";

/// One line at the top of Review while changes back up:
/// "7 wait for review · oldest 3 h · Ask reviewers". Nothing otherwise.
export function ReviewBacklogLine() {
  const q = useQuery({ queryKey: ["flow-queue"], queryFn: queueReport, retry: false });
  const { refetch } = q;
  useEffect(() => {
    let un: (() => void) | undefined;
    void onWorkspaceSynced(() => void refetch()).then((u) => (un = u));
    return () => un?.();
  }, [refetch]);
  if (!q.data) return null;
  return <ReviewBacklogView report={q.data} onAsk={askReviewers} />;
}

export function ReviewBacklogView({ report, onAsk }: { report: QueueReport; onAsk?: () => Promise<number> }) {
  const [asked, setAsked] = useState<"no" | "busy" | "done" | "unavailable">("no");
  const line = backlogLine(report);
  if (!line) return null;
  const ask = async () => {
    if (!onAsk) return;
    setAsked("busy");
    try {
      const n = await onAsk();
      setAsked("done");
      toast.success(n > 0 ? `Asked ${n} reviewer${n === 1 ? "" : "s"}.` : "Nobody else can approve right now, or they were asked within the hour.");
    } catch (e) {
      const m = errMsg(e);
      // An app without the command: hide the action rather than fail again.
      if (/not found|unknown command/i.test(m)) setAsked("unavailable");
      else {
        setAsked("no");
        toast.error(`Couldn't ask reviewers: ${m}`);
      }
    }
  };
  return (
    <div className="mb-3 flex flex-wrap items-center gap-x-1.5 px-1 text-xs" data-testid="review-backlog">
      <span aria-hidden className="h-1.5 w-1.5 shrink-0 rounded-full" style={{ background: "var(--ligus-warn-ink)" }} />
      <span>{line}</span>
      {onAsk && asked !== "unavailable" && (
        <>
          <span className="text-ink-soft">·</span>
          {asked === "done" ? (
            <span className="text-ink-soft">Reviewers asked</span>
          ) : (
            <button
              type="button"
              className="font-medium underline-offset-2 hover:underline disabled:opacity-60"
              style={{ color: "var(--ligus-accent-ink)" }}
              disabled={asked === "busy"}
              onClick={() => void ask()}
            >
              Ask reviewers
            </button>
          )}
        </>
      )}
      <InfoTip label="when reviews back up" help="flow.review-queue" text={BACKLOG_HELP} />
    </div>
  );
}
