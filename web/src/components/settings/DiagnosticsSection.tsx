import { useQuery } from "@tanstack/react-query";
import { readRecentLogs, logDirPath } from "@/lib/ipc";
import { Section, Button, fieldStyle } from "@/components/ui";
import { MoreMenu } from "@/components/MoreMenu";
import { toast } from "@/components/Toast";

/// Diagnostics — the tail of the app log (internal errors/warnings/panics that
/// otherwise only reach stderr, invisible in a GUI launch). Lets a user see and
/// share what went wrong without launching from a terminal.
export function DiagnosticsSection() {
  const logs = useQuery({
    queryKey: ["recent-logs"],
    queryFn: () => readRecentLogs(800),
    refetchInterval: 4000,
  });
  const dir = useQuery({ queryKey: ["log-dir"], queryFn: logDirPath });

  const copyPath = async () => {
    if (!dir.data) return;
    try {
      await navigator.clipboard.writeText(dir.data);
      toast.success("Log folder path copied.");
    } catch {
      toast.error("Couldn't copy path.");
    }
  };

  return (
    <Section
      title="Diagnostics"
      help="settings.diagnostics" info="Recent internal log output: background errors from sync, agents, scheduling and workflows, plus panics. Set LIGUS_LOG=debug for more detail. Newest lines are at the bottom."
      action={
        <span className="flex items-center gap-1.5">
          {dir.data && (
            <MoreMenu label="More diagnostics actions" items={[{ label: "Copy log-folder path", onSelect: () => void copyPath(), title: dir.data }]} />
          )}
          <Button size="sm" onClick={() => logs.refetch()}>
            Refresh
          </Button>
        </span>
      }
    >
      <pre
        className="mt-1 max-h-[52vh] overflow-auto rounded-xl border p-3 text-[11.5px] leading-relaxed"
        style={{ ...fieldStyle, fontFamily: "var(--ligus-mono, ui-monospace, monospace)", whiteSpace: "pre-wrap" }}
      >
        {logs.isError
          ? "No log file yet."
          : logs.data?.trim()
            ? logs.data
            : "No recent log output."}
      </pre>
    </Section>
  );
}
