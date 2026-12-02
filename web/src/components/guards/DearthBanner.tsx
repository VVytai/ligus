import { useQuery } from "@tanstack/react-query";
import { getDearthState, type DearthStateDto } from "@/lib/ipc";
import { IconClock, IconShield } from "@/lib/icons";
import { Badge, Banner, LinkButton } from "@/components/ui";

/// The one-line summary the banner shows. Exported for tests.
export function dearthSummary(d: DearthStateDto): string {
  const mcp = d.allowedMcpServers.length;
  const parts = [
    "new members and devices need two Admins",
    mcp === 0 ? "agents have no network tools" : `agents reach only ${mcp} allowed MCP server${mcp === 1 ? "" : "s"}`,
    "protected paths need a person's approval",
  ];
  return parts.join(" · ");
}

/// Visible while Guarded mode (`dearth` in code) is on. Polls,
/// and refreshes on sync through the shared query key. Manage jumps straight
/// to Settings → Guards.
export function DearthBanner({ onManage }: { onManage: () => void }) {
  const q = useQuery({ queryKey: ["dearth-state"], queryFn: getDearthState, refetchInterval: 30000 });
  const d = q.data;
  if (!d?.enabled) return null;
  const pending = d.pending.length;
  return (
    <Banner
      tone="info"
      testId="dearth-banner"
      icon={<IconShield size={14} />}
      title={
        <>
          Guarded mode is on
          {d.reason && <span className="ml-1.5 font-normal text-ink-soft">({d.reason})</span>}
        </>
      }
      detail={<span data-tip={dearthSummary(d)}>{dearthSummary(d)}</span>}
      actions={
        <>
          {pending > 0 && (
            <Badge tone="warn" icon={<IconClock size={11} />}>
              {pending} waiting for approval
            </Badge>
          )}
          <LinkButton onClick={onManage} title="Open Settings → Guards">
            Manage
          </LinkButton>
        </>
      }
    />
  );
}
