import { useEffect } from "react";
import { useQuery } from "@tanstack/react-query";
import { Section } from "@/components/ui";
import { useRowMenu, type RowAction } from "@/components/RowMenu";
import { openChat } from "@/lib/nav";
import { editorStore } from "@/state/editorStore";
import { toast, errMsg } from "@/components/Toast";
import { BOARD_KIND_LABEL, duration, listBoard, pickupItem, unassigned, type BoardRow } from "@/lib/flow";
import { listAgents, onWorkspaceSynced } from "@/lib/ipc";

/// Unassigned work, as Review lists it: failing tests and "Please review"
/// notes nobody was asked to handle. Proposals waiting for review are already
/// in Review and failed workflow stages in Workflows, so they aren't repeated.
/// Each row's ⋯ hands it to an agent (the suggested one first). Hidden when
/// nothing is unassigned.
export function UnassignedWorkSection({ sessionId }: { sessionId: string }) {
  const q = useQuery({ queryKey: ["flow-board"], queryFn: listBoard, retry: false });
  const agents = useQuery({ queryKey: ["agents", sessionId], queryFn: () => listAgents(sessionId), enabled: Boolean(sessionId) });
  const { refetch } = q;
  useEffect(() => {
    let un: (() => void) | undefined;
    void onWorkspaceSynced(() => void refetch()).then((u) => (un = u));
    return () => un?.();
  }, [refetch]);
  const rows = unassigned(q.data ?? []);
  return (
    <UnassignedWorkView
      rows={rows}
      agents={(agents.data ?? []).map((a) => ({ id: a.id, name: a.name }))}
      onHand={(row, agent) =>
        pickupItem(row.id, agent.id)
          .then(() => {
            toast.success(`Handed to @${agent.name}`);
            return refetch();
          })
          .catch((e) => toast.error(`Couldn't hand it over: ${errMsg(e)}`))
      }
    />
  );
}

type AgentRef = { id: string; name: string };

export function UnassignedWorkView({
  rows,
  agents,
  onHand,
  now = Date.now(),
}: {
  rows: BoardRow[];
  agents: AgentRef[];
  onHand: (row: BoardRow, agent: AgentRef) => void;
  now?: number;
}) {
  if (rows.length === 0) return null;
  return (
    <Section
      title="Unassigned work"
      help="flow.task-board"
      info="Failing tests and Please review notes that nobody was asked to handle. Use ⋯ to hand one to an agent: it's posted in the chat, addressed to that agent."
    >
      <ul className="ligus-rowlist text-xs" aria-label="Unassigned work">
        {rows.map((r) => (
          <Item key={r.id} r={r} agents={agents} onHand={onHand} now={now} />
        ))}
      </ul>
    </Section>
  );
}

function Item({ r, agents, onHand, now }: { r: BoardRow; agents: AgentRef[]; onHand: (row: BoardRow, agent: AgentRef) => void; now: number }) {
  // The suggested agent first, then the rest of the chat's agents.
  const suggested = r.suggested ? [{ id: r.suggested, name: r.suggestedName ?? r.suggested }] : [];
  const choices = [...suggested, ...agents.filter((a) => a.id !== r.suggested)];
  const actions: RowAction[] = r.claimedBy ? [] : choices.map((a) => ({ label: `Hand to @${a.name}`, onSelect: () => onHand(r, a) }));
  const menu = useRowMenu(`Hand “${r.title}” to…`, actions);
  return (
    <li className="ligus-listrow flex items-start justify-between gap-2 px-1" {...menu.rowProps}>
      <div className="min-w-0">
        <div className="truncate text-[13px] font-medium" data-tip={r.title}>
          {r.title}
        </div>
        <div className="mt-0.5 flex min-w-0 items-center gap-x-1.5 text-ink-soft">
          <span className="shrink-0">{BOARD_KIND_LABEL[r.kind]}</span>
          <span className="shrink-0">· {duration(Math.max(0, now - r.sinceMs))}</span>
          {r.claimedBy && <span className="shrink-0">· {r.claimedBy} has it</span>}
          {r.chatTitle && (
            <button
              type="button"
              className="min-w-0 truncate underline-offset-2 hover:text-ink hover:underline"
              data-tip={`Open “${r.chatTitle}”`}
              onClick={() => openChat(r.sessionId)}
            >
              · in “{r.chatTitle}”
            </button>
          )}
          {r.files?.[0] && (
            <button
              type="button"
              className="min-w-0 truncate font-mono text-[11px] underline-offset-2 hover:text-ink hover:underline"
              data-tip={`Open ${r.files[0]} in the editor`}
              onClick={() => editorStore.requestOpen(r.files![0])}
            >
              · {r.files[0]}
            </button>
          )}
        </div>
      </div>
      {menu.button}
      {menu.menu}
    </li>
  );
}
