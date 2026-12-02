import { useEffect, useState } from "react";
import { useRowMenu } from "@/components/RowMenu";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Sheet } from "@/components/kit/Sheet";
import { Button, Section, SelectField } from "@/components/ui";
import { toast, errMsg } from "@/components/Toast";
import { MARK_LABEL, addMark, clearMark, listMarks, minutesLeft, noteLine, notesForPath, type MarkRow } from "@/lib/flow";
import { onWorkspaceSynced } from "@/lib/ipc";
import { editorStore } from "@/state/editorStore";

/// Working notes: "Working on", "Don't touch" and "Please review" notes that
/// people and agents leave on files. They show on the file (a dot in the
/// file tree and the editor tab), as a quiet line in the chat they came
/// from, and in a list under Review. Agents see the active ones in their
/// context and leave their own with a [[mark: …]] directive. Nothing is
/// enforced: a "Don't touch" note is a request, not a lock.

export const NOTES_KEY = ["flow-marks"] as const;

/// The workspace's active notes, refreshed when the workspace syncs. Empty
/// while loading or when the app can't list them.
export function useWorkspaceNotes(): MarkRow[] {
  const q = useQuery({ queryKey: NOTES_KEY, queryFn: listMarks, retry: false });
  const { refetch } = q;
  useEffect(() => {
    let un: (() => void) | undefined;
    void onWorkspaceSynced(() => void refetch()).then((u) => (un = u));
    return () => un?.();
  }, [refetch]);
  return Array.isArray(q.data) ? q.data : [];
}

/// The kind a person picks; the wire kinds stay claim / lock / review.
export type NoteKind = "claim" | "lock" | "review";

/// A small dot beside a file name when notes apply to it; its tooltip names
/// them. Neutral for Working on and Please review, amber for Don't touch.
export function NoteDot({ marks, path }: { marks: MarkRow[]; path: string }) {
  const notes = notesForPath(marks, path);
  if (notes.length === 0) return null;
  const strong = notes.some((n) => n.kind === "underConstruction");
  return (
    <span
      role="img"
      aria-label={notes.map((n) => MARK_LABEL[n.kind]).join(", ")}
      data-tip={notes.map((n) => noteLine(n)).join("\n")}
      data-testid="note-dot"
      className="inline-block h-1.5 w-1.5 shrink-0 rounded-full"
      style={{ background: strong ? "var(--ligus-warn-ink)" : "var(--ligus-accent-cool)" }}
    />
  );
}

/// A note as a quiet line in the chat it came from:
/// "Working on src/x.rs · by builder — splitting the lexer".
export function NoteChatLine({ mark }: { mark: MarkRow }) {
  return (
    <div role="note" className="ml-[53px] mr-3 truncate py-0.5 text-xs text-ink-soft" data-testid="note-chat-line" data-tip={mark.note || undefined}>
      {MARK_LABEL[mark.kind]}{" "}
      {mark.path ? (
        <button
          type="button"
          className="font-mono text-[11px] underline-offset-2 hover:text-ink hover:underline"
          onClick={() => editorStore.requestOpen(mark.path!)}
        >
          {mark.path}
        </button>
      ) : (
        mark.taskId
      )}{" "}
      · by {mark.by}
      {mark.note && ` — ${mark.note}`}
    </div>
  );
}

/// Attach each of a chat's notes to the last message posted at or before it,
/// so the line shows where the note was left.
export function notesByMessage(marks: MarkRow[], sessionId: string, messages: { id: string; createdAt: string }[]): Map<string, MarkRow[]> {
  const out = new Map<string, MarkRow[]>();
  const times = messages.map((m) => ({ id: m.id, at: Date.parse(m.createdAt) }));
  for (const mark of Array.isArray(marks) ? marks : []) {
    if (mark.sessionId !== sessionId) continue;
    let at: string | undefined;
    for (const t of times) if (Number.isFinite(t.at) && t.at <= mark.atMs) at = t.id;
    at ??= times[times.length - 1]?.id;
    if (!at) continue;
    out.set(at, [...(out.get(at) ?? []), mark]);
  }
  return out;
}

/// Workspace notes as Review lists them; nothing shows when there are none
/// (the pane's ⋯ menu offers "Leave a note…").
export function WorkspaceNotesSection({ adding, onAdding }: { adding: boolean; onAdding: (v: boolean) => void }) {
  const qc = useQueryClient();
  const marks = useWorkspaceNotes();
  const done = () => void qc.invalidateQueries({ queryKey: NOTES_KEY });
  return (
    <WorkspaceNotesView
      marks={marks}
      adding={adding}
      onAdding={onAdding}
      onAdd={(kind, path, note) =>
        addMark(kind, path, note)
          .then(done)
          .catch((e) => toast.error(`Couldn't leave the note: ${errMsg(e)}`))
      }
      onClear={(id) =>
        clearMark(id)
          .then(done)
          .catch((e) => toast.error(`Couldn't clear the note: ${errMsg(e)}`))
      }
    />
  );
}

export function WorkspaceNotesView({
  marks,
  onAdd,
  onClear,
  adding,
  onAdding,
}: {
  adding: boolean;
  onAdding: (v: boolean) => void;
  marks: MarkRow[];
  onAdd: (kind: NoteKind, path: string, note: string) => void;
  onClear: (id: string) => void;
}) {
  const [kind, setKind] = useState<NoteKind>("claim");
  const [path, setPath] = useState("");
  const [note, setNote] = useState("");
  return (
    <>
      {marks.length > 0 && (
        <Section
          title="Workspace notes"
          help="flow.marks"
          info="Notes people and agents leave on files: Working on, Don't touch and Please review. Agents read them before they start, so they don't step on each other. Working on lasts 4 h and Don't touch 1 h unless cleared. Nothing is enforced."
        >
          <ul className="ligus-rowlist text-xs" aria-label="Workspace notes">
            {marks.map((m) => (
              <NoteItem key={m.id} m={m} onClear={onClear} />
            ))}
          </ul>
        </Section>
      )}
      {adding && (
        <Sheet title="Leave a note" side="center" width={420} onClose={() => onAdding(false)}>
          <div className="space-y-2.5">
            <SelectField value={kind} onChange={(v) => setKind(v as NoteKind)} ariaLabel="Note kind">
              <option value="claim">Working on</option>
              <option value="lock">Don't touch</option>
              <option value="review">Please review</option>
            </SelectField>
            <input
              aria-label="Path"
              placeholder="src/parser.rs"
              className="w-full rounded-xl border px-3 py-2 text-sm"
              style={{ borderColor: "var(--ligus-line)", backgroundColor: "var(--ligus-mist)", color: "var(--ligus-ink)" }}
              value={path}
              onChange={(e) => setPath(e.target.value)}
            />
            <input
              aria-label="Note"
              placeholder="Note (optional)"
              className="w-full rounded-xl border px-3 py-2 text-sm"
              style={{ borderColor: "var(--ligus-line)", backgroundColor: "var(--ligus-mist)", color: "var(--ligus-ink)" }}
              value={note}
              onChange={(e) => setNote(e.target.value)}
            />
            <Button
              size="sm"
              variant="primary"
              disabled={!path.trim()}
              onClick={() => {
                onAdd(kind, path.trim(), note.trim());
                setPath("");
                setNote("");
                onAdding(false);
              }}
            >
              Leave note
            </Button>
          </div>
        </Sheet>
      )}
    </>
  );
}

/// One note: what and where on one line, who and how long on a muted line;
/// Clear is in the row's ⋯ menu.
function NoteItem({ m, onClear }: { m: MarkRow; onClear: (id: string) => void }) {
  const menu = useRowMenu(`Actions for note on ${m.path || m.taskId}`, [{ label: "Clear", onSelect: () => onClear(m.id) }]);
  return (
    <li className="ligus-listrow flex items-start justify-between gap-2 px-1" {...menu.rowProps}>
      <div className="min-w-0">
        <div className="truncate">
          <span className="font-semibold">{MARK_LABEL[m.kind]}</span> · <code>{m.path || m.taskId}</code>
          {m.lines && ` :${m.lines[0]}-${m.lines[1]}`}
        </div>
        <div className="truncate" style={{ color: "var(--ligus-ink-soft)" }} data-tip={m.note || undefined}>
          by {m.by}
          {m.chatTitle && ` in “${m.chatTitle}”`}
          {m.expiresMs != null && ` · ${minutesLeft(m.expiresMs)} min left`}
          {m.note && ` — ${m.note}`}
        </div>
      </div>
      {menu.button}
      {menu.menu}
    </li>
  );
}
