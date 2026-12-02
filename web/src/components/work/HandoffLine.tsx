import { useState } from "react";
import type { HandoffCard } from "@/lib/flow";
import { IconChevronRight } from "@/lib/icons";

/// Jump to the receiving agent's reply to the hand-off and flash it: by id
/// when the card names the reply (it does once the receiver answered), else
/// the receiver's first turn after the hand-off message. Returns false when
/// that turn isn't in the transcript yet.
export function revealHandoffReply(card: HandoffCard): boolean {
  let target: HTMLElement | undefined;
  if (card.replyMessageId) {
    target = document.querySelector<HTMLElement>(`.tt[data-message-id="${CSS.escape(card.replyMessageId)}"]`) ?? undefined;
  } else {
    const turns = Array.from(document.querySelectorAll<HTMLElement>(".tt[data-message-id]"));
    const from = card.messageId ? turns.findIndex((t) => t.dataset.messageId === card.messageId) : -1;
    target = turns.slice(from + 1).find((t) => t.dataset.author === card.toName);
  }
  if (!target) return false;
  const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  target.scrollIntoView({ block: "center", behavior: reduce ? "auto" : "smooth" });
  target.classList.remove("ligus-flash");
  void target.offsetWidth;
  target.classList.add("ligus-flash");
  target.setAttribute("tabindex", "-1");
  target.focus({ preventScroll: true });
  return true;
}

/// The facts after the receiver on a hand-off line: what kind of work, how
/// many files, and whether the tests passed.
export function handoffFacts(card: HandoffCard): string[] {
  const n = card.files?.length ?? 0;
  const out: string[] = [];
  if (card.taskClass) out.push(card.taskClass);
  if (n) out.push(`${n} file${n === 1 ? "" : "s"}`);
  if (card.quality.testsPassed === true) out.push("tests passed");
  if (card.quality.testsPassed === false) out.push("tests failing");
  return out;
}

/// A hand-off, as one quiet line under the message that passed work on:
/// "→ @b · test · 2 files · tests passed · notes ▸". The receiver's name
/// jumps to its reply; the notes the sender left open under the line.
/// Sits on the turn's text column (avatar 30 + gap 11 + row padding 12).
export function HandoffLine({ card }: { card: HandoffCard }) {
  const [open, setOpen] = useState(false);
  const [missing, setMissing] = useState(false);
  const parcel = card.parcel;
  const hasNotes = Boolean(
    parcel && ((parcel.keyFiles?.length ?? 0) + (parcel.decisions?.length ?? 0) + (parcel.ruledOut?.length ?? 0) > 0 || parcel.notes),
  );
  return (
    <div role="note" className="ml-[53px] mr-3 py-0.5 text-xs text-ink-soft" data-testid="handoff-line">
      <div className="flex min-w-0 flex-wrap items-center gap-x-1.5" data-tip={card.task || undefined}>
        <span aria-label={`Handed to @${card.toName}`}>→</span>
        <button
          type="button"
          className="font-medium text-ink underline-offset-2 hover:underline"
          onClick={() => setMissing(!revealHandoffReply(card))}
          data-tip={`Go to @${card.toName}'s reply`}
        >
          @{card.toName}
        </button>
        {handoffFacts(card).map((f) => (
          <span key={f}>· {f}</span>
        ))}
        {hasNotes && (
          <>
            <span>·</span>
            <button
              type="button"
              className="inline-flex items-center gap-0.5 hover:text-ink"
              onClick={() => setOpen((v) => !v)}
              aria-expanded={open}
            >
              notes
              <span aria-hidden className="inline-flex transition-transform" style={{ transform: open ? "rotate(90deg)" : undefined }}>
                <IconChevronRight size={11} />
              </span>
            </button>
          </>
        )}
      </div>
      {missing && (
        <div>{card.replyMessageId ? `@${card.toName}'s reply isn't in the loaded part of this chat.` : `@${card.toName} hasn't replied yet.`}</div>
      )}
      {open && parcel && (
        <div className="mt-1 max-w-[560px] space-y-1.5 border-l pl-3 text-ink" style={{ borderColor: "var(--ligus-line)" }}>
          {card.task && <div className="leading-[1.45]">{card.task}</div>}
          <NoteList title="Key files" items={parcel.keyFiles} mono />
          <NoteList title="Decisions" items={parcel.decisions} />
          <NoteList title="Ruled out" items={parcel.ruledOut} />
          {parcel.notes && <div className="leading-[1.45]">{parcel.notes}</div>}
        </div>
      )}
    </div>
  );
}

function NoteList({ title, items, mono = false }: { title: string; items?: string[]; mono?: boolean }) {
  if (!items?.length) return null;
  return (
    <div>
      <div className="text-[11px] font-semibold text-ink-soft">{title}</div>
      <ul className="ml-4 list-disc">
        {items.map((i) => (
          <li key={i} className={mono ? "font-mono text-[11px]" : undefined}>
            {i}
          </li>
        ))}
      </ul>
    </div>
  );
}
