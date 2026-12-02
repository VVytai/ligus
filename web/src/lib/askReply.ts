import { useSyncExternalStore } from "react";

/// A free-text reply to an agent's question, written in the chat's main
/// composer: the question card's Reply sets it, the composer shows a small
/// "Replying to Ligus's question" chip (✕ cancels), and sending answers the
/// question instead of posting a message. One at a time.
export type AskReply = { sessionId: string; askId: string; agentName: string };

let current: AskReply | null = null;
const listeners = new Set<() => void>();

function emit() {
  for (const l of listeners) l();
}

/// Reply to a question from the composer (and focus it).
export function startAskReply(r: AskReply) {
  current = r;
  emit();
  // The composer is the chat's one text box; focus it once the chip shows.
  requestAnimationFrame(() => document.querySelector<HTMLTextAreaElement>("textarea[data-composer]")?.focus());
}

/// Stop replying (✕, the answer went out, or the question settled).
export function cancelAskReply(askId?: string) {
  if (!current || (askId && current.askId !== askId)) return;
  current = null;
  emit();
}

export function currentAskReply(): AskReply | null {
  return current;
}

/// The reply in progress for `sessionId`, if any.
export function useAskReply(sessionId: string): AskReply | null {
  const r = useSyncExternalStore(
    (cb) => {
      listeners.add(cb);
      return () => listeners.delete(cb);
    },
    () => current,
  );
  return r && r.sessionId === sessionId ? r : null;
}
