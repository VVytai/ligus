import { describe, it, expect, vi, beforeEach } from "vitest";
import { act, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { AskDto } from "@/lib/ipc";

// The composer against a fake backend: send_message holds the whole turn (as
// the real command does), asks come and go, the transcript grows.
type Pending = { resolve: () => void; reject: (e: unknown) => void };
const state: {
  sends: { body: string; p: Pending }[];
  answers: { askId: string; choice: unknown }[];
  messages: { id: string; role: string; author: string; body: string }[];
  asks: AskDto[];
} = { sends: [], answers: [], messages: [], asks: [] };

function message(id: string, role: string, body: string) {
  return {
    id,
    role,
    author: role === "user" ? "Mike" : "Ligus",
    body,
    isStreaming: false,
    createdAt: new Date(0).toISOString(),
    reactions: [],
    toolCalls: [],
    toolResults: [],
  };
}

vi.mock("@tauri-apps/api/core", () => ({
  invoke: vi.fn(async (cmd: string, args: Record<string, unknown>) => {
    switch (cmd) {
      case "get_chat":
        return { id: args.sessionId, title: "Chat", runtimeId: "r1", messages: state.messages.map((m) => message(m.id, m.role, m.body)) };
      case "send_message":
        // The real command posts the message first, then runs the turn and
        // only returns when the turn ends.
        state.messages.push({ id: `m${state.messages.length + 1}`, role: "user", author: "Mike", body: args.body as string });
        return new Promise<void>((resolve, reject) => state.sends.push({ body: args.body as string, p: { resolve, reject } }));
      case "list_asks":
        return state.asks;
      case "answer_ask":
        state.answers.push({ askId: args.askId as string, choice: { optionIndex: args.optionIndex, text: args.text } });
        return null;
      case "chat_model_problem":
        return null;
      default:
        return cmd.startsWith("list_") ? [] : null;
    }
  }),
  convertFileSrc: (p: string) => p,
}));
vi.mock("@tauri-apps/api/event", () => ({ listen: vi.fn(async () => () => {}) }));

import { ChatView } from "./ChatView";

function ask(id: string, over: Partial<AskDto> = {}): AskDto {
  return {
    askId: id,
    chatId: "c1",
    turnId: null,
    agentName: "Ligus",
    kind: "question",
    v: 2,
    question: `Question ${id}?`,
    options: ["Yes", "No"],
    allowText: true,
    audience: { kind: "people", memberIds: ["me"], names: ["Mike"] },
    quorum: 1,
    eligible: true,
    effect: null,
    origin: null,
    tally: [0, 0],
    expiresAtMs: Date.now() + 600_000,
    open: true,
    live: true,
    declined: false,
    answer: null,
    answerText: null,
    answeredBy: [],
    olderAnswerUncounted: false,
    postedBy: null,
    atMs: Date.now(),
    ...over,
  };
}

function mount(sessionId = "c1") {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <ChatView sessionId={sessionId} runtimes={[]} currentRuntimeId="r1" />
    </QueryClientProvider>,
  );
  return qc;
}

const composer = () => screen.getByRole("textbox", { name: "Message the room" }) as HTMLTextAreaElement;

beforeEach(() => {
  state.sends = [];
  state.answers = [];
  state.messages = [];
  state.asks = [];
});

describe("the composer after a send", () => {
  it("stays empty through asks, a queued follow-up and a failed turn", async () => {
    const qc = mount();
    await userEvent.type(composer(), "first question{Enter}");
    await waitFor(() => expect(state.sends).toHaveLength(1));
    expect(composer().value).toBe("");

    // The agent asks twice; both are answered from their cards.
    state.asks = [ask("a1"), ask("a2")];
    await act(async () => {
      await qc.invalidateQueries({ queryKey: ["asks", "c1"] });
    });
    const yes = await screen.findAllByRole("button", { name: "Yes" });
    await userEvent.click(yes[0]);
    await userEvent.click(yes[1]);
    expect(state.answers).toHaveLength(2);
    expect(composer().value).toBe("");

    // A follow-up while the turn still runs is queued.
    await userEvent.type(composer(), "and CarPlay?{Enter}");
    expect(composer().value).toBe("");
    expect(state.sends).toHaveLength(1);

    // The turn then fails (the message was posted; its reply failed).
    state.asks = [];
    await act(async () => {
      state.sends[0].p.reject("subprocess error: claude exited with exit status 1:");
    });
    // The queued follow-up goes out, and the first message never comes back.
    await waitFor(() => expect(state.sends).toHaveLength(2));
    expect(state.sends[1].body).toBe("and CarPlay?");
    await act(async () => {
      state.sends[1].p.resolve();
    });
    expect(composer().value).toBe("");
  });

  it("keeps the draft when the message never got posted", async () => {
    mount("c2");
    await userEvent.type(composer(), "hello{Enter}");
    await waitFor(() => expect(state.sends).toHaveLength(1));
    // Posting failed: the backend never recorded it.
    state.messages = [];
    await act(async () => {
      state.sends[0].p.reject("relay unreachable");
    });
    await waitFor(() => expect(composer().value).toBe("hello"));
  });
});

describe("Reply to a question from the composer", () => {
  it("shows a chip, answers the question with the composer's words, and ✕ cancels", async () => {
    state.asks = [ask("q1", { options: ["Yes"] })];
    mount("c3");
    await userEvent.click(await screen.findByRole("button", { name: "Reply…" }));
    // No second text box: the composer is the only one, and it has focus.
    expect(screen.getAllByRole("textbox")).toHaveLength(1);
    expect(screen.getByTestId("ask-reply-chip")).toHaveTextContent("Replying to Ligus's question");
    await waitFor(() => expect(composer()).toHaveFocus());

    // ✕ cancels: the next Enter posts a message as usual.
    await userEvent.click(screen.getByRole("button", { name: "Cancel the reply" }));
    expect(screen.queryByTestId("ask-reply-chip")).toBeNull();

    await userEvent.click(screen.getByRole("button", { name: "Reply…" }));
    await userEvent.type(composer(), "use the dev database{Enter}");
    await waitFor(() => expect(state.answers).toEqual([{ askId: "q1", choice: { optionIndex: null, text: "use the dev database" } }]));
    expect(state.sends).toHaveLength(0);
    expect(composer().value).toBe("");
    expect(screen.queryByTestId("ask-reply-chip")).toBeNull();
  });
});
