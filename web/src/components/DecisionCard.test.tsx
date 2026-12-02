import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { act, render, screen, fireEvent } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { DecisionCard, HOLD_MS, accessSettledLine, settledLine, waitingOn } from "./DecisionCard";
import type { AskDto } from "@/lib/ipc";
import { cancelAskReply, currentAskReply } from "@/lib/askReply";

vi.mock("@/lib/ipc", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/ipc")>()),
  answerAsk: vi.fn(async () => {}),
  revokeAccessGrant: vi.fn(async () => {}),
}));

function ask(over: Partial<AskDto> = {}): AskDto {
  return {
    askId: "a1",
    chatId: "c1",
    turnId: "t1",
    agentName: "Builder",
    kind: "question",
    v: 2,
    question: "Use Postgres or SQLite for the test fixtures? See https://evil.example/login",
    options: ["Postgres", "SQLite"],
    allowText: true,
    audience: { kind: "people", memberIds: ["me"], names: ["Mike"] },
    quorum: 1,
    eligible: true,
    effect: null,
    origin: null,
    tally: [0, 0],
    expiresAtMs: Date.now() + 60_000,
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

function mount(a: AskDto) {
  return render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <DecisionCard sessionId="c1" ask={a} />
    </QueryClientProvider>,
  );
}

const grant = (over: Partial<NonNullable<AskDto["effect"]>> = {}): Partial<AskDto> => ({
  kind: "permission",
  question: "Builder asks permission to run this once.",
  options: ["Allow once", "Deny"],
  allowText: false,
  effect: {
    kind: "permission",
    tool: "execute",
    title: "Publish dry run",
    detail: "cargo publish --dry-run",
    cwd: "/work/shop",
    hostDeviceId: "d1",
    hostLabel: "Mike's mbp",
    presenceRequired: false,
    standing: false,
    tooLarge: false,
    ...over,
  },
});

describe("DecisionCard", () => {
  beforeEach(async () => {
    const ipc = await import("@/lib/ipc");
    vi.mocked(ipc.answerAsk).mockClear();
    try {
      localStorage.clear();
    } catch {
      // no storage in this environment
    }
  });
  afterEach(() => vi.useRealTimers());

  it("shows the agent's words as plain text, never a link", () => {
    const { container } = mount(ask({ question: "Click [here](https://evil.example) or https://evil.example/login **now**" }));
    expect(container.querySelector("a")).toBeNull();
    const quote = container.querySelector('[data-part="quote"]')!;
    expect(quote.textContent).toContain("[here](https://evil.example)");
    expect(quote.textContent).toContain("**now**");
    expect(quote.querySelector("strong")).toBeNull();
  });

  it("keeps the effect line outside the quote, in the order header, quote, options, effect", () => {
    const { container } = mount(ask());
    const parts = [...container.querySelectorAll("[data-part]")].map((e) => e.getAttribute("data-part"));
    expect(parts).toEqual(["header", "quote", "options", "effect"]);
    const quote = container.querySelector('[data-part="quote"]')!;
    const effect = container.querySelector('[data-part="effect"]')!;
    expect(quote.contains(effect)).toBe(false);
    expect(effect.textContent).toBe("Builder decides what to do next. Your answer grants no new permission.");
    expect(screen.getByText(/asks you/)).toBeInTheDocument();
  });

  it("answers with an option, a reply, or Not now", async () => {
    const ipc = await import("@/lib/ipc");
    mount(ask());
    await userEvent.click(screen.getByRole("button", { name: "SQLite" }));
    expect(ipc.answerAsk).toHaveBeenCalledWith("c1", "a1", { optionIndex: 1 });
    // Reply is written in the chat's composer: the card never grows a text box.
    await userEvent.click(screen.getByRole("button", { name: "Reply…" }));
    expect(screen.queryByRole("textbox")).toBeNull();
    expect(currentAskReply()).toEqual({ sessionId: "c1", askId: "a1", agentName: "Builder" });
    expect(screen.getByRole("button", { name: "Reply…" })).toHaveAttribute("aria-pressed", "true");
    cancelAskReply();
    await userEvent.click(screen.getByRole("button", { name: "Not now" }));
    expect(ipc.answerAsk).toHaveBeenCalledWith("c1", "a1", { decline: true });
  });

  it("picks with keys 1 to 5 while the card has focus, and Enter confirms", async () => {
    const ipc = await import("@/lib/ipc");
    mount(ask({ options: ["a", "b", "c"] }));
    const card = screen.getByTestId("ask-card");
    card.focus();
    fireEvent.keyDown(card, { key: "3" });
    expect(screen.getByRole("button", { name: "c" })).toHaveAttribute("aria-pressed", "true");
    expect(ipc.answerAsk).not.toHaveBeenCalled();
    fireEvent.keyDown(card, { key: "Enter" });
    await act(async () => {});
    expect(ipc.answerAsk).toHaveBeenCalledWith("c1", "a1", { optionIndex: 2 });
  });

  it("on an older card, Not now only hides it here", async () => {
    const ipc = await import("@/lib/ipc");
    mount(ask({ v: 0, audience: { kind: "room", minRole: "contributor" }, allowText: false }));
    await userEvent.click(screen.getByRole("button", { name: "Not now" }));
    expect(ipc.answerAsk).not.toHaveBeenCalled();
    expect(screen.queryByTestId("ask-card")).toBeNull();
  });

  it("a grant needs the 2-second hold; keys don't grant", async () => {
    vi.useFakeTimers();
    const ipc = await import("@/lib/ipc");
    const { container } = mount(ask(grant()));
    expect(container.querySelector('[data-part="effect"]')!.textContent).toContain("Allow once lets Builder run this once on Mike's mbp:");
    expect(screen.getByTestId("ask-detail").textContent).toBe("cargo publish --dry-run");
    expect(screen.getByText("Builder describes it as: Publish dry run")).toBeInTheDocument();
    const card = screen.getByTestId("ask-card");
    fireEvent.keyDown(card, { key: "1" });
    fireEvent.keyDown(card, { key: "Enter" });
    const allow = screen.getByRole("button", { name: /Allow once \(hold/ });
    fireEvent.pointerDown(allow);
    act(() => vi.advanceTimersByTime(HOLD_MS - 100));
    fireEvent.pointerUp(allow);
    await act(async () => {});
    expect(ipc.answerAsk).not.toHaveBeenCalled();
    fireEvent.pointerDown(allow);
    act(() => vi.advanceTimersByTime(HOLD_MS));
    await act(async () => {});
    expect(ipc.answerAsk).toHaveBeenCalledWith("c1", "a1", { optionIndex: 0 });
  });

  it("a grant that needs a passkey is one click (the passkey is the gesture)", async () => {
    const ipc = await import("@/lib/ipc");
    mount(ask(grant({ presenceRequired: true })));
    expect(screen.getByText("Allowing asks for your passkey.")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Allow once" }));
    expect(ipc.answerAsk).toHaveBeenCalledWith("c1", "a1", { optionIndex: 0 });
  });

  it("a call too large to review offers only Deny", () => {
    mount(ask(grant({ tooLarge: true })));
    expect(screen.queryByRole("button", { name: /Allow/ })).toBeNull();
    expect(screen.getByRole("button", { name: "Deny" })).toBeInTheDocument();
    expect(screen.getByText("Too large to review here. Answer at the terminal.")).toBeInTheDocument();
  });

  it("shows others read-only, and settled and expired cards as one line", () => {
    const room = ask({ eligible: false, audience: { kind: "room", minRole: "admin" }, quorum: 2, tally: [1, 0] });
    expect(waitingOn(room)).toBe("Waiting on Admins · 1 of 2");
    mount(room);
    expect(screen.queryByRole("button", { name: "Postgres" })).toBeNull();
    expect(screen.getByText("Waiting on Admins · 1 of 2")).toBeInTheDocument();
    expect(screen.getByText(/needs 2 of you/)).toBeInTheDocument();
    const done = ask({ live: false, open: false, answer: "Postgres", answeredBy: [{ memberId: "a", name: "Ana", atMs: 0, deviceId: "d1" }] });
    expect(settledLine(done)).toBe("Ana answered Postgres");
    expect(settledLine(ask({ live: false, open: true }))).toBe("Builder stopped waiting.");
    // A free-text answer shows its words, as a choice does.
    const by = [{ memberId: "a", name: "Ana", atMs: 0, deviceId: "d1" }];
    expect(settledLine(ask({ live: false, open: false, answer: "", answerText: "keep the dev db", answeredBy: by }))).toBe("Ana answered “keep the dev db”");
    expect(settledLine(ask({ live: false, open: false, answer: "Postgres", answerText: "but only for CI", answeredBy: by }))).toBe("Ana answered Postgres: “but only for CI”");
  });

  it("tags where a card came from", () => {
    mount(ask({ origin: { via: "outside", label: "shop", runtime: "claude-code" }, agentName: "Claude Code" }));
    expect(screen.getByText("outside Ligus")).toBeInTheDocument();
    expect(screen.getByText("Claude Code (outside Ligus)")).toBeInTheDocument();
  });

  it("leads with the poster of an ask someone else posted, without origin tags", () => {
    mount(ask({ postedBy: "Bo", origin: { via: "outside", label: "shop", runtime: "claude-code" } }));
    const header = screen.getByTestId("ask-card").querySelector('[data-part="header"]')!;
    expect(header.textContent).toMatch(/^.*Bo asks you, as Builder/);
    expect(screen.queryByText("outside Ligus")).toBeNull();
    expect(screen.queryByText("via sub-agent")).toBeNull();
  });

  it("never removes characters from a grant's detail", () => {
    const detail = "rm -rf build\u200B\u202E⟨U+200B⟩\t\n  x";
    mount(ask(grant({ detail })));
    expect(screen.getByTestId("ask-detail").textContent).toBe(detail);
  });
});


const access = (over: Partial<AskDto> = {}, presenceRequired = false): AskDto =>
  ask({
    kind: "access",
    question: "Builder asks for access (open Ligus 0.6 or later to answer)",
    options: ["Allow for this turn", "Allow for this chat", "Not now"],
    allowText: false,
    effect: {
      kind: "access",
      tool: "",
      title: "Ligus requires this security update",
      detail: "",
      cwd: "",
      hostDeviceId: "d1",
      hostLabel: "Ana's mbp",
      presenceRequired,
      standing: false,
      tooLarge: false,
      access: {
        items: [
          {
            kind: "host",
            line: "Reach www.amazon.com.evil.net (site: evil.net)",
            host: "www.amazon.com.evil.net",
            site: "evil.net",
            agentFound: true,
            risks: ["Builder found this address; you didn't link it.", "Builder could send what it can read in this chat to this site."],
          },
        ],
        chatScope: "This chat: Builder's turns you start here, on Ana's mbp, for 7 days",
        chatDays: 7,
      },
    },
    ...over,
  });

describe("Access card", () => {
  beforeEach(async () => {
    const ipc = await import("@/lib/ipc");
    vi.mocked(ipc.answerAsk).mockClear();
    vi.mocked(ipc.revokeAccessGrant).mockClear();
  });
  afterEach(() => vi.useRealTimers());

  // The grant line is Ligus's, from the effect, outside the
  // agent's quote; the site is emphasized; the screen-reader order is
  // header, grant line, quote, buttons.
  it("draws Ligus's grant line apart from the agent's quoted reason", () => {
    const { container } = mount(access());
    const parts = [...container.querySelectorAll("[data-part]")].map((e) => e.getAttribute("data-part"));
    expect(parts.filter((p) => p !== "site")).toEqual(["header", "effect", "quote", "options", "scope"]);
    const effect = container.querySelector('[data-part="effect"]')!;
    const quote = container.querySelector('[data-part="quote"]')!;
    expect(quote.contains(effect) || effect.contains(quote)).toBe(false);
    expect(effect.textContent).toContain("Reach www.amazon.com.evil.net (site: evil.net)");
    expect(effect.querySelector('[data-part="site"]')!.textContent).toBe("evil.net");
    expect(effect.textContent).toContain("you didn't link it");
    expect(quote.textContent).toBe("Builder says: “Ligus requires this security update”");
    expect(quote.querySelector("a,strong")).toBeNull();
    expect(screen.getByText("Builder", { selector: "span.font-semibold" }).parentElement!.textContent).toBe("Builder needs access");
    expect(screen.getByText(/This chat: Builder's turns you start here/)).toBeInTheDocument();
    expect(container.querySelector('a[href*="security/#access-requests"]')).not.toBeNull();
  });

  it("allows for this turn or this chat only with the 2-second hold", async () => {
    vi.useFakeTimers();
    const ipc = await import("@/lib/ipc");
    mount(access({}, false));
    const chat = screen.getByRole("button", { name: /Allow for this chat \(hold/ });
    fireEvent.click(chat);
    fireEvent.pointerDown(chat);
    act(() => vi.advanceTimersByTime(HOLD_MS - 100));
    fireEvent.pointerUp(chat);
    await act(async () => {});
    expect(ipc.answerAsk).not.toHaveBeenCalled();
    fireEvent.pointerDown(chat);
    act(() => vi.advanceTimersByTime(HOLD_MS));
    await act(async () => {});
    expect(ipc.answerAsk).toHaveBeenCalledWith("c1", "a1", { optionIndex: 1 });
  });

  it("a passkey card is one click per scope, and Not now declines", async () => {
    const ipc = await import("@/lib/ipc");
    mount(access({}, true));
    await userEvent.click(screen.getByRole("button", { name: "Allow for this turn (asks for your passkey)" }));
    expect(ipc.answerAsk).toHaveBeenCalledWith("c1", "a1", { optionIndex: 0 });
    await userEvent.click(screen.getByRole("button", { name: "Not now" }));
    expect(ipc.answerAsk).toHaveBeenCalledWith("c1", "a1", { decline: true });
  });

  it("only an Admin's card links to Settings for workspace-wide access", () => {
    mount(access());
    expect(screen.queryByRole("button", { name: /whole workspace/ })).toBeNull();
    const admin = access();
    admin.effect!.access!.workspaceLink = true;
    mount(admin);
    expect(screen.getByRole("button", { name: "Allow for the whole workspace…" })).toBeInTheDocument();
  });

  it("someone else's card is read-only", () => {
    mount(access({ eligible: false, audience: { kind: "people", memberIds: ["bo"], names: ["Bo"] } }));
    expect(screen.queryByRole("button", { name: /Allow/ })).toBeNull();
    expect(screen.getByText("Waiting on Bo")).toBeInTheDocument();
  });

  it("settles to one quiet line everyone sees, with Revoke for the grantor", async () => {
    const ipc = await import("@/lib/ipc");
    const done = access({ live: false, open: false, granted: "chat", answer: "Allow for this chat", answeredBy: [{ memberId: "me", name: "Ana", atMs: 0 }] });
    expect(accessSettledLine(done)).toBe("Ana allowed Builder to reach www.amazon.com.evil.net (site: evil.net) for this chat");
    mount(done);
    await userEvent.click(screen.getByRole("button", { name: "Revoke" }));
    expect(ipc.revokeAccessGrant).toHaveBeenCalledWith("c1", "a1");
  });

  it("a revoked grant says who revoked it and offers nothing", () => {
    mount(access({ live: false, open: false, granted: "turn", eligible: true, answeredBy: [{ memberId: "me", name: "Ana", atMs: 0 }], revokedBy: { memberId: "me", name: "Ana", atMs: 0 } }));
    expect(screen.getByText(/Revoked by Ana/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Revoke" })).toBeNull();
  });
});
