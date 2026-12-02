import { describe, it, expect } from "vitest";
import { render, screen, fireEvent } from "@testing-library/react";
import { HandoffLine } from "./HandoffLine";
import { handoffsByMessage, qualityLine, type HandoffCard } from "@/lib/flow";

const card: HandoffCard = {
  id: "c1",
  from: "a",
  to: "b",
  fromName: "coder",
  toName: "reviewer",
  messageId: "m1",
  task: "@reviewer check the parser edge cases",
  taskClass: "review",
  branch: "ligus/chat/1",
  files: ["src/parser.rs"],
  quality: { testsPassed: true, proposalStatus: "open", turns: 2, costUsd: 0, error: false },
  via: "mention",
  parcel: { keyFiles: ["src/parser.rs"], decisions: ["kept the old API"], ruledOut: ["a regex rewrite"] },
  atMs: 0,
};

describe("hand-off lines", () => {
  it("is one quiet line: who, what kind, files, tests, and notes that open", () => {
    render(<HandoffLine card={card} />);
    expect(screen.getByTestId("handoff-line")).toHaveTextContent("→@reviewer· review· 1 file· tests passed·notes");
    expect(screen.queryByText("a regex rewrite")).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /notes/ }));
    expect(screen.getByText("a regex rewrite")).toBeInTheDocument();
  });

  it("jumps to the receiving agent's reply, or says it hasn't come yet", () => {
    render(
      <>
        <div className="tt" data-message-id="m1" data-author="coder" />
        <div className="tt" data-message-id="m2" data-author="reviewer" />
        <HandoffLine card={card} />
      </>,
    );
    const reply = document.querySelector<HTMLElement>('[data-message-id="m2"]')!;
    reply.scrollIntoView = () => {};
    window.matchMedia = ((q: string) => ({ matches: false, media: q })) as unknown as typeof window.matchMedia;
    fireEvent.click(screen.getByRole("button", { name: "@reviewer" }));
    expect(reply.classList.contains("ligus-flash")).toBe(true);
    reply.dataset.author = "someone-else";
    fireEvent.click(screen.getByRole("button", { name: "@reviewer" }));
    expect(screen.getByText("@reviewer hasn't replied yet.")).toBeInTheDocument();
  });

  it("jumps to the named reply by id, even past an earlier turn by the same agent", () => {
    render(
      <>
        <div className="tt" data-message-id="m1" data-author="coder" />
        <div className="tt" data-message-id="m2" data-author="reviewer" />
        <div className="tt" data-message-id="m3" data-author="reviewer" />
        <HandoffLine card={{ ...card, replyMessageId: "m3" }} />
      </>,
    );
    const m2 = document.querySelector<HTMLElement>('[data-message-id="m2"]')!;
    const m3 = document.querySelector<HTMLElement>('[data-message-id="m3"]')!;
    m2.scrollIntoView = () => {};
    m3.scrollIntoView = () => {};
    window.matchMedia = ((q: string) => ({ matches: false, media: q })) as unknown as typeof window.matchMedia;
    fireEvent.click(screen.getByRole("button", { name: "@reviewer" }));
    expect(m3.classList.contains("ligus-flash")).toBe(true);
    expect(m2.classList.contains("ligus-flash")).toBe(false);
    m3.dataset.messageId = "m3-not-loaded";
    fireEvent.click(screen.getByRole("button", { name: "@reviewer" }));
    expect(screen.getByText("@reviewer's reply isn't in the loaded part of this chat.")).toBeInTheDocument();
  });

  it("hides the notes toggle when there are none", () => {
    render(<HandoffLine card={{ ...card, parcel: undefined }} />);
    expect(screen.queryByRole("button", { name: /notes/ })).not.toBeInTheDocument();
  });

  it("indexes cards by message and summarises quality", () => {
    const m = handoffsByMessage([card, { ...card, id: "c2", messageId: undefined }]);
    expect(m.get("m1")?.length).toBe(1);
    expect(qualityLine({ turns: 0, costUsd: 0, error: true, testsPassed: false })).toBe("tests failing · previous turn errored");
  });
});
