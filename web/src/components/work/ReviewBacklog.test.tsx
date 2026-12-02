import { describe, it, expect } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { ReviewBacklogView } from "./ReviewBacklog";
import type { QueueReport } from "@/lib/flow";

const report = (overLimit: boolean): QueueReport => ({
  gate: { open: 7, oldestWaitMs: 3 * 3_600_000, medianWaitMs: 0, trembleShare: 0.4, openedLastHour: 0, decidedLastHour: 0, overLimit },
  edges: [],
  alert: "internal text",
  queueLimit: 5,
  stopUpstream: "on",
  recruits: [],
});

describe("review backlog line", () => {
  it("is one line with a one-shot Ask reviewers when over the limit", async () => {
    let calls = 0;
    render(<ReviewBacklogView report={report(true)} onAsk={async () => (calls++, 2)} />);
    expect(screen.getByTestId("review-backlog")).toHaveTextContent("7 wait for review · oldest 3 h");
    expect(screen.queryByText("internal text")).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Ask reviewers" }));
    await waitFor(() => expect(screen.getByText("Reviewers asked")).toBeInTheDocument());
    expect(calls).toBe(1);
  });

  it("hides the action when the app can't ask", async () => {
    render(<ReviewBacklogView report={report(true)} onAsk={() => Promise.reject("command flow_ask_reviewers not found")} />);
    fireEvent.click(screen.getByRole("button", { name: "Ask reviewers" }));
    await waitFor(() => expect(screen.queryByRole("button", { name: "Ask reviewers" })).not.toBeInTheDocument());
  });

  it("shows nothing under the limit", () => {
    const { container } = render(<ReviewBacklogView report={report(false)} />);
    expect(container).toBeEmptyDOMElement();
  });
});
