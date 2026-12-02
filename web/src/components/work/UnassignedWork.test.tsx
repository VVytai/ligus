import { describe, it, expect } from "vitest";
import { render, screen, fireEvent } from "@testing-library/react";
import { UnassignedWorkView } from "./UnassignedWork";
import { unassigned, type BoardRow } from "@/lib/flow";

const row = (patch: Partial<BoardRow>): BoardRow => ({
  id: "tests:t",
  kind: "failingTests",
  title: "parser::edge fails",
  sessionId: "s",
  sinceMs: 0,
  stimulus: 2.4,
  chatTitle: "Parser",
  suggested: "a1",
  suggestedName: "reviewer",
  nearestThreshold: 1,
  ...patch,
});

describe("unassigned work", () => {
  it("keeps only failing tests and please-review notes", () => {
    const kinds = unassigned([
      row({ id: "1" }),
      row({ id: "2", kind: "unreviewedProposal" }),
      row({ id: "3", kind: "failedStage" }),
      row({ id: "4", kind: "needsReview" }),
    ]).map((r) => r.id);
    expect(kinds).toEqual(["1", "4"]);
  });

  it("hands a row to an agent from its ⋯ menu, with no internal numbers shown", () => {
    const handed: string[] = [];
    render(
      <UnassignedWorkView
        rows={[row({})]}
        agents={[{ id: "a1", name: "reviewer" }, { id: "a2", name: "coder" }]}
        onHand={(r, a) => handed.push(`${r.id}:${a.id}`)}
        now={2 * 3_600_000}
      />,
    );
    expect(screen.getByText("Failing tests")).toBeInTheDocument();
    expect(screen.getByText("· 2 h")).toBeInTheDocument();
    expect(screen.queryByText(/stimulus|needs \d/)).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /^Hand “parser::edge fails” to…/ }));
    const items = screen.getAllByRole("menuitem").map((i) => i.textContent);
    expect(items).toEqual(["Hand to @reviewer", "Hand to @coder"]);
    fireEvent.click(screen.getByRole("menuitem", { name: "Hand to @coder" }));
    expect(handed).toEqual(["tests:t:a2"]);
  });

  it("shows nothing when nothing is unassigned", () => {
    const { container } = render(<UnassignedWorkView rows={[]} agents={[]} onHand={() => {}} />);
    expect(container).toBeEmptyDOMElement();
  });
});
