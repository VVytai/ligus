import { describe, it, expect } from "vitest";
import { render, screen, fireEvent } from "@testing-library/react";
import { ReviewRulesByPathView, zoneSummary } from "./ReviewRulesByPath";

describe("review rules by path", () => {
  it("summarises bars", () => {
    expect(zoneSummary({ id: "z", pattern: "src/", kind: "core", note: "", atMs: 0 })).toBe("Stricter review · 2 approvals from an Admin or above");
    expect(zoneSummary({ id: "z", pattern: "**/*.md", kind: "lowBar", requiredApprovals: 0, note: "", atMs: 0 })).toBe("Lighter review · 1 approval");
  });

  it("adds and removes rules", () => {
    const added: unknown[] = [];
    const removed: string[] = [];
    render(
      <ReviewRulesByPathView
        zones={[{ id: "z1", pattern: "crates/core/", kind: "core", note: "crypto", atMs: 0 }]}
        onAdd={(z) => added.push(z)}
        onRemove={(id) => removed.push(id)}
        adding
        onAdding={() => {}}
      />,
    );
    fireEvent.click(screen.getByRole("button", { name: "Actions for review rule crates/core/" }));
    fireEvent.click(screen.getByRole("menuitem", { name: "Remove" }));
    expect(removed).toEqual(["z1"]);
    fireEvent.change(screen.getByLabelText("Pattern"), { target: { value: "**/*.md" } });
    fireEvent.change(screen.getByLabelText("Review rule"), { target: { value: "lowBar" } });
    fireEvent.change(screen.getByLabelText("Approvals"), { target: { value: "1" } });
    fireEvent.click(screen.getByText("Add rule"));
    expect(added).toEqual([{ pattern: "**/*.md", kind: "lowBar", requiredApprovals: 1, note: "" }]);
  });
});
