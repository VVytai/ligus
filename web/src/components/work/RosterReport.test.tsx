import { describe, it, expect } from "vitest";
import { render, screen, fireEvent } from "@testing-library/react";
import { RosterView } from "./RosterReport";
import type { RosterReport } from "@/lib/flow";

const report: RosterReport = {
  agents: [{ agentId: "a1", name: "newbie", runtimeId: "llama", career: "probation", why: "new", judged: 1, approved: 1, profile: null }],
  diversity: { agents: 2, runtimes: 1, providers: 1, monoculture: true, advice: "Every agent runs on the same runtime." },
};

describe("roster", () => {
  it("shows what work each agent gets, with no warning box, and pins it", () => {
    const changes: unknown[] = [];
    render(<RosterView report={report} onChange={(row, patch) => changes.push([row.name, patch])} />);
    expect(screen.queryByText(/Every agent runs on the same runtime/)).not.toBeInTheDocument();
    expect(screen.getByText(/New: low-risk work only · new · 1\/1 approved/)).toBeInTheDocument();
    fireEvent.click(screen.getByText(/New: low-risk work only · new · 1\/1 approved/));
    fireEvent.change(screen.getByLabelText("Work for newbie"), { target: { value: "proposer" } });
    fireEvent.click(screen.getByLabelText("Unassigned work for newbie"));
    expect(changes).toEqual([
      ["newbie", { career: "proposer" }],
      ["newbie", { boardOptOut: true }],
    ]);
  });
});
