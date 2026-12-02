import { describe, it, expect } from "vitest";
import { render, screen } from "@testing-library/react";
import { WorkspaceHomeView } from "./WorkspaceHomeSection";
import type { HomeReport } from "@/lib/flow";

const report: HomeReport = {
  beacon: { relayUrl: "https://relay.example.org", baseBranch: "main", coordinatorHostId: "h", note: "", updatedBy: "Mike", atMs: 0 },
  localRelayUrl: "https://other.example.org",
  localBaseBranch: "main",
  localHostId: "h2",
  coordinatorLabel: "",
  coordinatorOnline: null,
  mismatches: ["This device syncs through a different relay than home"],
};

describe("workspace home", () => {
  it("shows the published home and where this device differs, with no coordinator", () => {
    render(<WorkspaceHomeView report={report} onPublish={() => {}} />);
    expect(screen.getByText("https://relay.example.org")).toBeInTheDocument();
    expect(screen.getByTestId("home-mismatches")).toHaveTextContent("different relay than home");
    expect(screen.queryByText(/coordinat/i)).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Publish this device's setup…" })).toBeInTheDocument();
  });
});
