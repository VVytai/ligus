import { describe, it, expect } from "vitest";
import { render, screen, fireEvent } from "@testing-library/react";
import { NoteDot, WorkspaceNotesView, notesByMessage } from "./WorkspaceNotes";
import { notesForPath, type MarkRow } from "@/lib/flow";

const mark: MarkRow = {
  id: "m1",
  kind: "underConstruction",
  path: "src/parser.rs",
  lines: [10, 40],
  note: "splitting the lexer",
  agent: "a",
  by: "coder",
  sessionId: "s",
  atMs: 0,
  expiresMs: Date.now() + 30 * 60_000,
  chatTitle: "Parser",
};

describe("workspace notes", () => {
  it("lists notes in plain words and clears one", () => {
    const cleared: string[] = [];
    render(<WorkspaceNotesView marks={[mark]} adding={false} onAdding={() => {}} onAdd={() => {}} onClear={(id) => cleared.push(id)} />);
    expect(screen.getByText("Don't touch")).toBeInTheDocument();
    expect(screen.getByText(/by coder in “Parser” · 30 min left — splitting the lexer/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /^Actions for note/ }));
    fireEvent.click(screen.getByRole("menuitem", { name: "Clear" }));
    expect(cleared).toEqual(["m1"]);
  });

  it("shows nothing when there are no notes", () => {
    render(<WorkspaceNotesView marks={[]} adding={false} onAdding={() => {}} onAdd={() => {}} onClear={() => {}} />);
    expect(screen.queryByText("Workspace notes")).not.toBeInTheDocument();
  });

  it("leaves a note", () => {
    const added: string[][] = [];
    render(<WorkspaceNotesView marks={[]} adding onAdding={() => {}} onAdd={(k, p, n) => added.push([k, p, n])} onClear={() => {}} />);
    fireEvent.change(screen.getByLabelText("Note kind"), { target: { value: "lock" } });
    fireEvent.change(screen.getByLabelText("Path"), { target: { value: " docs/a.md " } });
    fireEvent.click(screen.getByText("Leave note"));
    expect(added).toEqual([["lock", "docs/a.md", ""]]);
  });

  it("matches files and folders, and shows a dot on the file", () => {
    const folder = { ...mark, id: "m2", kind: "claim" as const, path: "src/" };
    expect(notesForPath([mark, folder], "src/parser.rs").map((m) => m.id)).toEqual(["m1", "m2"]);
    expect(notesForPath([mark], "src/parser.rs.bak")).toEqual([]);
    render(<NoteDot marks={[mark]} path="src/parser.rs" />);
    expect(screen.getByRole("img", { name: "Don't touch" })).toBeInTheDocument();
  });

  it("places a chat's notes after the message they followed", () => {
    const msgs = [
      { id: "a", createdAt: new Date(1000).toISOString() },
      { id: "b", createdAt: new Date(5000).toISOString() },
    ];
    const m = notesByMessage([{ ...mark, atMs: 2000 }, { ...mark, id: "x", sessionId: "other" }], "s", msgs);
    expect(m.get("a")?.map((n) => n.id)).toEqual(["m1"]);
    expect(m.size).toBe(1);
  });
});
