import { describe, it, expect } from "vitest";
import { render, screen } from "@testing-library/react";
import { RelayMembershipLine, RelayMembershipTip, relayMembershipCopy, relayNoteApplies, LIGUS_ENFORCES } from "./RelayMembershipLine";
import type { RelayMembershipDto } from "@/lib/ipc";

const status = (over: Partial<RelayMembershipDto>): RelayMembershipDto => ({
  state: "unclaimed",
  members: [],
  identified: false,
  community: false,
  ...over,
});

describe("relay membership on the People pane", () => {
  it("is a ? by the Members title only in a team on a relay without membership checks", () => {
    expect(relayNoteApplies(status({}), true)).toBe(true);
    expect(relayNoteApplies(status({ state: "off" }), true)).toBe(true);
    // Solo: nothing to act on.
    expect(relayNoteApplies(status({}), false)).toBe(false);
    expect(relayNoteApplies(status({ state: "off" }), false)).toBe(false);
    // Claimed: the "relay enforced" tag says it. Refused: the line says it.
    expect(relayNoteApplies(status({ state: "claimed" }), true)).toBe(false);
    expect(relayNoteApplies(status({ state: "hidden" }), true)).toBe(false);
    expect(relayNoteApplies(undefined, true)).toBe(false);
  });

  it("renders the note as a ? whose text starts with the old line", () => {
    const { unmount } = render(<RelayMembershipTip status={status({ state: "off" })} team />);
    const tip = screen.getByRole("button", { name: "About relay membership" });
    expect(tip.getAttribute("data-tip")).toMatch(/^Relay doesn't check membership\. This relay has membership turned off/);
    expect(screen.queryByText("Relay doesn't check membership")).toBeNull();
    unmount();
    const { container } = render(<RelayMembershipTip status={status({ state: "off" })} team={false} />);
    expect(container.textContent).toBe("");
  });

  it("keeps a visible line only when the relay refuses this device", () => {
    const { unmount } = render(<RelayMembershipLine status={status({ state: "hidden" })} />);
    expect(screen.getByText("Relay roster: you're not on it")).toBeInTheDocument();
    unmount();
    for (const s of [status({}), status({ state: "off" }), status({ state: "claimed" })]) {
      const { container, unmount: u } = render(<RelayMembershipLine status={s} />);
      expect(container.textContent).toBe("");
      u();
    }
  });

  it("offers Claim only when this device's token names an account", () => {
    expect(relayMembershipCopy(status({ identified: true }))!.action).toBe("claim");
    expect(relayMembershipCopy(status({ community: true, identified: true }))!.action).toBe("claim");
  });

  it("offers a relay token, not Claim, on a self-hosted relay without one", () => {
    expect(relayMembershipCopy(status({}))!.action).toBe("token");
  });

  it("offers nothing on the community relay without an identified token", () => {
    const c = relayMembershipCopy(status({ community: true }))!;
    expect(c.action).toBeNull();
    expect(c.detail).toMatch(/no sign-in: only its operator/);
  });

  it("says membership is off, with no action, when the relay has none", () => {
    const c = relayMembershipCopy(status({ state: "off", identified: true }))!;
    expect(c.action).toBeNull();
    expect(c.detail).toMatch(/nothing to claim/);
  });

  it("says nothing for a claimed workspace (the Members tag says it)", () => {
    expect(relayMembershipCopy(status({ state: "claimed" }))).toBeNull();
  });

  it("is calm and accurate, with the details behind the ?", () => {
    expect(relayMembershipCopy(status({}))!.line).toBe("Relay doesn't check membership");
    for (const s of [status({}), status({ identified: true }), status({ community: true }), status({ state: "off" }), status({ state: "hidden" })]) {
      const c = relayMembershipCopy(s)!;
      expect(c.detail).toContain(LIGUS_ENFORCES);
      expect(c.detail).not.toMatch(/anyone can write/);
    }
    expect(LIGUS_ENFORCES).toMatch(/can't read it, pose as a member or change anything/);
    expect(LIGUS_ENFORCES).toMatch(/junk, which every device drops/);
  });
});
