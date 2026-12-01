import { describe, it, expect, vi, beforeEach } from "vitest";
import { act, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { LinkThisDevice } from "./LinkThisDevice";
import * as ipc from "@/lib/ipc";
import type { LinkFlowDto } from "@/lib/ipc";

const flow = (phase: string, more: Partial<LinkFlowDto> = {}): LinkFlowDto => ({
  phase,
  request: null,
  fingerprint: null,
  label: null,
  code: null,
  codeSpelled: null,
  claimedName: null,
  claimedFingerprint: null,
  personName: null,
  workspaceName: null,
  workspaceId: null,
  approverFingerprint: null,
  notice: null,
  error: null,
  canRetry: false,
  ...more,
});

// The backend pushes the flow's changes as events; tests push them by hand.
let push: (v: LinkFlowDto) => void = () => {};

vi.mock("@/lib/ipc", () => ({
  linkRequestStatus: vi.fn(async () => flow("idle")),
  onLinkFlowChanged: vi.fn(async (cb: (v: LinkFlowDto) => void) => {
    push = cb;
    return () => {};
  }),
  linkRequestStart: vi.fn(async () => flow("waiting", { request: "liguslink1:REQ" })),
  linkRequestCodesMatch: vi.fn(async (m: boolean) => flow(m ? "approving" : "failed", { code: "K7Q4M9X2" })),
  linkRequestLinkAs: vi.fn(async () => flow("linking")),
  linkRequestCancel: vi.fn(async () => flow("idle")),
  linkRequestPaste: vi.fn(async () => flow("paste", { request: "liguslink1:REQ", fingerprint: "ABCD-EFGH-JKMN-PQRS-TVWX" })),
  linkRequestOpenGrant: vi.fn(async () =>
    flow("confirmApprover", { personName: "Ana", workspaceName: "Acme", approverFingerprint: "1234-5678-9ABC-DEFG-HJKM" }),
  ),
  linkRequestRedeem: vi.fn(async () => flow("linked", { personName: "Ana", workspaceId: "w1" })),
  linkRequestRetry: vi.fn(async (id: string) =>
    flow("linked", {
      personName: "Ana",
      workspaces: [
        { workspaceId: "w1", name: "Acme", state: "linked", error: null, canRetry: false },
        { workspaceId: id, name: "Delta", state: "linked", error: null, canRetry: false },
      ],
    }),
  ),
}));

const ADDRESS = "ligusaddr1:abc";
const click = (name: string | RegExp) => userEvent.click(screen.getByRole("button", { name }));
const emit = (v: LinkFlowDto) => act(() => push(v));

beforeEach(() => {
  vi.clearAllMocks();
  push = () => {};
});

async function pasteAddress() {
  await userEvent.type(screen.getByLabelText("The code or approval address from your other device"), ADDRESS);
  await click("Continue");
}

describe("LinkThisDevice", () => {
  it("sends the name typed for this computer with the request", async () => {
    render(<LinkThisDevice onBack={vi.fn()} />);
    await userEvent.type(screen.getByTestId("link-device-name"), "Work laptop");
    await pasteAddress();
    expect(ipc.linkRequestStart).toHaveBeenLastCalledWith(ADDRESS, undefined, "Work laptop");
  });

  it("links by matching codes: no name, then the code, then who it links as", async () => {
    const onLinked = vi.fn();
    render(<LinkThisDevice onBack={vi.fn()} onLinked={onLinked} />);
    // Never your name: only this computer's, optional.
    expect(screen.queryByPlaceholderText(/your name/i)).toBeNull();
    expect(screen.getByTestId("link-device-name")).toHaveValue("");
    await pasteAddress();
    expect(ipc.linkRequestStart).toHaveBeenCalledWith(ADDRESS);
    await screen.findByTestId("link-waiting");

    // The other device opened it: both screens show the same code.
    emit(flow("code", { code: "K7Q4M9X2", claimedName: "Ana" }));
    expect(await screen.findByText("Does your other device show this code?")).toBeTruthy();
    expect(screen.getByTestId("match-code")).toHaveTextContent("K7Q4M9X2");
    expect(screen.getByTestId("match-code").getAttribute("aria-label")).toBe("Code: K, 7, Q, 4. M, 9, X, 2.");
    expect(screen.getByText(/Says it's Ana's device/)).toBeTruthy();
    await click("Codes match");
    expect(ipc.linkRequestCodesMatch).toHaveBeenCalledWith(true);
    await screen.findByTestId("link-approving");

    // Approved and verified on the log: this computer says who it links as.
    emit(flow("confirmPerson", { personName: "Ana", workspaceName: "Acme" }));
    expect(await screen.findByText(/Link this computer as/)).toHaveTextContent("Link this computer as Ana?");
    await click("Link");
    expect(ipc.linkRequestLinkAs).toHaveBeenCalledWith(true);
    emit(flow("linked", { personName: "Ana", workspaceId: "w1" }));
    expect(await screen.findByTestId("link-linked")).toHaveTextContent("one of Ana's devices");
    await click("Continue");
    await waitFor(() => expect(onLinked).toHaveBeenCalledWith(expect.objectContaining({ phase: "linked", workspaceId: "w1" })));
  });

  it("says when the codes don't match and offers to start again", async () => {
    render(<LinkThisDevice onBack={vi.fn()} />);
    await pasteAddress();
    emit(flow("code", { code: "K7Q4M9X2" }));
    await click(/They don.t match/);
    expect(ipc.linkRequestCodesMatch).toHaveBeenCalledWith(false);
    emit(flow("failed", { error: "The codes don't match, so nothing was granted.", canRetry: true }));
    expect(await screen.findByTestId("link-error")).toHaveTextContent("nothing was granted");
  });

  it("shows an error plainly and Try again posts again to the same address", async () => {
    render(<LinkThisDevice onBack={vi.fn()} />);
    (ipc.linkRequestStart as ReturnType<typeof vi.fn>).mockResolvedValueOnce(
      flow("failed", { error: "Couldn't reach the relay (timed out). Check the network, then try again.", canRetry: true }),
    );
    await pasteAddress();
    expect(await screen.findByTestId("link-error")).toHaveTextContent("Couldn't reach the relay");
    await click("Try again");
    await waitFor(() => expect(ipc.linkRequestStart).toHaveBeenCalledTimes(2));
    expect(ipc.linkRequestStart).toHaveBeenLastCalledWith(ADDRESS);
    await screen.findByTestId("link-waiting");
  });

  it("a final error offers no Try again", async () => {
    render(<LinkThisDevice onBack={vi.fn()} />);
    (ipc.linkRequestStart as ReturnType<typeof vi.fn>).mockResolvedValueOnce(
      flow("failed", { error: "This computer already uses Ligus as its own member (1 workspace).", canRetry: false }),
    );
    await pasteAddress();
    await screen.findByTestId("link-error");
    expect(screen.queryByRole("button", { name: "Try again" })).toBeNull();
    expect(screen.getByRole("button", { name: "Start over" })).toBeTruthy();
  });

  it("falls back to request codes when the relay has no mailbox", async () => {
    const onLinked = vi.fn();
    render(<LinkThisDevice onBack={vi.fn()} onLinked={onLinked} />);
    (ipc.linkRequestStart as ReturnType<typeof vi.fn>).mockResolvedValueOnce(
      flow("noMailbox", { error: "Your relay can't pass requests between devices. Use a request code instead." }),
    );
    await pasteAddress();
    expect(await screen.findByTestId("link-error")).toHaveTextContent("Use a request code instead");
    await click("Use a request code");
    expect(await screen.findByTestId("link-request-code")).toHaveTextContent("liguslink1:REQ");
    await userEvent.type(screen.getByLabelText("The code from your other device"), "ligusgrant1:GRANT");
    await click("Continue");
    expect(ipc.linkRequestOpenGrant).toHaveBeenCalledWith("ligusgrant1:GRANT");
    expect(await screen.findByText(/Approved by/)).toHaveTextContent("Approved by Ana's device for Acme.");
    await click("Yes, link");
    expect(ipc.linkRequestRedeem).toHaveBeenCalledOnce();
    await screen.findByTestId("link-linked");
    await click("Continue");
    await waitFor(() => expect(onLinked).toHaveBeenCalled());
  });

  it("picks up a request still open, but never shows a finished one again", async () => {
    (ipc.linkRequestStatus as ReturnType<typeof vi.fn>).mockResolvedValueOnce(flow("linked", { personName: "Ana" }));
    const { unmount } = render(<LinkThisDevice onBack={vi.fn()} />);
    await waitFor(() => expect(ipc.linkRequestStatus).toHaveBeenCalled());
    expect(screen.queryByTestId("link-linked")).toBeNull();
    expect(screen.getByLabelText("The code or approval address from your other device")).toBeTruthy();
    unmount();
    (ipc.linkRequestStatus as ReturnType<typeof vi.fn>).mockResolvedValueOnce(flow("code", { code: "K7Q4M9X2" }));
    render(<LinkThisDevice onBack={vi.fn()} />);
    expect(await screen.findByTestId("match-code")).toHaveTextContent("K7Q4M9X2");
  });

  it("links with the short code the other device shows, on the community relay or another", async () => {
    render(<LinkThisDevice onBack={vi.fn()} />);
    const field = screen.getByLabelText("The code or approval address from your other device");
    await userEvent.type(field, "k7q 4mx");
    expect(screen.getByTestId("link-relay")).toHaveTextContent("On relay.langstroth.ai.");
    await click("Continue");
    expect(ipc.linkRequestStart).toHaveBeenLastCalledWith("k7q 4mx");
    await screen.findByTestId("link-waiting");
    await click("Cancel");

    // A self-hosted relay: named once, then the code.
    await userEvent.clear(screen.getByLabelText("The code or approval address from your other device"));
    await userEvent.type(screen.getByLabelText("The code or approval address from your other device"), "K7Q-4MX");
    await click("Another relay");
    await userEvent.type(screen.getByLabelText("Your other device's relay"), "https://relay.example.org");
    await click("Continue");
    expect(ipc.linkRequestStart).toHaveBeenLastCalledWith("K7Q-4MX", "https://relay.example.org");
  });

  it("an approval address shows no relay line", async () => {
    render(<LinkThisDevice onBack={vi.fn()} />);
    await userEvent.type(screen.getByLabelText("The code or approval address from your other device"), ADDRESS);
    expect(screen.queryByTestId("link-relay")).toBeNull();
  });

  it("a request code is there from the start, behind one quiet link", async () => {
    render(<LinkThisDevice onBack={vi.fn()} />);
    await click("Use a request code instead");
    expect(ipc.linkRequestPaste).toHaveBeenCalledOnce();
    await screen.findByTestId("link-request-code");
    expect(ipc.linkRequestStart).not.toHaveBeenCalled();
  });

  it("Back while a request is open ends it", async () => {
    const onBack = vi.fn();
    render(<LinkThisDevice onBack={onBack} />);
    await pasteAddress();
    await screen.findByTestId("link-waiting");
    await click("Back");
    expect(ipc.linkRequestCancel).toHaveBeenCalled();
    expect(onBack).toHaveBeenCalled();
  });

  it("shows a refused answer instead of failing silently", async () => {
    render(<LinkThisDevice onBack={vi.fn()} />);
    (ipc.linkRequestPaste as ReturnType<typeof vi.fn>).mockResolvedValueOnce(flow("paste", { request: "liguslink1:REQ" }));
    await click("Use a request code instead");
    (ipc.linkRequestOpenGrant as ReturnType<typeof vi.fn>).mockRejectedValueOnce("That code was made for another computer's request.");
    await userEvent.type(screen.getByLabelText("The code from your other device"), "ligusgrant1:OTHER");
    await click("Continue");
    expect(await screen.findByRole("alert")).toHaveTextContent("another computer's request");
  });
});

describe("LinkThisDevice, several workspaces", () => {
  const ws = (workspaceId: string, name: string, state: string, error: string | null = null, canRetry = false) => ({
    workspaceId,
    name,
    state,
    error,
    canRetry,
  });

  it("says how many come, asks once, and shows each one's result with Try again", async () => {
    render(<LinkThisDevice onBack={vi.fn()} />);
    await pasteAddress();
    emit(flow("approving", { code: "K7Q4M9X2", workspaces: [ws("w2", "Beta", "waiting"), ws("w3", "Gamma", "waiting")] }));
    expect((await screen.findByTestId("link-approving")).textContent).toContain("once for each of the 3 workspaces");

    emit(flow("checking", { workspaces: [ws("w1", "Acme", "ready"), ws("w2", "Beta", "checking"), ws("w3", "Gamma", "checking")] }));
    expect((await screen.findByTestId("link-checking")).textContent).toBe("Linking 3 workspaces…");
    expect(screen.getByTestId("link-workspaces").textContent).toContain("Beta");

    emit(
      flow("confirmPerson", {
        personName: "Ana",
        workspaces: [ws("w1", "Acme", "ready"), ws("w2", "Beta", "ready"), ws("w3", "Gamma", "notIncluded", "Link it later.")],
      }),
    );
    expect(await screen.findByText(/in 2 workspaces\?/)).toBeTruthy();
    expect(screen.getByText("Link it later.")).toBeTruthy();
    await click("Link");
    expect(ipc.linkRequestLinkAs).toHaveBeenCalledTimes(1);

    emit(
      flow("linked", {
        personName: "Ana",
        workspaces: [ws("w1", "Acme", "linked"), ws("w4", "Delta", "failed", "Not on its log yet.", true)],
      }),
    );
    expect((await screen.findByTestId("link-linked")).textContent).toContain("in 1 of 2 workspaces");
    await click("Try again");
    expect(ipc.linkRequestRetry).toHaveBeenCalledWith("w4");
    await waitFor(() => expect(screen.getByTestId("link-linked").textContent).toContain("in both workspaces"));
  });

  it("shows no list for one workspace (an older approving device)", async () => {
    render(<LinkThisDevice onBack={vi.fn()} />);
    await pasteAddress();
    emit(flow("linked", { personName: "Ana", workspaces: [] }));
    expect((await screen.findByTestId("link-linked")).textContent).toBe("This computer is now one of Ana's devices.");
    expect(screen.queryByTestId("link-workspaces")).toBeNull();
  });
});

