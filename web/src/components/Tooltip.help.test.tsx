import { act, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import * as ipc from "@/lib/ipc";

vi.mock("@/lib/ipc", () => ({
  openExternal: vi.fn(async () => {}),
}));

import { TooltipLayer } from "./Tooltip";
import { InfoTip } from "./ui";

const URL = "https://docs.langstroth.ai/ligus/features/guards/#hygiene";

beforeEach(() => {
  vi.useFakeTimers();
  vi.clearAllMocks();
});
afterEach(() => vi.useRealTimers());

function setup() {
  return render(
    <>
      <TooltipLayer />
      <InfoTip label="Hygiene" text="Every few hours Ligus tidies up." help="guards.hygiene" />
      <button>elsewhere</button>
    </>,
  );
}

describe('"?" explanations', () => {
  it("end with Learn more, a link to the docs section", () => {
    setup();
    fireEvent.pointerOver(screen.getByRole("button", { name: "About Hygiene" }));
    act(() => vi.advanceTimersByTime(500));
    const tip = screen.getByRole("tooltip");
    expect(tip).toHaveTextContent("Every few hours Ligus tidies up.");
    const link = screen.getByTestId("tip-learn-more");
    expect(link).toHaveTextContent("Learn more →");
    expect(link).toHaveAttribute("href", URL);
  });

  it("stay open while the pointer moves onto the tooltip, and the link opens the docs", async () => {
    setup();
    const q = screen.getByRole("button", { name: "About Hygiene" });
    fireEvent.pointerOver(q);
    act(() => vi.advanceTimersByTime(500));
    fireEvent.pointerOut(q, { relatedTarget: document.body });
    const tip = screen.getByRole("tooltip");
    fireEvent.pointerEnter(tip);
    act(() => vi.advanceTimersByTime(1000));
    expect(screen.getByRole("tooltip")).toBeInTheDocument();
    const link = screen.getByTestId("tip-learn-more");
    fireEvent.pointerDown(link);
    expect(screen.getByRole("tooltip")).toBeInTheDocument();
    fireEvent.click(link);
    await act(async () => {});
    expect(ipc.openExternal).toHaveBeenCalledWith(URL);
    expect(screen.queryByRole("tooltip")).not.toBeInTheDocument();
  });

  it("hide when the pointer leaves for somewhere else", () => {
    setup();
    const q = screen.getByRole("button", { name: "About Hygiene" });
    fireEvent.pointerOver(q);
    act(() => vi.advanceTimersByTime(500));
    fireEvent.pointerOut(q, { relatedTarget: document.body });
    act(() => vi.advanceTimersByTime(300));
    expect(screen.queryByRole("tooltip")).not.toBeInTheDocument();
  });

  it("open the docs section when the ? itself is clicked", async () => {
    setup();
    fireEvent.click(screen.getByRole("button", { name: "About Hygiene" }));
    await act(async () => {});
    expect(ipc.openExternal).toHaveBeenCalledWith(URL);
  });
});
