import { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { listen } from "@tauri-apps/api/event";
import type { SandboxSwitchDto } from "@/bindings/SandboxSwitchDto";
import { getSandboxSwitch, setSandboxSwitch, setUnsandboxedTurnsRule } from "@/lib/ipc";
import { Button, InfoTip, Modal, Switch } from "@/components/ui";
import { StatusBarItem } from "@/components/kit";
import { IconAlertTriangle, IconX } from "@/lib/icons";
import { errMsg, toast } from "@/components/Toast";

export const SANDBOX_SWITCH_KEY = ["sandbox-switch"] as const;

/// This device's "Run my agents without the sandbox" switch, refreshed when
/// it changes here or a minute passes (a box's `ligus sandbox` can't change
/// a desktop's switch, but a reminder comes due).
export function useSandboxSwitch() {
  const qc = useQueryClient();
  useEffect(() => {
    let stop: (() => void) | undefined;
    void listen("sandbox://changed", () => void qc.invalidateQueries({ queryKey: SANDBOX_SWITCH_KEY }))
      .then((u) => (stop = u))
      .catch(() => {});
    return () => stop?.();
  }, [qc]);
  return useQuery({ queryKey: SANDBOX_SWITCH_KEY, queryFn: getSandboxSwitch, refetchInterval: 60_000, retry: false });
}

/// One line saying what the switch is doing now.
export function switchLine(s: SandboxSwitchDto): string {
  if (!s.unsandboxed) return "Off: your agents run in the sandbox.";
  const how = s.keep ? `Kept off since ${new Date(s.setAt).toLocaleDateString()}` : "On until you quit Ligus";
  const guard = s.guard === "data-dir-guard" ? "Ligus's own data stays guarded" : "no protection at all on this device";
  const where = s.sharedWorkspaces ? "your own turns, also in shared workspaces" : "your own turns in workspaces where you're the only member";
  return `${how}: ${where}; ${guard}.`;
}

/// How this device confirms it's you, for the button.
function confirmWords(s: SandboxSwitchDto): string {
  return s.presence === "touch-id" ? "Touch ID or your password" : "your passkey";
}

/// The sheet: the warning, how long, where, and (for the Owner) this
/// workspace's rule. Turning it off asks the device's own person to confirm.
export function UnsandboxedSheet({ s, onClose }: { s: SandboxSwitchDto; onClose: () => void }) {
  const qc = useQueryClient();
  const [keep, setKeep] = useState(false);
  const [keepConfirmed, setKeepConfirmed] = useState(false);
  const [shared, setShared] = useState(false);
  const refresh = (next: SandboxSwitchDto) => qc.setQueryData(SANDBOX_SWITCH_KEY, next);
  const off = useMutation({
    mutationFn: () => setSandboxSwitch({ unsandboxed: true, keep, confirmKeep: keepConfirmed, sharedWorkspaces: shared }),
    onSuccess: (next) => {
      refresh(next);
      toast.success("Your agents now run without the sandbox on this device.");
      onClose();
    },
    onError: (e) => toast.error(errMsg(e)),
  });
  const on = useMutation({
    mutationFn: () => setSandboxSwitch({ unsandboxed: false }),
    onSuccess: (next) => {
      refresh(next);
      toast.success("The sandbox is on.");
      onClose();
    },
    onError: (e) => toast.error(errMsg(e)),
  });
  const rule = useMutation({
    mutationFn: (forbidden: boolean) => setUnsandboxedTurnsRule(forbidden),
    onSuccess: refresh,
    onError: (e) => toast.error(`Couldn't change the workspace rule: ${errMsg(e)}`),
  });
  const blocked = s.limit !== "";
  const ready = !blocked && (!keep || keepConfirmed) && !off.isPending;
  return (
    <Modal
      onClose={onClose}
      labelledBy="unsandboxed-title"
      panelClassName="w-[560px] max-w-full rounded-2xl border p-5"
      panelStyle={{ borderColor: "var(--ligus-line)", background: "var(--ligus-panel)", color: "var(--ligus-ink)" }}
    >
      <div className="flex items-start justify-between gap-3">
        <h2 id="unsandboxed-title" className="text-base font-semibold">
          Run my agents without the sandbox on this device
        </h2>
        <button onClick={onClose} aria-label="Close" className="text-ink-soft hover:text-ink">
          <IconX size={16} />
        </button>
      </div>
      {s.unsandboxed ? (
        <div className="mt-3 space-y-3 text-[12.5px]">
          <p role="status">{switchLine(s)}</p>
          <Button variant="primary" onClick={() => on.mutate()} disabled={on.isPending}>
            Turn the sandbox back on
          </Button>
        </div>
      ) : (
        <div className="mt-3 space-y-3 text-[12.5px]">
          <p data-testid="unsandboxed-warning">{s.warning}</p>
          {blocked && (
            <p role="alert" className="rounded-xl border px-3 py-2" style={{ borderColor: "var(--ligus-line)" }}>
              Not available on this device now: {s.limit}.
            </p>
          )}
          <fieldset className="space-y-1.5" disabled={blocked}>
            <legend className="text-[12px] font-semibold">How long</legend>
            <label className="flex items-center gap-2">
              <input type="radio" name="unsandboxed-duration" checked={!keep} onChange={() => (setKeep(false), setKeepConfirmed(false))} />
              Until I quit Ligus
            </label>
            <label className="flex items-center gap-2">
              <input type="radio" name="unsandboxed-duration" checked={keep} onChange={() => setKeep(true)} />
              Keep it off
            </label>
            {keep && (
              <label className="ml-6 flex items-center gap-2">
                <input type="checkbox" checked={keepConfirmed} onChange={(e) => setKeepConfirmed(e.target.checked)} />
                Yes, keep it off after Ligus restarts. Remind me every 7 days.
              </label>
            )}
          </fieldset>
          {s.deviceHasSharedWorkspace && (
            <label className="flex items-center gap-2">
              <input type="checkbox" checked={shared} disabled={blocked} onChange={(e) => setShared(e.target.checked)} />
              Also in shared workspaces
              <InfoTip
                label="Also in shared workspaces"
                help="sandbox.off-switch"
                text="Only your own agents, in turns only you start, where the workspace's Owner allows it. A teammate's message to your agent still runs sandboxed."
              />
            </label>
          )}
          <Button variant="primary" disabled={!ready} onClick={() => off.mutate()}>
            {off.isPending ? `Confirm with ${confirmWords(s)}…` : "Turn the sandbox off"}
          </Button>
        </div>
      )}
      {!s.solo && (
        <div className="mt-4 border-t pt-3 text-[12.5px]" style={{ borderColor: "var(--ligus-line)" }}>
          <div className="flex items-center justify-between gap-2">
            <span>Members may run their own agents without the sandbox in this workspace</span>
            <Switch
              on={s.workspaceRule === "allowed"}
              onChange={(v) => rule.mutate(!v)}
              label="Members may run their own agents without the sandbox in this workspace"
              disabled={!s.canSetRule || rule.isPending}
            />
          </div>
          <p className="mt-1 text-[12px] text-ink-soft">
            {s.canSetRule ? "Your call as the Owner, with your passkey." : "The workspace Owner decides this."} Guarded mode and a locked-down
            chat always keep the sandbox on.
          </p>
        </div>
      )}
    </Modal>
  );
}

/// Settings → Sandbox: one row, the details in a sheet.
export function UnsandboxedRow() {
  const q = useSandboxSwitch();
  const qc = useQueryClient();
  const [open, setOpen] = useState(false);
  const on = useMutation({
    mutationFn: () => setSandboxSwitch({ unsandboxed: false }),
    onSuccess: (next) => qc.setQueryData(SANDBOX_SWITCH_KEY, next),
    onError: (e) => toast.error(errMsg(e)),
  });
  const s = q.data;
  if (!s) return null;
  return (
    <div className="space-y-1 border-t px-1 pt-2" style={{ borderColor: "var(--ligus-line)" }} data-testid="unsandboxed-row">
      <div className="flex items-center justify-between gap-2">
        <span className="text-[12.5px] font-semibold">Run my agents without the sandbox on this device</span>
        <Switch
          on={s.unsandboxed}
          onChange={(v) => (v ? setOpen(true) : on.mutate())}
          label="Run my agents without the sandbox on this device"
          disabled={on.isPending}
        />
      </div>
      <p className="text-[12px] text-ink-soft">
        {switchLine(s)}{" "}
        <button className="underline" onClick={() => setOpen(true)}>
          Details
        </button>
      </p>
      {s.resetNote && (
        <p role="status" className="text-[12px]">
          {s.resetNote}
        </p>
      )}
      {open && <UnsandboxedSheet s={s} onClose={() => setOpen(false)} />}
    </div>
  );
}

/// The status bar's persistent pill while the switch is on: it opens the
/// switch.
export function UnsandboxedPill({ onOpen }: { onOpen: () => void }) {
  const q = useSandboxSwitch();
  if (!q.data?.unsandboxed) return null;
  return (
    <StatusBarItem icon={<IconAlertTriangle size={11} />} tone="warn" onClick={onOpen} describe={switchLine(q.data)}>
      Unsandboxed
    </StatusBarItem>
  );
}
