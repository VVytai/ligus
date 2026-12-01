import { useEffect, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  linuxSandboxDisable,
  linuxSandboxEnable,
  linuxSandboxSetResources,
  linuxSandboxSigninCancel,
  linuxSandboxSigninInput,
  linuxSandboxSigninStart,
  linuxSandboxStatus,
  onLinuxSandboxProgress,
  onLinuxSandboxSignin,
  openExternal,
  type LinuxSandboxDto,
  type LinuxSandboxProgress,
} from "@/lib/ipc";
import { Button, Field, InfoTip, Modal, Section, Switch, fieldStyle } from "@/components/ui";
import { toast, errMsg } from "@/components/Toast";
import { SELECT_CLASS } from "@/components/settings/shared";

export const LINUX_SANDBOX_KEY = ["linux-sandbox"] as const;

const PANEL = { background: "var(--ligus-panel)", borderColor: "var(--ligus-line)", color: "var(--ligus-ink)" } as const;

/// "Ready · starts in 0.2 s" (or the state in a few words).
export function statusLine(d: LinuxSandboxDto): string {
  if (d.state === "ready") return d.lastBootMs != null ? `Ready · starts in ${(d.lastBootMs / 1000).toFixed(1)} s` : "Ready";
  if (d.state === "broken") return `Couldn't start: ${d.problem ?? "unknown error"}`;
  return "Off";
}

/// What a progress event reads as in the sheet.
export function progressLine(p: LinuxSandboxProgress | null): string {
  if (!p) return "Starting…";
  const pct = p.total > 0 ? ` ${Math.min(100, Math.floor((p.done * 100) / p.total))}%` : "";
  if (p.stage === "image") return `Downloading the Linux sandbox…${pct}`;
  if (p.stage === "agy") return `Downloading agy for Linux…${pct}`;
  return "Checking that it starts…";
}

/// The one Google sign-in link in agy's output, if any. Only Google's own
/// sign-in page is ever offered as a link: the text comes from inside the VM.
export function signinUrl(text: string): string | null {
  const m = text.match(/https:\/\/accounts\.google\.com\/[^\s"'<>]+/);
  return m ? m[0] : null;
}

/// Terminal output as plain text (colour and cursor codes dropped).
export function plainText(s: string): string {
  // eslint-disable-next-line no-control-regex
  return s.replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, "").replace(/\x1b\][^\x07]*\x07/g, "").replace(/\r/g, "");
}

function EnableSheet({ d, onClose, onSignin }: { d: LinuxSandboxDto; onClose: () => void; onSignin: () => void }) {
  const qc = useQueryClient();
  const [progress, setProgress] = useState<LinuxSandboxProgress | null>(null);
  const run = useMutation({
    mutationFn: linuxSandboxEnable,
    onSuccess: (x) => qc.setQueryData(LINUX_SANDBOX_KEY, x),
  });
  useEffect(() => {
    const un = onLinuxSandboxProgress(setProgress);
    return () => void un.then((f) => f());
  }, []);
  const done = run.data;
  return (
    <Modal onClose={run.isPending ? () => {} : onClose} panelClassName="w-full max-w-md rounded-xl border p-5" panelStyle={PANEL} labelledBy="linux-sandbox-title">
      <h2 id="linux-sandbox-title" className="ligus-title">
        Run agents in a Linux sandbox
      </h2>
      <p className="mt-1 text-[13px] text-ink-soft">
        Each turn runs in its own small Linux VM on this Mac, with no network of its own and only the turn's folders. agy needs it here; other agents
        can use it if you choose.
      </p>
      {!run.isPending && !done && !run.isError && <p className="mt-3 text-[13px]">Downloads about {d.downloadMb} MB, checked against Ligus's signature.</p>}
      {run.isPending && (
        <div className="mt-3 space-y-1.5" role="status">
          <p className="text-[13px]">{progressLine(progress)}</p>
          <div className="h-1.5 w-full overflow-hidden rounded-full" style={{ background: "var(--ligus-line)" }}>
            <div
              className="h-full rounded-full"
              style={{ width: `${progress && progress.total > 0 ? Math.floor((progress.done * 100) / progress.total) : 5}%`, background: "var(--ligus-accent-ink)" }}
            />
          </div>
        </div>
      )}
      {run.isError && <p className="mt-3 text-[13px]">Couldn't turn it on: {errMsg(run.error)}</p>}
      {done && (
        <div className="mt-3 space-y-1" role="status">
          <p className="text-[13px] font-semibold">{statusLine(done)}</p>
          {done.agyInstalled && !done.agySignedIn && <p className="text-[12.5px] text-ink-soft">agy signs in once inside the sandbox.</p>}
        </div>
      )}
      <div className="mt-4 flex justify-end gap-2">
        {done ? (
          <>
            {done.agyInstalled && !done.agySignedIn && (
              <Button
                variant="primary"
                onClick={() => {
                  onClose();
                  onSignin();
                }}
              >
                Sign in to agy
              </Button>
            )}
            <Button onClick={onClose}>Done</Button>
          </>
        ) : (
          <>
            <Button onClick={onClose} disabled={run.isPending}>
              Cancel
            </Button>
            <Button variant="primary" onClick={() => run.mutate()} disabled={run.isPending}>
              {run.isError ? "Try again" : "Turn on"}
            </Button>
          </>
        )}
      </div>
    </Modal>
  );
}

/// agy's one-time sign-in inside the sandbox: its terminal, a link to open,
/// and a field for the code.
export function SigninSheet({ onClose }: { onClose: () => void }) {
  const qc = useQueryClient();
  const [out, setOut] = useState("");
  const [code, setCode] = useState("");
  const [result, setResult] = useState<{ ok: boolean; text: string } | null>(null);
  const started = useRef(false);
  useEffect(() => {
    const un = onLinuxSandboxSignin((e) => {
      if (e.kind === "output") setOut((o) => (o + plainText(e.text)).slice(-20000));
      else {
        setResult({ ok: e.ok, text: e.text });
        void qc.invalidateQueries({ queryKey: LINUX_SANDBOX_KEY });
      }
    });
    if (!started.current) {
      started.current = true;
      linuxSandboxSigninStart().catch((e) => setResult({ ok: false, text: errMsg(e) }));
    }
    return () => void un.then((f) => f());
  }, [qc]);
  const url = signinUrl(out);
  const close = () => {
    if (!result) void linuxSandboxSigninCancel();
    onClose();
  };
  return (
    <Modal onClose={close} panelClassName="w-full max-w-lg rounded-xl border p-5" panelStyle={PANEL} labelledBy="agy-signin-title">
      <h2 id="agy-signin-title" className="ligus-title">
        Sign in to agy in the Linux sandbox
      </h2>
      <p className="mt-1 text-[13px] text-ink-soft">Open the sign-in page, sign in with Google, then paste the code here. The sign-in stays on this Mac, for agy only.</p>
      <pre
        aria-label="agy"
        className="mt-3 max-h-48 overflow-auto whitespace-pre-wrap break-all rounded-lg border p-2 font-mono text-[11px]"
        style={{ borderColor: "var(--ligus-line)" }}
      >
        {out || "Starting agy…"}
      </pre>
      {result ? (
        <p className="mt-3 text-[13px]" role="status">
          {result.ok ? "agy is signed in." : result.text}
        </p>
      ) : (
        <div className="mt-3 space-y-2">
          {url && (
            <Button onClick={() => void openExternal(url)} variant="ghost">
              Open the sign-in page
            </Button>
          )}
          <Field label="Code">
            <input
              aria-label="Code"
              className="w-full rounded-xl border px-3 py-2 font-mono text-[12.5px]"
              style={fieldStyle}
              value={code}
              onChange={(e) => setCode(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter" && code.trim()) {
                  void linuxSandboxSigninInput(code).then(() => setCode(""));
                }
              }}
            />
          </Field>
        </div>
      )}
      <div className="mt-4 flex justify-end gap-2">
        {result ? (
          <Button onClick={onClose}>Done</Button>
        ) : (
          <>
            <Button onClick={close}>Cancel</Button>
            <Button variant="primary" disabled={!code.trim()} onClick={() => void linuxSandboxSigninInput(code).then(() => setCode(""))}>
              Continue
            </Button>
          </>
        )}
      </div>
    </Modal>
  );
}

/// Settings → Sandbox, on a Mac that can run it: one row, "Run agents in a
/// Linux sandbox on this Mac", its state in one line, and Details.
export function LinuxSandboxSection() {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: LINUX_SANDBOX_KEY, queryFn: linuxSandboxStatus, retry: false });
  const [sheet, setSheet] = useState<"enable" | "signin" | null>(null);
  const set = (x: LinuxSandboxDto) => qc.setQueryData(LINUX_SANDBOX_KEY, x);
  const off = useMutation({ mutationFn: (purge: boolean) => linuxSandboxDisable(purge), onSuccess: set, onError: (e) => toast.error(errMsg(e)) });
  const res = useMutation({
    mutationFn: (v: { cpus: number | null; memoryMib: number | null }) => linuxSandboxSetResources(v.cpus, v.memoryMib),
    onSuccess: set,
    onError: (e) => toast.error(errMsg(e)),
  });
  const d = q.data;
  if (!d || !d.supported) return null;
  return (
    <Section title="Linux sandbox">
      <div className="flex items-center justify-between gap-2">
        <span className="flex items-center gap-1.5">
          <span className="text-[12.5px] font-semibold">Run agents in a Linux sandbox on this Mac</span>
          <InfoTip
            label="Linux sandbox"
            text="Each turn runs in its own Linux VM with no network device: it reaches only its model and allowed hosts through Ligus, sees only the turn's folders, and can run local servers on its own loopback. agy needs it on a Mac; other agents can be set to use it below. The Mac sandbox stays the default."
          />
        </span>
        <Switch
          on={d.enabled}
          onChange={(v) => (v ? setSheet("enable") : off.mutate(false))}
          label="Run agents in a Linux sandbox on this Mac"
          disabled={off.isPending}
        />
      </div>
      {d.enabled && (
        <div className="flex flex-wrap items-center justify-between gap-2 text-[12.5px]">
          <span style={{ color: d.state === "broken" ? undefined : "var(--ligus-ink-soft)" }} role="status">
            {statusLine(d)}
          </span>
          {d.state === "broken" && (
            <Button size="sm" onClick={() => setSheet("enable")}>
              Fix
            </Button>
          )}
          {d.ready && d.agyInstalled && !d.agySignedIn && (
            <Button size="sm" onClick={() => setSheet("signin")}>
              Sign in to agy
            </Button>
          )}
        </div>
      )}
      {d.enabled && (
        <details className="text-[12.5px]">
          <summary className="cursor-pointer" style={{ color: "var(--ligus-ink-soft)" }}>
            Details
          </summary>
          <div className="mt-2 grid grid-cols-2 gap-2">
            <Field label="Memory per turn">
              <select
                aria-label="Memory per turn"
                className={`${SELECT_CLASS} w-full`}
                style={fieldStyle}
                value={d.memoryMib}
                onChange={(e) => res.mutate({ cpus: null, memoryMib: Number(e.target.value) })}
              >
                {[1024, 2048, 4096, 8192].map((m) => (
                  <option key={m} value={m}>
                    {m / 1024} GB
                  </option>
                ))}
              </select>
            </Field>
            <Field label="CPUs per turn">
              <select
                aria-label="CPUs per turn"
                className={`${SELECT_CLASS} w-full`}
                style={fieldStyle}
                value={d.cpus}
                onChange={(e) => res.mutate({ cpus: Number(e.target.value), memoryMib: null })}
              >
                {[1, 2, 4].map((c) => (
                  <option key={c} value={c}>
                    {c}
                  </option>
                ))}
              </select>
            </Field>
          </div>
          <div className="mt-2 flex flex-wrap gap-2">
            {d.agySignedIn && (
              <Button size="sm" variant="quiet" onClick={() => setSheet("signin")}>
                Sign in to agy again
              </Button>
            )}
            <Button size="sm" variant="quiet" onClick={() => off.mutate(true)} disabled={off.isPending}>
              Turn off and remove its files
            </Button>
          </div>
        </details>
      )}
      {sheet === "enable" && <EnableSheet d={d} onClose={() => setSheet(null)} onSignin={() => setSheet("signin")} />}
      {sheet === "signin" && <SigninSheet onClose={() => setSheet(null)} />}
    </Section>
  );
}
