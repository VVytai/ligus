import { useEffect, useState } from "react";
import {
  revokeDeviceInWorkspace,
  revokeEverywherePlan,
  revokeRetrySync,
  type RevokeRowDto,
  type RevokeStepDto,
} from "@/lib/ipc";
import { Sheet } from "@/components/kit/Sheet";
import { Button } from "@/components/ui";
import { errMsg } from "@/components/Toast";

/// What a row shows: the plan's state, then the step's.
type RowState = "toRevoke" | "already" | "working" | RevokeStepDto["state"];

type Row = { workspaceId: string; name: string; state: RowState; message: string | null };

const LABEL: Record<RowState, string> = {
  toRevoke: "to revoke",
  already: "already revoked",
  working: "revoking…",
  revoked: "revoked",
  alreadyRevoked: "already revoked",
  waiting: "waiting for the relay",
  failed: "not revoked",
};

export function rowsFromPlan(rows: RevokeRowDto[]): Row[] {
  return rows.map((r) => ({ workspaceId: r.workspaceId, name: r.name, state: r.state === "active" ? "toRevoke" : "already", message: null }));
}

/// "Revoked in 2 of 3 workspaces" once the steps ran.
export function summary(rows: Row[]): string {
  const done = rows.filter((r) => r.state === "revoked" || r.state === "already" || r.state === "alreadyRevoked").length;
  const waiting = rows.filter((r) => r.state === "waiting").length;
  const failed = rows.filter((r) => r.state === "failed").length;
  const n = rows.length;
  const ws = (k: number) => `${k} workspace${k === 1 ? "" : "s"}`;
  if (done === n) return `Revoked in ${n === 1 ? "its workspace" : `all ${ws(n)}`}.`;
  const parts = [`Revoked in ${done} of ${ws(n)}`];
  if (waiting) parts.push(`${waiting} waiting for the relay`);
  if (failed) parts.push(`${failed} not revoked`);
  return `${parts.join(" · ")}.`;
}

/// Revoke one of your devices in every workspace on this computer where it
/// is yours: one passkey per workspace ("in “Beta” (2 of 3)"), each pushed
/// to its relay. A relay that doesn't answer leaves the row waiting (the
/// next sync sends it; Retry sends it now); a cancelled passkey leaves it
/// not revoked, with Retry.
export function RevokeEverywhereSheet({
  deviceId,
  name,
  detail,
  onClose,
  onChanged,
}: {
  deviceId: string;
  name: string;
  /// Which device it is, and how to use it again (`revokeDetail`).
  detail?: string | null;
  onClose: () => void;
  onChanged: () => void;
}) {
  const [rows, setRows] = useState<Row[] | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const [running, setRunning] = useState(false);
  const [ran, setRan] = useState(false);

  useEffect(() => {
    let live = true;
    void revokeEverywherePlan(deviceId)
      .then((p) => live && setRows(rowsFromPlan(p.rows)))
      .catch((e) => live && setProblem(errMsg(e)));
    return () => {
      live = false;
    };
  }, [deviceId]);

  const set = (id: string, step: Partial<Row>) => setRows((rs) => rs?.map((r) => (r.workspaceId === id ? { ...r, ...step } : r)) ?? rs);

  async function one(r: Row, index: number, total: number) {
    set(r.workspaceId, { state: "working", message: null });
    try {
      const s = await revokeDeviceInWorkspace(deviceId, r.workspaceId, index, total);
      set(r.workspaceId, { state: s.state, message: s.message });
    } catch (e) {
      set(r.workspaceId, { state: "failed", message: errMsg(e) });
    }
  }

  async function revokeAll() {
    if (!rows) return;
    const todo = rows.filter((r) => r.state === "toRevoke");
    setRunning(true);
    // One at a time: each asks for its own passkey.
    for (let i = 0; i < todo.length; i++) await one(todo[i], i + 1, todo.length);
    setRunning(false);
    setRan(true);
    onChanged();
  }

  async function retry(r: Row) {
    setRunning(true);
    if (r.state === "waiting") {
      set(r.workspaceId, { state: "working", message: null });
      try {
        const s = await revokeRetrySync(r.workspaceId);
        set(r.workspaceId, { state: s.state, message: s.message });
      } catch (e) {
        set(r.workspaceId, { state: "waiting", message: errMsg(e) });
      }
    } else {
      await one(r, 1, 1);
    }
    setRunning(false);
    onChanged();
  }

  const todo = rows?.filter((r) => r.state === "toRevoke").length ?? 0;
  const footer = ran ? (
    <Button variant="primary" size="md" onClick={onClose} disabled={running}>
      Done
    </Button>
  ) : (
    <>
      <Button size="md" onClick={onClose} disabled={running}>
        Cancel
      </Button>
      <Button variant="danger" size="md" onClick={() => void revokeAll()} disabled={running || todo === 0} data-testid="revoke-everywhere-go">
        {todo > 1 ? `Revoke in ${todo} workspaces` : "Revoke"}
      </Button>
    </>
  );

  return (
    <Sheet title={`Revoke ${name} everywhere`} side="center" width={520} onClose={running ? () => {} : onClose} footer={footer}>
      <div className="space-y-3 text-xs" data-testid="revoke-everywhere">
        <p>
          Every member stops accepting {name} in each workspace below, and boxes there cut its pairings and sessions. Each workspace asks for your passkey.
        </p>
        {detail && <p data-testid="revoke-detail">{detail}</p>}
        <p className="text-ink-soft">It keeps what it already read: to cut that too, rotate the workspace key. Only workspaces on this computer are listed.</p>
        {problem && (
          <p role="alert" style={{ color: "var(--ligus-danger-ink)" }}>
            {problem}
          </p>
        )}
        {!rows && !problem && <p className="text-ink-soft">Loading…</p>}
        {rows && (
          <ul className="space-y-1.5" aria-label="Workspaces">
            {rows.map((r) => (
              <li key={r.workspaceId} className="flex items-start justify-between gap-2" data-testid={`revoke-row-${r.workspaceId}`}>
                <div className="min-w-0">
                  <div>
                    <strong>{r.name}</strong>
                    <span
                      className="text-ink-soft"
                      style={r.state === "failed" ? { color: "var(--ligus-danger-ink)" } : r.state === "waiting" ? { color: "var(--ligus-warn-ink)" } : undefined}
                    >
                      {" "}
                      · {LABEL[r.state]}
                    </span>
                  </div>
                  {r.message && <div className="text-[11px] text-ink-soft">{r.message}</div>}
                </div>
                {(r.state === "failed" || r.state === "waiting") && (
                  <Button size="sm" disabled={running} onClick={() => void retry(r)}>
                    Retry
                  </Button>
                )}
              </li>
            ))}
          </ul>
        )}
        {ran && rows && (
          <p role="status" data-testid="revoke-summary">
            {summary(rows)}
          </p>
        )}
      </div>
    </Sheet>
  );
}
