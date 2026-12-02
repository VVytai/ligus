import { useState } from "react";
import { useRowMenu } from "@/components/RowMenu";
import { useQuery } from "@tanstack/react-query";
import { Sheet } from "@/components/kit/Sheet";
import { Button, EmptyHint, ErrorState, Section, SelectField, LoadingState } from "@/components/ui";
import { toast, errMsg } from "@/components/Toast";
import { listZones, removeZone, setZone, type PathZone, type Role, type ZoneKind } from "@/lib/flow";

/// Review rules by path (stored as path zones): some folders need a stricter
/// review (more approvals, a higher role), some a lighter one (docs, tests,
/// generated files). A change's bar comes from where it lands, and the
/// strictest rule always wins. Admins set them.
export function ReviewRulesByPathSection() {
  const q = useQuery({ queryKey: ["flow-zones"], queryFn: listZones });
  const [adding, setAdding] = useState(false);
  if (q.isError) return <ErrorState text="Couldn't load the review rules." onRetry={() => void q.refetch()} />;
  if (q.isPending) return <LoadingState rows={2} label="Loading the review rules" />;
  return (
    <ReviewRulesByPathView
      zones={q.data ?? []}
      adding={adding}
      onAdding={setAdding}
      onAdd={(z) =>
        setZone(z)
          .then(() => q.refetch())
          .catch((e) => toast.error(`Couldn't add the rule: ${errMsg(e)}`))
      }
      onRemove={(id) =>
        removeZone(id)
          .then(() => q.refetch())
          .catch((e) => toast.error(`Couldn't remove the rule: ${errMsg(e)}`))
      }
    />
  );
}

const ROLE_WORD: Record<string, string> = { owner: "the Owner", admin: "an Admin", contributor: "a Contributor", viewer: "a Viewer" };
const approvals = (n: number) => `${n} approval${n === 1 ? "" : "s"}`;
const fromRole = (r: string) => `from ${ROLE_WORD[r] ?? r}${r === "owner" ? "" : " or above"}`;

export function zoneSummary(z: PathZone): string {
  if (z.kind === "core") {
    return `Stricter review · ${approvals(z.requiredApprovals ?? 2)} ${fromRole(z.approvalFloor ?? "admin")}`;
  }
  const parts = ["Lighter review"];
  if (z.requiredApprovals != null) parts.push(approvals(Math.max(1, z.requiredApprovals)));
  if (z.approvalFloor) parts.push(fromRole(z.approvalFloor));
  return parts.join(" · ");
}

export function ReviewRulesByPathView({
  zones,
  onAdd,
  onRemove,
  adding: addingProp,
  onAdding,
}: {
  /// The "Add a rule" sheet.
  adding?: boolean;
  onAdding?: (v: boolean) => void;
  zones: PathZone[];
  onAdd: (z: { pattern: string; kind: ZoneKind; approvalFloor?: Role; requiredApprovals?: number; note: string }) => void;
  onRemove: (id: string) => void;
}) {
  const [pattern, setPattern] = useState("");
  const [kind, setKind] = useState<ZoneKind>("core");
  const [approvals, setApprovals] = useState("");
  const [addingLocal, setAddingLocal] = useState(false);
  const adding = addingProp ?? addingLocal;
  const setAdding = onAdding ?? setAddingLocal;
  return (
    <div className="space-y-4">
      <Section
        title="Review rules by path"
        help="flow.zones" info="A change touching a stricter path needs that path's bar; a stricter rule only ever raises it. A change whose every file is on a lighter path may need fewer approvals, never fewer than one. With guards and proposal sets, the strictest rule always wins. Patterns: a folder (crates/core/), a file, or a glob (**/*.md). Admins set them."
        action={
          zones.length > 0 ? (
            <Button size="sm" onClick={() => setAdding(true)}>
              Add a rule
            </Button>
          ) : undefined
        }
      >
        {zones.length === 0 ? (
          <EmptyHint
            text="Every path has the workspace's usual review."
            action={
              <Button size="sm" onClick={() => setAdding(true)}>
                Add a rule
              </Button>
            }
          />
        ) : (
          <ul className="ligus-rowlist text-xs">
            {zones.map((z) => (
              <ZoneItem key={z.id} z={z} onRemove={onRemove} />
            ))}
          </ul>
        )}
      </Section>
      {adding && (
      <Sheet title="Add a review rule" side="center" width={420} onClose={() => setAdding(false)}>
      <div className="space-y-2.5">
        <input
          aria-label="Pattern"
          placeholder="crates/ligus-core/"
          className="w-full rounded-xl border px-3 py-2 text-sm"
          style={{ borderColor: "var(--ligus-line)", backgroundColor: "var(--ligus-mist)", color: "var(--ligus-ink)" }}
          value={pattern}
          onChange={(e) => setPattern(e.target.value)}
        />
        <SelectField value={kind} onChange={(v) => setKind(v as ZoneKind)} ariaLabel="Review rule">
          <option value="core">Stricter review</option>
          <option value="lowBar">Lighter review (docs, tests, generated)</option>
        </SelectField>
        <input
          aria-label="Approvals"
          type="number"
          min={0}
          placeholder={kind === "core" ? "Approvals (default 2)" : "Approvals (optional)"}
          className="w-full rounded-xl border px-3 py-2 text-sm"
          style={{ borderColor: "var(--ligus-line)", backgroundColor: "var(--ligus-mist)", color: "var(--ligus-ink)" }}
          value={approvals}
          onChange={(e) => setApprovals(e.target.value)}
        />
        <Button
          size="sm"
          disabled={!pattern.trim()}
          onClick={() => {
            onAdd({ pattern: pattern.trim(), kind, requiredApprovals: approvals === "" ? undefined : Number(approvals), note: "" });
            setPattern("");
            setApprovals("");
            setAdding(false);
          }}
        >
          Add rule
        </Button>
      </div>
      </Sheet>
      )}
    </div>
  );
}

function ZoneItem({ z, onRemove }: { z: Parameters<typeof zoneSummary>[0] & { id: string; pattern: string; note?: string | null }; onRemove: (id: string) => void }) {
  const menu = useRowMenu(`Actions for review rule ${z.pattern}`, [{ label: "Remove", danger: true, onSelect: () => onRemove(z.id) }]);
  return (
    <li className="ligus-listrow flex items-center justify-between gap-2 px-1" {...menu.rowProps}>
      <span className="min-w-0 truncate" data-tip={z.note || undefined}>
        <code>{z.pattern}</code> · {zoneSummary(z)}
        {z.note && ` — ${z.note}`}
      </span>
      {menu.button}
      {menu.menu}
    </li>
  );
}
