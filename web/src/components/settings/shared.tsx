// Shared helpers for the split Settings sections. Inputs compose `fieldStyle`
// from ui.tsx (R2 — one field-style definition, no per-section copies).

import type { ReactNode } from "react";
import { InfoTip, type HelpInfo } from "@/components/ui";
import type { HelpId } from "@/lib/helpLinks";

/// Canonical class for every Settings text input / dropdown, so they line up.
/// Combine with a width class as needed: `${SELECT_CLASS} w-full`.
export const SELECT_CLASS = "rounded-xl border px-3 py-2 text-sm";

/// A settings field whose explanation sits behind an InfoTip beside the label
/// (web/README.md, Copy in panels) instead of a paragraph under the control.
/// Not a <label> wrapper: a button inside a label would steal its clicks, so
/// the control carries its own aria-label.
export function InfoField({ label, info, help, children }: { label: string; children: ReactNode } & HelpInfo) {
  return (
    <div className="flex flex-col gap-1.5">
      <div className="flex items-center gap-1.5">
        <span className="text-[11.5px] font-semibold" style={{ color: "var(--ligus-ink-soft)" }}>
          {label}
        </span>
        {info && help && <InfoTip label={label} text={info} help={help} />}
      </div>
      {children}
    </div>
  );
}

/// A settings row: label and control on one line. `hint` (the explanation)
/// sits behind an InfoTip beside the label; `note` is the rare short line that
/// must stay visible (a security or privacy consequence).
export function Row({
  label,
  hint,
  help,
  note,
  children,
}: {
  label: string;
  /// The explanation behind the "?", and its docs section.
  hint?: string;
  help?: HelpId;
  note?: string;
  children: ReactNode;
} & ({ hint?: undefined } | { hint: string; help: HelpId })) {
  return (
    <div className="ligus-listrow flex items-center justify-between gap-3 border-t px-1 first:border-t-0" style={{ borderColor: "var(--ligus-line)" }}>
      <div>
        <div className="flex items-center gap-1.5 text-[13px]">
          <span>{label}</span>
          {hint && help && <InfoTip label={label} text={hint} help={help} />}
        </div>
        {note && (
          <div className="text-[11px]" style={{ color: "var(--ligus-ink-soft)" }}>
            {note}
          </div>
        )}
      </div>
      {children}
    </div>
  );
}

export function NumberInput({
  value,
  onChange,
  min,
  max,
  step = 1,
  label,
}: {
  value: number;
  onChange: (v: number) => void;
  min: number;
  max: number;
  step?: number;
  label: string;
}) {
  return (
    <input
      type="number"
      aria-label={label}
      className="w-28 rounded-xl border px-3 py-1.5 text-sm"
      style={{ borderColor: "var(--ligus-line)", backgroundColor: "var(--ligus-mist)", color: "var(--ligus-ink)" }}
      value={value}
      min={min}
      max={max}
      step={step}
      onChange={(e) => {
        const v = Number(e.target.value);
        if (Number.isFinite(v)) onChange(Math.min(max, Math.max(min, v)));
      }}
    />
  );
}
