import { useState } from "react";
import type { RiskIndicator } from "../../api/types";
import { TERMS } from "../../lib/labels";

// Findings are clickable through to their reasoning — the score is never a
// black box. Items we couldn't confirm render as a distinct group, never the
// same as a clean pass.
export function FindingsList({ indicators, unverified }:
  { indicators: RiskIndicator[]; unverified: string[] }) {
  return (
    <div>
      {indicators.length === 0 ? (
        <p className="text-sm text-muted">No risk issues were flagged.</p>
      ) : (
        <ul className="divide-y divide-line">
          {indicators.map((i) => <Finding key={i.rule_key} ind={i} />)}
        </ul>
      )}

      {unverified.length > 0 && (
        <div className="mt-4 border-t border-line pt-3">
          <div className="mb-1.5 text-xs text-muted" title={TERMS.unverified_checks}>
            Items we couldn't confirm automatically — scored cautiously, never treated as a clean pass:
          </div>
          <div className="flex flex-wrap gap-1.5">
            {unverified.map((c) => (
              <span key={c} className="inline-flex items-center gap-1 rounded-full bg-unverified-soft px-2.5 py-0.5 text-xs font-semibold text-unverified">
                ⚠ {c.replace(/_/g, " ")}
              </span>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

function Finding({ ind }: { ind: RiskIndicator }) {
  const [open, setOpen] = useState(false);
  return (
    <li>
      <button onClick={() => setOpen(!open)}
        className="flex w-full items-center gap-3 py-3 text-left">
        <span className="grid h-6 w-11 flex-none place-items-center rounded-lg bg-sev-med-soft text-[13px] font-bold text-sev-med">
          +{ind.weight}
        </span>
        <span className="flex-1 text-[13px] font-semibold text-ink">
          {ind.rule_key.replace(/_/g, " ")}
        </span>
        <span className="text-muted">{open ? "▾" : "▸"}</span>
      </button>
      {open && (
        <p className="pb-3 pl-14 pr-2 text-[13px] text-ink-2">{ind.explanation}</p>
      )}
    </li>
  );
}
