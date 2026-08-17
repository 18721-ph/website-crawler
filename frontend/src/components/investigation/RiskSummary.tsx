import type { Risk } from "../../api/types";
import { Card } from "../ui/Card";
import { BandBadge } from "../ui/StatusBadge";
import { FindingsList } from "./FindingsList";

const SCORE_BG: Record<string, string> = {
  low: "bg-sev-low", medium: "bg-sev-med", high: "bg-sev-high",
};

export function RiskSummary({ risk }: { risk: Risk | null }) {
  if (!risk || typeof risk.score !== "number") {
    return <Card title="Risk assessment">
      <p className="text-sm text-muted">Risk was not scored (module error).</p>
    </Card>;
  }
  const band = risk.band ?? "low";
  const od = risk.officer_decision;
  return (
    <Card title={`Risk assessment`}
      sub={`Ruleset v${risk.ruleset_version} · deterministic score against the active rules`}>
      <div className="flex flex-wrap items-center gap-6">
        <div className={`grid h-24 w-24 flex-none place-items-center rounded-[20px] text-white ${SCORE_BG[band]}`}>
          <div className="text-center">
            <span className="text-[34px] font-extrabold leading-none">{risk.score}</span>
            <span className="text-xs opacity-85">/100</span>
          </div>
        </div>
        <div>
          <div className="flex items-center gap-2">
            <BandBadge band={band} />
            {od.decision && (
              <span className={`rounded-full px-2.5 py-0.5 text-xs font-semibold ${
                od.decision === "approved" ? "bg-sev-low-soft text-sev-low"
                  : od.decision === "rejected" ? "bg-sev-high-soft text-sev-high"
                  : "bg-sev-med-soft text-sev-med"}`}>
                officer: {od.decision}{od.overrides_recommendation ? " (override)" : ""}
              </span>
            )}
          </div>
          <div className="mt-1.5 text-[15px] text-ink">
            Recommendation: <b className="capitalize">{risk.recommendation}</b>
          </div>
          <div className="mt-1 text-xs text-muted">
            band→{risk.band_recommendation} · hard-flag→{risk.hard_flag_recommendation} ·
            unverified→{risk.unverified_recommendation}
          </div>
        </div>
      </div>

      <div className="mt-5">
        <FindingsList indicators={risk.indicators} unverified={risk.unverified_checks} />
      </div>
    </Card>
  );
}
