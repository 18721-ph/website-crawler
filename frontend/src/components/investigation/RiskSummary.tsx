import type { Risk } from "../../api/types";
import { Card } from "../ui/Card";
import { BandBadge } from "../ui/StatusBadge";
import { FindingsList } from "./FindingsList";
import { SECTION, recommendationLabel } from "../../lib/labels";

const SCORE_BG: Record<string, string> = {
  low: "bg-sev-low", medium: "bg-sev-med", high: "bg-sev-high",
};

export function RiskSummary({ risk }: { risk: Risk | null }) {
  if (!risk || typeof risk.score !== "number") {
    return <Card title={SECTION.risk}>
      <p className="text-sm text-muted">This website could not be risk-scored (a check did not complete).</p>
    </Card>;
  }
  const band = risk.band ?? "low";
  const od = risk.officer_decision;
  return (
    <Card title={SECTION.risk}
      sub={`Scored automatically against compliance ruleset v${risk.ruleset_version}.`}>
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
                Officer: {od.decision}{od.overrides_recommendation ? " (overrode recommendation)" : ""}
              </span>
            )}
          </div>
          <div className="mt-1.5 text-[15px] text-ink">
            Recommendation: <b>{recommendationLabel(risk.recommendation)}</b>
          </div>
          <div className="mt-1 text-xs text-muted"
            title="The recommendation is the most cautious of these three views.">
            Most cautious of — by risk level: {recommendationLabel(risk.band_recommendation)} ·
            by serious issues: {recommendationLabel(risk.hard_flag_recommendation)} ·
            by unconfirmed items: {recommendationLabel(risk.unverified_recommendation)}
          </div>
        </div>
      </div>

      <div className="mt-5">
        <FindingsList indicators={risk.indicators} unverified={risk.unverified_checks} />
      </div>
    </Card>
  );
}
