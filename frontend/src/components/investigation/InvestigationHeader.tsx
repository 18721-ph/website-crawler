import type { Investigation } from "../../api/types";
import type { ExecutiveSummary } from "../../api/summary";
import { BandBadge, Badge, TermBadge } from "../ui/StatusBadge";
import { STAT, TERMS, investigationStatus, sslProblem } from "../../lib/labels";

// Layer 1 — executive summary. Answerable in five seconds, at the top.
export function InvestigationHeader({ inv, summary }:
  { inv: Investigation; summary: ExecutiveSummary }) {
  const stat = (meta: { label: string; tip?: string }, value: React.ReactNode) => (
    <div className="rounded-xl border border-line bg-white px-4 py-3" title={meta.tip}>
      <div className="text-[11px] uppercase tracking-wide text-muted">{meta.label}</div>
      <div className="mt-0.5 text-sm font-semibold text-ink">{value}</div>
    </div>
  );

  return (
    <div>
      <div className="flex flex-wrap items-center gap-3">
        <h1 className="text-[26px] font-bold text-ink" style={{ textWrap: "balance" }}>
          {inv.domain || inv.input_url}
        </h1>
        <StatusPill status={inv.status} />
        {summary.band && <BandBadge band={summary.band} />}
        {inv.cache_hit && <Badge tone="neutral" title={TERMS.cache}>recent result</Badge>}
      </div>
      <p className="mt-1 text-muted">
        {inv.final_url || inv.normalized_url} · started {fmt(inv.created_at)}
      </p>

      <div className="mt-4 grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
        {stat(STAT.score, summary.score ?? "—")}
        {stat(STAT.age, summary.domainAgeDays != null ? `${summary.domainAgeDays} days` : "—")}
        {stat(STAT.ssl, summary.sslValid == null ? "—"
          : summary.sslValid ? <span className="text-sev-low">Valid</span>
          : <span className="text-sev-high" title={summary.sslProblems.join(", ")}>
              {summary.sslProblems.map((p) => sslProblem(p).label).join("; ") || "Has a problem"}
            </span>)}
        {stat(STAT.policies, <span>
          <span className="text-sev-low">{summary.policiesVerified} confirmed</span>
          {summary.policiesUnverified > 0 &&
            <span className="text-unverified"> · {summary.policiesUnverified} need review</span>}
          <span className="text-muted"> / {summary.policiesTotal}</span>
        </span>)}
        {stat(STAT.redirect, summary.redirectedOffsite
          ? <span className="text-sev-high">Sends elsewhere</span>
          : <span className="text-sev-low">Stays on site</span>)}
        {stat(STAT.subdomains, summary.subdomainCount)}
      </div>
    </div>
  );
}

function StatusPill({ status }: { status: string }) {
  return <TermBadge d={investigationStatus(status)} />;
}

function fmt(iso: string) {
  try { return new Date(iso).toLocaleString(); } catch { return iso; }
}
