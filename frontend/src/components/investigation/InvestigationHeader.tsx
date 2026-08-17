import type { Investigation } from "../../api/types";
import type { ExecutiveSummary } from "../../api/summary";
import { BandBadge, Badge } from "../ui/StatusBadge";

// Layer 1 — executive summary. Answerable in five seconds, at the top.
export function InvestigationHeader({ inv, summary }:
  { inv: Investigation; summary: ExecutiveSummary }) {
  const stat = (label: string, value: React.ReactNode) => (
    <div className="rounded-xl border border-line bg-white px-4 py-3">
      <div className="text-[11px] uppercase tracking-wide text-muted">{label}</div>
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
        {inv.cache_hit && <Badge tone="neutral">cached</Badge>}
      </div>
      <p className="mt-1 text-muted">
        {inv.final_url || inv.normalized_url} · started {fmt(inv.created_at)}
      </p>

      <div className="mt-4 grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
        {stat("Risk score", summary.score ?? "—")}
        {stat("Domain age", summary.domainAgeDays != null ? `${summary.domainAgeDays}d` : "—")}
        {stat("SSL", summary.sslValid == null ? "—"
          : summary.sslValid ? <span className="text-sev-low">valid</span>
          : <span className="text-sev-high">{summary.sslProblems.join(", ") || "problem"}</span>)}
        {stat("Policies", <span>
          <span className="text-sev-low">{summary.policiesVerified} ok</span>
          {summary.policiesUnverified > 0 &&
            <span className="text-unverified"> · {summary.policiesUnverified} unverified</span>}
          <span className="text-muted"> / {summary.policiesTotal}</span>
        </span>)}
        {stat("Redirect", summary.redirectedOffsite
          ? <span className="text-sev-high">off-domain</span>
          : <span className="text-sev-low">same domain</span>)}
        {stat("Subdomains", summary.subdomainCount)}
      </div>
    </div>
  );
}

function StatusPill({ status }: { status: string }) {
  const tone = status === "done" ? "ok" : status === "failed" ? "bad"
    : status === "running" ? "warn" : "neutral";
  return <Badge tone={tone}>{status}</Badge>;
}

function fmt(iso: string) {
  try { return new Date(iso).toLocaleString(); } catch { return iso; }
}
