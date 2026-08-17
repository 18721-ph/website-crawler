import type { Investigation } from "../../api/types";
import { Card, Empty } from "../ui/Card";
import { TermBadge } from "../ui/StatusBadge";
import type { ExecutiveSummary } from "../../api/summary";
import { SECTION, REDIRECT } from "../../lib/labels";

export function RedirectChain({ inv, summary }:
  { inv: Investigation; summary: ExecutiveSummary }) {
  const chain = inv.redirect_chain ?? [];
  return (
    <Card title={SECTION.redirects}
      sub="Each step this link takes before landing. Steps pointing to an internal address are refused for safety.">
      <div className="mb-3">
        <TermBadge d={summary.redirectedOffsite ? REDIRECT.offsite : REDIRECT.onsite} />
      </div>
      {chain.length === 0 ? <Empty>This link goes straight to its destination (no redirects).</Empty> : (
        <ol className="space-y-2">
          {chain.map((h, i) => (
            <li key={i} className="flex items-start gap-3">
              <span className="mt-0.5 grid h-6 w-6 flex-none place-items-center rounded-full bg-brand-purple-soft text-xs font-bold text-brand-purple">{i + 1}</span>
              <div className="min-w-0 flex-1">
                <div className="break-all font-mono text-xs text-ink">{h.url}</div>
                <div className="mt-0.5 flex items-center gap-2 text-xs text-muted">
                  {h.http_status && <span>HTTP {h.http_status}</span>}
                  {h.ip && <span>· {h.ip}</span>}
                  <TermBadge d={h.ssrf_verdict === "blocked" ? REDIRECT.hopBlocked : REDIRECT.hopAllowed} />
                </div>
              </div>
            </li>
          ))}
        </ol>
      )}
    </Card>
  );
}
