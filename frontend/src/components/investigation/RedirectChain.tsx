import type { Investigation } from "../../api/types";
import { Card, Empty } from "../ui/Card";
import { Badge } from "../ui/StatusBadge";
import type { ExecutiveSummary } from "../../api/summary";

export function RedirectChain({ inv, summary }:
  { inv: Investigation; summary: ExecutiveSummary }) {
  const chain = inv.redirect_chain ?? [];
  return (
    <Card title="Redirect chain"
      sub="Every hop is SSRF-checked fresh; the guard blocks a hop that resolves inward">
      <div className="mb-3">
        {summary.redirectedOffsite
          ? <Badge tone="bad">final domain differs from the input domain</Badge>
          : <Badge tone="ok">stays on the input domain</Badge>}
      </div>
      {chain.length === 0 ? <Empty>No redirect hops recorded.</Empty> : (
        <ol className="space-y-2">
          {chain.map((h, i) => (
            <li key={i} className="flex items-start gap-3">
              <span className="mt-0.5 grid h-6 w-6 flex-none place-items-center rounded-full bg-brand-purple-soft text-xs font-bold text-brand-purple">{i + 1}</span>
              <div className="min-w-0 flex-1">
                <div className="break-all font-mono text-xs text-ink">{h.url}</div>
                <div className="mt-0.5 flex items-center gap-2 text-xs text-muted">
                  {h.http_status && <span>HTTP {h.http_status}</span>}
                  {h.ip && <span>· {h.ip}</span>}
                  {h.ssrf_verdict === "blocked"
                    ? <Badge tone="bad">blocked by guard</Badge>
                    : <Badge tone="ok">allowed</Badge>}
                </div>
              </div>
            </li>
          ))}
        </ol>
      )}
    </Card>
  );
}
