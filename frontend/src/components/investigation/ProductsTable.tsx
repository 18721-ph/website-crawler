import type { Investigation } from "../../api/types";
import { Card, Empty } from "../ui/Card";
import { ModuleStatusBadge, Badge } from "../ui/StatusBadge";
import { SECTION } from "../../lib/labels";

// Pricing + currency-consistency flag (multiple currencies on one storefront is
// worth surfacing to the officer).
export function ProductsTable({ inv }: { inv: Investigation }) {
  const pricing = inv.crawl?.pricing;
  if (!pricing) return <Card title={SECTION.pricing}><Empty>No website data.</Empty></Card>;
  const currencies = pricing.currencies_seen ?? [];
  const mixed = currencies.length > 1;
  return (
    <Card title={SECTION.pricing}
      sub={pricing.js_rendered_suspected
        ? "Some prices are loaded by scripts and may not all be captured here." : undefined}>
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <ModuleStatusBadge status={pricing.status} />
        {currencies.map((c) => <Badge key={c} tone="neutral">{c}</Badge>)}
        {mixed && <Badge tone="warn" title="This storefront shows prices in more than one currency.">Multiple currencies</Badge>}
      </div>
      {(pricing.samples ?? []).length === 0 ? <Empty>No prices detected.</Empty> : (
        <div className="overflow-x-auto">
          <table className="w-full text-sm tabular-nums">
            <thead>
              <tr className="text-left text-xs uppercase tracking-wide text-muted">
                <th className="py-2 pr-4 font-semibold">Price</th>
                <th className="py-2 pr-4 font-semibold">Currency</th>
                <th className="py-2 font-semibold">Page</th>
              </tr>
            </thead>
            <tbody>
              {pricing.samples.slice(0, 40).map((s, i) => (
                <tr key={i} className="border-t border-line">
                  <td className="py-2 pr-4 font-medium text-ink">{s.raw}</td>
                  <td className="py-2 pr-4 text-ink">{s.currency || "—"}</td>
                  <td className="max-w-[280px] truncate py-2 font-mono text-xs text-muted">{s.page_url}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  );
}
