import type { Investigation } from "../../api/types";
import { Card, Empty } from "../ui/Card";
import { ModuleStatusBadge, Badge } from "../ui/StatusBadge";

export function SubdomainsTable({ inv }: { inv: Investigation }) {
  const subs = inv.subdomains;
  if (!subs) return <Card title="Subdomains"><Empty>No subdomain data.</Empty></Card>;
  const items = subs.items ?? [];
  return (
    <Card title="Subdomains" sub={`${items.length} found · sources: ${(subs.sources_run || []).join(", ") || "none"}`}>
      <div className="mb-3"><ModuleStatusBadge status={subs.status} /></div>
      {items.length === 0 ? <Empty>None discovered.</Empty> : (
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="text-left text-xs uppercase tracking-wide text-muted">
                <th className="py-2 pr-4 font-semibold">Name</th>
                <th className="py-2 pr-4 font-semibold">Sources</th>
                <th className="py-2 font-semibold">Resolves</th>
              </tr>
            </thead>
            <tbody>
              {items.slice(0, 100).map((s) => (
                <tr key={s.name} className="border-t border-line">
                  <td className="py-2 pr-4 font-mono text-ink">{s.name}</td>
                  <td className="py-2 pr-4">
                    {(s.sources || [s.source]).map((src) => (
                      <span key={src} className="mr-1 inline-block rounded bg-brand-purple-soft px-1.5 py-0.5 text-[11px] font-medium text-brand-purple">{src}</span>
                    ))}
                  </td>
                  <td className="py-2">
                    {s.resolves == null ? <span className="text-muted">—</span>
                      : s.resolves ? <Badge tone="ok">yes</Badge>
                      : <Badge tone="unverified">no</Badge>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  );
}
