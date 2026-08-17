import type { Investigation } from "../../api/types";
import { Card, Empty } from "../ui/Card";
import { ModuleStatusBadge } from "../ui/StatusBadge";

export function DnsRecords({ inv }: { inv: Investigation }) {
  const dns = inv.dns;
  if (!dns) return <Card title="DNS"><Empty>No DNS data.</Empty></Card>;
  const types = ["A", "AAAA", "MX", "TXT", "NS", "CNAME"];
  return (
    <Card title="DNS records">
      <div className="mb-3"><ModuleStatusBadge status={dns.status} /></div>
      <div className="space-y-2">
        {types.map((t) => {
          const vals = dns.records?.[t] ?? [];
          return (
            <div key={t} className="grid grid-cols-[64px_1fr] gap-3 text-sm">
              <span className="font-mono font-semibold text-muted">{t}</span>
              <span className="break-words text-ink">
                {vals.length ? vals.join(", ")
                  : <span className="text-muted">{dns.lookup_errors?.[t]
                      ? `lookup error: ${dns.lookup_errors[t]}` : "none"}</span>}
              </span>
            </div>
          );
        })}
      </div>
      {dns.a_aaaa_source && (
        <p className="mt-3 text-xs text-muted">A/AAAA source: {dns.a_aaaa_source}</p>
      )}
    </Card>
  );
}
