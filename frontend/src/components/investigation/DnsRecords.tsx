import type { Investigation } from "../../api/types";
import { Card, Empty } from "../ui/Card";
import { ModuleStatusBadge } from "../ui/StatusBadge";
import { SECTION } from "../../lib/labels";

// Each DNS record type, named in plain terms. The technical code (A, MX, …) is
// kept as a small tag for anyone who knows it.
const RECORD_TYPES: Array<{ code: string; name: string }> = [
  { code: "A", name: "Server addresses (where the site is hosted)" },
  { code: "AAAA", name: "Server addresses (IPv6)" },
  { code: "MX", name: "Email servers" },
  { code: "TXT", name: "Text records (verification / email policy)" },
  { code: "NS", name: "Nameservers (who controls the domain)" },
  { code: "CNAME", name: "Aliases" },
];

export function DnsRecords({ inv }: { inv: Investigation }) {
  const dns = inv.dns;
  if (!dns) return <Card title={SECTION.dns}><Empty>No traffic-routing data.</Empty></Card>;
  return (
    <Card title={SECTION.dns} sub="The records that tell the internet where this website's traffic goes (DNS).">
      <div className="mb-3"><ModuleStatusBadge status={dns.status} /></div>
      <div className="space-y-2.5">
        {RECORD_TYPES.map((t) => {
          const vals = dns.records?.[t.code] ?? [];
          return (
            <div key={t.code} className="grid grid-cols-[220px_1fr] gap-3 text-sm">
              <span className="text-muted">
                {t.name}{" "}
                <span className="font-mono text-[11px] text-muted/70">{t.code}</span>
              </span>
              <span className="break-words text-ink">
                {vals.length ? vals.join(", ")
                  : <span className="text-muted">{dns.lookup_errors?.[t.code]
                      ? `couldn't look up: ${dns.lookup_errors[t.code]}` : "none"}</span>}
              </span>
            </div>
          );
        })}
      </div>
    </Card>
  );
}
