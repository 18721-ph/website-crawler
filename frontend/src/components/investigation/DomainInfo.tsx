import type { Investigation } from "../../api/types";
import { Card, KV, Empty } from "../ui/Card";
import { ModuleStatusBadge, Badge } from "../ui/StatusBadge";

// WHOIS presented AND interpreted (age → risk context), not just dumped.
export function DomainInfo({ inv }: { inv: Investigation }) {
  const w = inv.whois;
  if (!w) return <Card title="WHOIS"><Empty>No WHOIS data.</Empty></Card>;
  const age = w.domain_age_days;
  const ageTag = age == null ? null
    : age < 90 ? <Badge tone="bad">very new · {age}d</Badge>
    : age < 365 ? <Badge tone="warn">under a year · {age}d</Badge>
    : <Badge tone="ok">established · {age}d</Badge>;

  return (
    <Card title="Domain registration (WHOIS)">
      <div className="mb-3 flex items-center gap-2">
        <ModuleStatusBadge status={w.status} />
        {w.privacy_protected && <Badge tone="warn">privacy-protected</Badge>}
        {ageTag}
      </div>
      <KV rows={[
        ["Registrar", w.registrar || "—"],
        ["Registered", w.registration_date || "—"],
        ["Updated", w.updated_date || "—"],
        ["Expires", w.expiry_date || "—"],
        ["Nameservers", (w.nameservers || []).join(", ") || "—"],
        ["Lookup via", w.protocol_used || "—"],
      ]} />
    </Card>
  );
}
