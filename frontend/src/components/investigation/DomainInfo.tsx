import type { Investigation } from "../../api/types";
import { Card, KV, Empty } from "../ui/Card";
import { ModuleStatusBadge, Badge, TermBadge } from "../ui/StatusBadge";
import { SECTION, TERMS, websiteAge } from "../../lib/labels";

// Domain registration presented AND interpreted (age → risk context), not just
// dumped. The technical term "WHOIS" is kept only as a parenthetical for anyone
// who knows it.
export function DomainInfo({ inv }: { inv: Investigation }) {
  const w = inv.whois;
  if (!w) return <Card title={SECTION.whois}><Empty>No domain registration data.</Empty></Card>;
  const ageTag = websiteAge(w.domain_age_days);

  return (
    <Card title={SECTION.whois} sub="Who registered this website's address, and when (WHOIS).">
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <ModuleStatusBadge status={w.status} />
        {w.privacy_protected && <Badge tone="warn" title={TERMS.privacy_protected}>Owner details hidden</Badge>}
        {ageTag && <TermBadge d={ageTag} />}
      </div>
      <KV rows={[
        ["Registered through", w.registrar || "—"],
        ["First registered", w.registration_date || "—"],
        ["Last updated", w.updated_date || "—"],
        ["Registration expires", w.expiry_date || "—"],
        ["Nameservers", (w.nameservers || []).join(", ") || "—"],
        ["Looked up via", w.protocol_used || "—"],
      ]} />
    </Card>
  );
}
