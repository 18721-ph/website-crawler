import { useState } from "react";
import type { Investigation } from "../../api/types";
import { Card, KV, Empty } from "../ui/Card";
import { ModuleStatusBadge, Badge, TermBadge } from "../ui/StatusBadge";
import { SECTION, TERMS, sslProblem } from "../../lib/labels";

export function SslInfo({ inv }: { inv: Investigation }) {
  const ssl = inv.ssl;
  const [raw, setRaw] = useState(false);
  if (!ssl) return <Card title={SECTION.ssl}><Empty>No security-certificate data.</Empty></Card>;
  return (
    <Card title={SECTION.ssl} sub="The certificate that proves the site's identity and encrypts traffic (SSL/TLS).">
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <ModuleStatusBadge status={ssl.status} />
        {(ssl.problems || []).length === 0 && ssl.status === "found"
          ? <Badge tone="ok" title="No problems found with the certificate.">Valid — no problems</Badge>
          : (ssl.problems || []).map((p) => <TermBadge key={p} d={sslProblem(p)} />)}
      </div>
      <KV rows={[
        ["Issued by", ssl.issuer || "—"],
        ["Valid until", ssl.valid_until || "—"],
        [<span title={TERMS.chain_valid}>Trusted by browsers</span>, ssl.chain_valid ? "Yes" : "No"],
      ]} />
      {/* Layer 3 — raw cert detail behind an expander */}
      {(ssl.subject || (ssl.sans || []).length > 0) && (
        <div className="mt-3">
          <button onClick={() => setRaw(!raw)} className="text-xs font-semibold text-brand-purple">
            {raw ? "▾ Hide" : "▸ Show"} certificate detail
          </button>
          {raw && (
            <div className="mt-2">
              <KV rows={[
                ["Issued to", ssl.subject || "—"],
                ["Valid from", ssl.valid_from || "—"],
                [<span title="Other website addresses this certificate also covers (SANs).">Also covers</span>,
                  (ssl.sans || []).join(", ") || "—"],
              ]} />
            </div>
          )}
        </div>
      )}
    </Card>
  );
}
