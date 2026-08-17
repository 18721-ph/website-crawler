import { useState } from "react";
import type { Investigation } from "../../api/types";
import { Card, KV, Empty } from "../ui/Card";
import { ModuleStatusBadge, Badge } from "../ui/StatusBadge";

export function SslInfo({ inv }: { inv: Investigation }) {
  const ssl = inv.ssl;
  const [raw, setRaw] = useState(false);
  if (!ssl) return <Card title="SSL / TLS"><Empty>No certificate data.</Empty></Card>;
  return (
    <Card title="SSL / TLS certificate">
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <ModuleStatusBadge status={ssl.status} />
        {(ssl.problems || []).length === 0 && ssl.status === "found"
          ? <Badge tone="ok">no problems</Badge>
          : (ssl.problems || []).map((p) => <Badge key={p} tone="bad">{p}</Badge>)}
      </div>
      <KV rows={[
        ["Issuer", ssl.issuer || "—"],
        ["Valid until", ssl.valid_until || "—"],
        ["Chain valid", ssl.chain_valid ? "yes" : "no"],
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
                ["Subject", ssl.subject || "—"],
                ["Valid from", ssl.valid_from || "—"],
                ["SANs", (ssl.sans || []).join(", ") || "—"],
              ]} />
            </div>
          )}
        </div>
      )}
    </Card>
  );
}
