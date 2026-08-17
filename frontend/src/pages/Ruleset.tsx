import { useEffect, useState } from "react";
import { api } from "../api/client";
import { PageHeader } from "../components/Layout";
import { Card } from "../components/ui/Card";
import { Badge } from "../components/ui/StatusBadge";
import { TERMS } from "../lib/labels";

export function Ruleset() {
  const [rs, setRs] = useState<Awaited<ReturnType<typeof api.getRuleset>>["data"] | null>(null);

  useEffect(() => { api.getRuleset().then((r) => r.ok && setRs(r.data)); }, []);

  if (!rs) return <div className="py-20 text-center text-muted">Loading…</div>;
  return (
    <div>
      <PageHeader title="Risk ruleset"
        subtitle={`Active version ${rs.version} · read-only. Weights are tuned by compliance in the DB, not code.`} />
      <Card sub={rs.notes}>
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="text-left text-xs uppercase tracking-wide text-muted">
                <th className="py-2 pr-4 font-semibold">Rule</th>
                <th className="py-2 pr-4 font-semibold" title="How many points this adds to the risk score.">Points</th>
                <th className="py-2 pr-4 font-semibold" title={TERMS.hard_flag}>Serious issue</th>
                <th className="py-2 font-semibold">What it means</th>
              </tr>
            </thead>
            <tbody>
              {(rs.rules || []).map((r, i) => (
                <tr key={i} className="border-t border-line align-top">
                  <td className="py-2.5 pr-4 font-mono text-xs text-ink">{String(r.key)}</td>
                  <td className="py-2.5 pr-4 tabular-nums text-ink">{String(r.weight)}</td>
                  <td className="py-2.5 pr-4">{r.hard_flag ? <Badge tone="bad" title={TERMS.hard_flag}>Serious</Badge> : <span className="text-muted">—</span>}</td>
                  <td className="py-2.5 text-ink-2">{String(r.explanation ?? "")}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}
