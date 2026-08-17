import { useEffect, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { api } from "../api/client";
import type { InvestigationSummary } from "../api/types";
import { PageHeader } from "../components/Layout";
import { Card } from "../components/ui/Card";
import { BandBadge, TermBadge } from "../components/ui/StatusBadge";
import { investigationStatus } from "../lib/labels";

export function Dashboard() {
  const nav = useNavigate();
  const [rows, setRows] = useState<InvestigationSummary[]>([]);

  useEffect(() => {
    api.listInvestigations({ limit: 8 }).then((r) => r.ok && setRows(r.data.results));
  }, []);

  const done = rows.filter((r) => r.status === "done");
  const highRisk = done.filter((r) => r.band === "high").length;
  const review = done.filter((r) => r.recommendation === "review" || r.recommendation === "reject").length;

  return (
    <div>
      <PageHeader title="Dashboard"
        subtitle="Check a merchant's website, or review recent investigations." />

      <div className="mb-5 grid gap-4 sm:grid-cols-3">
        <Stat label="Recent investigations" value={rows.length} />
        <Stat label="Flagged for review" value={review} tone="warn" />
        <Stat label="High risk" value={highRisk} tone="bad" />
      </div>

      <Card className="mb-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-bold text-ink">Check a merchant website</h2>
            <p className="text-[13px] text-muted">Enter a website address to run all the checks.</p>
          </div>
          <button onClick={() => nav("/investigate")}
            className="inline-flex items-center gap-2 rounded-full bg-brand-purple px-5 py-2.5 text-sm font-semibold text-white hover:bg-brand-purple-hover">
            🔎 New investigation
          </button>
        </div>
      </Card>

      <Card title="Recent">
        {rows.length === 0 ? <p className="text-sm text-muted">No investigations yet.</p> : (
          <ul className="divide-y divide-line">
            {rows.map((r) => (
              <li key={r.id}>
                <Link to={`/investigations/${r.id}`}
                  className="flex items-center justify-between gap-3 py-3 hover:opacity-80">
                  <span className="font-medium text-ink">{r.domain || r.input_url}</span>
                  <span className="flex items-center gap-2">
                    {r.band ? <BandBadge band={r.band} />
                      : <TermBadge d={investigationStatus(r.status)} />}
                    <span className="text-xs text-muted">{(r.created_at || "").slice(0, 10)}</span>
                  </span>
                </Link>
              </li>
            ))}
          </ul>
        )}
      </Card>
    </div>
  );
}

function Stat({ label, value, tone }: { label: string; value: number; tone?: "warn" | "bad" }) {
  const color = tone === "bad" ? "text-sev-high" : tone === "warn" ? "text-sev-med" : "text-brand-purple";
  return (
    <Card>
      <div className="text-xs uppercase tracking-wide text-muted">{label}</div>
      <div className={`mt-1 text-3xl font-extrabold ${color}`}>{value}</div>
    </Card>
  );
}
