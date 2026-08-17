import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api/client";
import type { InvestigationSummary } from "../api/types";
import { PageHeader } from "../components/Layout";
import { Card } from "../components/ui/Card";
import { BandBadge, TermBadge } from "../components/ui/StatusBadge";
import { investigationStatus } from "../lib/labels";

const FILTERS = [
  { key: "all", label: "All" },
  { key: "running", label: "Running" },
  { key: "done", label: "Completed" },
  { key: "failed", label: "Failed" },
];
const LIMIT = 20;

// The API exposes a single list endpoint (GET /investigations/); "history" is
// the same dataset, so this one screen serves both — no duplicate screen.
export function InvestigationsList() {
  const [rows, setRows] = useState<InvestigationSummary[]>([]);
  const [count, setCount] = useState(0);
  const [offset, setOffset] = useState(0);
  const [filter, setFilter] = useState("all");
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    setLoading(true);
    api.listInvestigations({ limit: LIMIT, offset }).then((res) => {
      if (res.ok) { setRows(res.data.results); setCount(res.data.count); }
      setLoading(false);
    });
  }, [offset]);

  // Status filtering client-side (the list endpoint returns all statuses).
  const shown = filter === "all" ? rows : rows.filter((r) =>
    filter === "running" ? (r.status === "running" || r.status === "pending") : r.status === filter);

  return (
    <div>
      <PageHeader title="Investigations" subtitle="Every merchant website check, most recent first." />
      <Card>
        <div className="mb-4 flex flex-wrap gap-2">
          {FILTERS.map((f) => (
            <button key={f.key} onClick={() => setFilter(f.key)}
              className={`rounded-full px-3.5 py-1.5 text-sm font-medium ${
                filter === f.key ? "bg-brand-purple text-white" : "bg-page text-muted hover:text-ink"}`}>
              {f.label}
            </button>
          ))}
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="text-left text-xs uppercase tracking-wide text-muted">
                <th className="py-2.5 pr-4 font-semibold">Website</th>
                <th className="py-2.5 pr-4 font-semibold" title="Automated risk score out of 100.">Score</th>
                <th className="py-2.5 pr-4 font-semibold">Risk level</th>
                <th className="py-2.5 pr-4 font-semibold">Status</th>
                <th className="py-2.5 pr-4 font-semibold">Officer</th>
                <th className="py-2.5 font-semibold">Date</th>
              </tr>
            </thead>
            <tbody>
              {loading ? (
                <tr><td colSpan={6} className="py-6 text-center text-muted">Loading…</td></tr>
              ) : shown.length === 0 ? (
                <tr><td colSpan={6} className="py-6 text-center text-muted">No investigations.</td></tr>
              ) : shown.map((r) => (
                <tr key={r.id} className="border-t border-line hover:bg-page">
                  <td className="py-3 pr-4">
                    <Link to={`/investigations/${r.id}`} className="font-medium text-brand-purple hover:underline">
                      {r.domain || r.input_url}
                    </Link>
                  </td>
                  <td className="py-3 pr-4 tabular-nums text-ink">{r.score ?? "—"}</td>
                  <td className="py-3 pr-4">{r.band ? <BandBadge band={r.band} /> : "—"}</td>
                  <td className="py-3 pr-4">
                    <TermBadge d={investigationStatus(r.status)} />
                  </td>
                  <td className="py-3 pr-4 text-muted">{r.officer_id}</td>
                  <td className="py-3 text-muted">{(r.created_at || "").slice(0, 10)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <div className="mt-4 flex gap-2">
          <button disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - LIMIT))}
            className="rounded-full border border-line px-4 py-2 text-sm text-brand-purple disabled:opacity-40">← Newer</button>
          <button disabled={offset + LIMIT >= count} onClick={() => setOffset(offset + LIMIT)}
            className="rounded-full border border-line px-4 py-2 text-sm text-brand-purple disabled:opacity-40">Older →</button>
        </div>
      </Card>
    </div>
  );
}
