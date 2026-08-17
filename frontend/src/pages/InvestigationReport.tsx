import { useEffect, useState } from "react";
import { useParams } from "react-router-dom";
import { api } from "../api/client";
import type { Investigation } from "../api/types";
import { summarize } from "../api/summary";
import { Card } from "../components/ui/Card";
import { InvestigationHeader } from "../components/investigation/InvestigationHeader";
import { RiskSummary } from "../components/investigation/RiskSummary";
import { DomainInfo } from "../components/investigation/DomainInfo";
import { DnsRecords } from "../components/investigation/DnsRecords";
import { SslInfo } from "../components/investigation/SslInfo";
import { SubdomainsTable } from "../components/investigation/SubdomainsTable";
import { TechnologyList } from "../components/investigation/TechnologyList";
import { PolicyResults } from "../components/investigation/PolicyResults";
import { ProductsTable } from "../components/investigation/ProductsTable";
import { RedirectChain } from "../components/investigation/RedirectChain";
import { AuditTimeline } from "../components/investigation/AuditTimeline";
import { DecisionPanel } from "../components/investigation/DecisionPanel";

// The pipeline saves modules atomically at the end, so the API reports status
// (pending/running/done), not per-module progress mid-run. We show that HONESTLY
// as the pipeline stage list with a running indicator — not a fabricated
// per-module animation the API can't back.
const STAGES = ["WHOIS", "DNS", "SSL", "Crawl", "Subdomains", "Technology", "Risk"];

const TABS = ["Overview", "Website", "Domain", "Network", "Subdomains",
  "Policies", "Products", "Redirects", "Risk", "Audit"] as const;
type Tab = typeof TABS[number];

export function InvestigationReport() {
  const { id = "" } = useParams();
  const [inv, setInv] = useState<Investigation | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [tab, setTab] = useState<Tab>("Overview");

  useEffect(() => {
    let alive = true;
    let timer: number;
    async function poll() {
      const res = await api.getInvestigation(id);
      if (!alive) return;
      if (!res.ok) { setError("Could not load investigation."); return; }
      setInv(res.data);
      if (res.data.status === "pending" || res.data.status === "running") {
        timer = window.setTimeout(poll, 2000); // contract §2.2 — 2s poll
      }
    }
    poll();
    return () => { alive = false; clearTimeout(timer); };
  }, [id]);

  if (error) return <Card title="Error"><p className="text-sm text-muted">{error}</p></Card>;
  if (!inv) return <div className="py-20 text-center text-muted">Loading…</div>;

  if (inv.status === "pending" || inv.status === "running") return <Progress inv={inv} />;
  if (inv.status === "failed") return (
    <div>
      <InvestigationHeader inv={inv} summary={summarize(inv)} />
      <div className="mt-5">
        <Card title="Investigation could not complete">
          <p className="text-sm text-ink">{inv.failure_reason || "Unknown failure."}</p>
        </Card>
      </div>
    </div>
  );

  const summary = summarize(inv);
  return (
    <div>
      <InvestigationHeader inv={inv} summary={summary} />

      <nav className="mt-5 flex flex-wrap gap-1 border-b border-line">
        {TABS.map((t) => (
          <button key={t} onClick={() => setTab(t)}
            className={`-mb-px border-b-2 px-3 py-2 text-sm font-medium transition ${
              tab === t ? "border-brand-purple text-brand-purple"
                : "border-transparent text-muted hover:text-ink"}`}>
            {t}
          </button>
        ))}
      </nav>

      <div className="mt-5 space-y-5">
        {tab === "Overview" && <><RiskSummary risk={inv.risk} /><PolicyResults inv={inv} /></>}
        {tab === "Website" && <><PolicyResults inv={inv} /><ProductsTable inv={inv} />
          <TechnologyList inv={inv} /></>}
        {tab === "Domain" && <><DomainInfo inv={inv} /><SslInfo inv={inv} /></>}
        {tab === "Network" && <><DnsRecords inv={inv} /><SslInfo inv={inv} /></>}
        {tab === "Subdomains" && <SubdomainsTable inv={inv} />}
        {tab === "Policies" && <PolicyResults inv={inv} />}
        {tab === "Products" && <ProductsTable inv={inv} />}
        {tab === "Redirects" && <RedirectChain inv={inv} summary={summary} />}
        {tab === "Risk" && <><RiskSummary risk={inv.risk} />
          <DecisionPanel inv={inv} onRecorded={setInv} /></>}
        {tab === "Audit" && <AuditTimeline inv={inv} />}
      </div>
    </div>
  );
}

function Progress({ inv }: { inv: Investigation }) {
  return (
    <div>
      <InvestigationHeader inv={inv} summary={summarize(inv)} />
      <div className="mt-5">
        <Card title="Investigation in progress"
          sub="Polling every 2 seconds. This can take up to a minute while the site is crawled.">
          <ul className="space-y-1.5">
            {STAGES.map((s) => (
              <li key={s} className="flex items-center gap-3">
                <span className="grid h-6 w-6 place-items-center rounded-full bg-brand-purple-soft text-xs text-brand-purple">
                  <span className="h-2.5 w-2.5 animate-pulse rounded-full bg-brand-purple" />
                </span>
                <span className="text-sm text-ink-2">{s}</span>
              </li>
            ))}
          </ul>
          <p className="mt-3 text-xs text-muted">
            The API reports overall status, not per-module progress, so stages are shown
            running together rather than as a fabricated step-by-step animation.
          </p>
        </Card>
      </div>
    </div>
  );
}
