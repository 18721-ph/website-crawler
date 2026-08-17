import { useEffect, useState } from "react";
import { useParams } from "react-router-dom";
import { api } from "../api/client";
import type { Investigation } from "../api/types";
import { summarize } from "../api/summary";
import { Card } from "../components/ui/Card";
import { Breadcrumbs } from "../components/Layout";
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
// as the checks list with a running indicator — not a fabricated per-module
// animation the API can't back. Plain-language names for the officer.
const STAGES = ["Domain registration", "Traffic routing", "Security certificate",
  "Website content", "Linked addresses", "Software & services", "Risk scoring"];

const TABS = ["Overview", "Website", "Domain", "Network", "Subdomains",
  "Policies", "Products", "Redirects", "Risk", "Audit"] as const;
export type Tab = typeof TABS[number];

// Officer-facing tab labels (the internal keys above stay stable).
const TAB_LABELS: Record<Tab, string> = {
  Overview: "Overview",
  Website: "Website",
  Domain: "Registration",
  Network: "Hosting & traffic",
  Subdomains: "Linked addresses",
  Policies: "Policies",
  Products: "Pricing",
  Redirects: "Link path",
  Risk: "Risk & decision",
  Audit: "Activity log",
};

// Decision draft, held at the report level so switching tabs to double-check
// evidence and coming back does NOT lose a half-typed note (the decision panel
// is not a one-way door).
export interface DecisionDraft { choice: string | null; note: string }

export function InvestigationReport() {
  const { id = "" } = useParams();
  const [inv, setInv] = useState<Investigation | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [tab, setTab] = useState<Tab>("Overview");
  const [draft, setDraft] = useState<DecisionDraft>({ choice: null, note: "" });

  // A different investigation resets the tab + any in-progress decision draft.
  useEffect(() => { setTab("Overview"); setDraft({ choice: null, note: "" }); }, [id]);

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
      <Breadcrumbs items={[
        { label: "Investigations", to: "/investigations" },
        { label: inv.domain || inv.input_url },
      ]} />
      <InvestigationHeader inv={inv} summary={summarize(inv)} />
      <div className="mt-5">
        <Card title="This investigation could not be completed">
          <p className="text-sm text-ink">{inv.failure_reason || "The reason is unknown."}</p>
        </Card>
      </div>
    </div>
  );

  const summary = summarize(inv);
  return (
    <div>
      <Breadcrumbs items={[
        { label: "Investigations", to: "/investigations" },
        { label: inv.domain || inv.input_url },
        { label: TAB_LABELS[tab] },
      ]} />
      <InvestigationHeader inv={inv} summary={summary} />

      <nav className="mt-5 flex flex-wrap gap-1 border-b border-line">
        {TABS.map((t) => (
          <button key={t} onClick={() => setTab(t)}
            className={`-mb-px border-b-2 px-3 py-2 text-sm font-medium transition ${
              tab === t ? "border-brand-purple text-brand-purple"
                : "border-transparent text-muted hover:text-ink"}`}>
            {TAB_LABELS[t]}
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
          <DecisionPanel inv={inv} onRecorded={setInv}
            draft={draft} onDraftChange={setDraft} onReviewEvidence={setTab} /></>}
        {tab === "Audit" && <AuditTimeline inv={inv} />}
      </div>
    </div>
  );
}

function Progress({ inv }: { inv: Investigation }) {
  return (
    <div>
      <Breadcrumbs items={[
        { label: "Investigations", to: "/investigations" },
        { label: inv.domain || inv.input_url },
      ]} />
      <InvestigationHeader inv={inv} summary={summarize(inv)} />
      <div className="mt-5">
        <Card title="Checking this website…"
          sub="Refreshing every 2 seconds. This can take up to a minute while the site is reviewed.">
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
            All checks run together, so they're shown in progress at once rather than as a
            step-by-step sequence.
          </p>
        </Card>
      </div>
    </div>
  );
}
