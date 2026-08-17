import { useState } from "react";
import type { Investigation, PolicyResult } from "../../api/types";
import { POLICY_TYPES } from "../../api/summary";
import { Card, Empty } from "../ui/Card";
import { PolicyStatusBadge } from "../ui/StatusBadge";

const LABELS: Record<string, string> = {
  privacy: "Privacy policy", terms: "Terms of service",
  refund_return: "Refund / return", shipping: "Shipping", cookie: "Cookie policy",
};

// Card-per-policy, click through to the evidence of what was checked. Verified
// means content was fetched AND matched — never inferred from a link (§5.2).
export function PolicyResults({ inv }: { inv: Investigation }) {
  const policies = inv.crawl?.policies;
  if (!policies) return <Card title="Policies"><Empty>No crawl data.</Empty></Card>;
  return (
    <Card title="Policies" sub="Content-verified by fetching the linked page — never inferred from a link's presence">
      <div className="grid gap-3 sm:grid-cols-2">
        {POLICY_TYPES.map((t) => (
          <PolicyCard key={t} label={LABELS[t]} p={policies[t]} />
        ))}
      </div>
    </Card>
  );
}

function PolicyCard({ label, p }: { label: string; p?: PolicyResult }) {
  const [open, setOpen] = useState(false);
  if (!p) return null;
  const clickable = !!(p.link_url || p.excerpt || p.fetch);
  return (
    <div className="rounded-xl border border-line p-4">
      <div className="flex items-center justify-between gap-2">
        <span className="text-sm font-semibold text-ink">{label}</span>
        <PolicyStatusBadge status={p.status} reason={p.unverified_reason} />
      </div>
      {clickable && (
        <button onClick={() => setOpen(!open)}
          className="mt-2 text-xs font-semibold text-brand-purple">
          {open ? "▾ Hide evidence" : "▸ What was checked"}
        </button>
      )}
      {open && (
        <div className="mt-2 space-y-1 text-xs text-ink-2">
          {p.link_url
            ? <div>Link found: <span className="break-all font-mono">{p.link_text || p.link_url}</span></div>
            : <div>No candidate link was found on the site.</div>}
          {p.fetch && <>
            <div>Fetched: <span className="break-all font-mono">{p.fetch.final_url}</span> (HTTP {p.fetch.http_status})</div>
            <div>Content match score: <b>{p.fetch.signal_score}</b>
              {p.fetch.content_signals.length > 0 && <> · signals: {p.fetch.content_signals.join(", ")}</>}</div>
          </>}
          {p.unverified_reason === "guard_blocked" &&
            <div className="text-sev-high">Link resolved to a private/internal address — refused by the SSRF guard.</div>}
          {p.excerpt && <div className="mt-1 rounded bg-page p-2 italic text-ink">"{p.excerpt}…"</div>}
        </div>
      )}
    </div>
  );
}
