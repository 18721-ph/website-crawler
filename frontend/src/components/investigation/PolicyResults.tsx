import { useState } from "react";
import type { DiscoveredPolicy, Investigation, PolicyCandidate, PolicyResult } from "../../api/types";
import { POLICY_TYPES } from "../../api/summary";
import { Card, Empty } from "../ui/Card";
import { PolicyStatusBadge } from "../ui/StatusBadge";
import { POLICY_NAME, confidenceLabel, discoveredLabel, documentTypeLabel,
  candidateRejection, sourceLabel } from "../../lib/labels";

// The document type we EXPECT each required slot to resolve to. When the chosen
// page's detected type differs (a chrome-diluted fallback), we flag it so the
// officer knows the match was topic-ambiguous — see the candidate trace.
const EXPECTED_DOCTYPE: Record<string, string> = {
  privacy: "privacy_policy", terms: "terms", refund_return: "refund_return",
  shipping: "shipping_delivery", cookie: "cookie",
};

// Card-per-policy. "Confirmed" means the page was fetched AND its content matched
// (§5.2) — never inferred from a link, a URL slug, or a title. Contextual signals
// feed CONFIDENCE and let the officer click through, but never flip the status.
export function PolicyResults({ inv }: { inv: Investigation }) {
  const policies = inv.crawl?.policies;
  if (!policies) return <Card title="Policy pages"><Empty>No website data.</Empty></Card>;
  const discovered = inv.crawl?.discovered_policies ?? [];
  const crawlerVersion = inv.crawl?.crawler_version;
  return (
    <>
      <Card title="Required policy pages"
        sub="Each is marked confirmed only if we opened the page and read matching content — never just because a link, URL, or title says so.">
        <div className="grid gap-3 sm:grid-cols-2">
          {POLICY_TYPES.map((t) => (
            <PolicyCard key={t} type={t} label={POLICY_NAME[t]} p={policies[t]} />
          ))}
        </div>
      </Card>

      {discovered.length > 0 && (
        <Card title="Other policies found"
          sub="Additional legal/policy pages this site links to, beyond the required set. Informational — not part of the risk score.">
          <div className="grid gap-3 sm:grid-cols-2">
            {discovered.map((d, i) => <DiscoveredCard key={i} d={d} />)}
          </div>
        </Card>
      )}

      {crawlerVersion && (
        <div className="text-right text-[10px] text-muted"
          title="Version of the crawler that produced these results (for support/diagnostics).">
          Crawler {crawlerVersion}
        </div>
      )}
    </>
  );
}

// The actual URL that was checked — clickable, opens in a new tab, so an officer
// can confirm it themselves. Shown for every result that has one.
function CheckedLink({ url }: { url: string | null }) {
  if (!url) return null;
  return (
    <a href={url} target="_blank" rel="noopener noreferrer"
      className="mt-1 block break-all text-xs font-medium text-brand-purple hover:underline">
      {url} ↗
    </a>
  );
}

function PolicyCard({ type, label, p }: { type: string; label: string; p?: PolicyResult }) {
  const [open, setOpen] = useState(false);
  if (!p) return null;
  const candidates = p.candidates ?? [];
  const hasEvidence = !!(p.excerpt || p.fetch || p.unverified_reason ||
    p.evidence?.length || candidates.length);
  // A chosen page whose detected type differs from what this slot should be is a
  // topic-ambiguous fallback — worth flagging (e.g. a return page buried under a
  // cookie-consent banner). Only meaningful once a page was actually selected.
  const mismatch = p.status === "verified" && p.document_type &&
    EXPECTED_DOCTYPE[type] && p.document_type !== EXPECTED_DOCTYPE[type];
  return (
    <div className="rounded-xl border border-line p-4">
      <div className="flex items-center justify-between gap-2">
        <span className="text-sm font-semibold text-ink">{label}</span>
        <PolicyStatusBadge status={p.status} reason={p.unverified_reason} />
      </div>

      {mismatch && (
        <div className="mt-1 inline-block rounded bg-sev-med/10 px-2 py-0.5 text-[11px] font-medium text-sev-med"
          title="We opened this page and its content matched — but its main topic read as a different policy type, so it was accepted only as a best-available fallback. Check it yourself.">
          Detected as: {documentTypeLabel(p.document_type)} — topic-ambiguous, review
        </div>
      )}

      {/* Always show the URL actually checked (clickable), and the confidence. */}
      <CheckedLink url={p.link_url} />
      {p.status !== "not_found" && (
        <div className="mt-1 text-[11px] text-muted"
          title="How sure we are this is the right page (anchor text, URL, title and content combined). It does NOT by itself confirm the policy — only content does.">
          Confidence: {confidenceLabel(p.confidence)}
          {p.source && ` · via ${sourceLabel(p.source)}`}
        </div>
      )}

      {hasEvidence && (
        <button onClick={() => setOpen(!open)}
          className="mt-2 text-xs font-semibold text-brand-purple">
          {open ? "▾ Hide details" : "▸ Why this result"}
        </button>
      )}
      {open && (
        <div className="mt-2 space-y-1 text-xs text-ink-2">
          {p.document_type && <div>Detected document type: <b>{documentTypeLabel(p.document_type)}</b></div>}
          {p.link_text && <div>Link on their site: <span className="break-all">{p.link_text}</span></div>}
          {p.fetch && <>
            <div>We opened: <span className="break-all font-mono">{p.fetch.final_url}</span>
              {" "}<span title={`HTTP status ${p.fetch.http_status}`}>(server responded {p.fetch.http_status})</span></div>
            <div title={p.fetch.content_signals.length ? `Matched: ${p.fetch.content_signals.join(", ")}` : undefined}>
              How well the page content matched: <b>{Math.round((p.fetch.signal_score ?? 0) * 100)}%</b>
            </div>
          </>}
          {p.evidence && p.evidence.length > 0 && (
            <div>Evidence: <span className="text-ink">{p.evidence.join("; ")}</span></div>
          )}
          {p.unverified_reason === "guard_blocked" &&
            <div className="text-sev-high">The link pointed to an internal/private address and was refused for safety.</div>}
          {p.excerpt && <div className="mt-1 rounded bg-page p-2 italic text-ink">"{p.excerpt}…"</div>}
          {candidates.length > 0 && <CandidateTrace candidates={candidates} />}
        </div>
      )}
    </div>
  );
}

// The per-candidate trace (schema §5.2.3) — every page we considered for this slot
// and why it won or lost. This is what makes "why did it say Terms?" answerable.
function CandidateTrace({ candidates }: { candidates: PolicyCandidate[] }) {
  const [show, setShow] = useState(false);
  return (
    <div className="mt-1 border-t border-line pt-1">
      <button onClick={() => setShow(!show)} className="text-[11px] font-semibold text-brand-purple">
        {show ? "▾ Hide" : "▸ Show"} pages considered ({candidates.length})
      </button>
      {show && (
        <ul className="mt-1 space-y-1.5">
          {candidates.map((c, i) => (
            <li key={i} className={`rounded border p-1.5 ${c.selected ? "border-sev-low bg-sev-low/5" : "border-line"}`}>
              <div className="flex items-center justify-between gap-2">
                <span className="break-all font-mono text-[11px] text-ink-2">{c.anchor || c.url}</span>
                {c.selected
                  ? <span className="shrink-0 text-[10px] font-bold text-sev-low">✓ chosen</span>
                  : <span className="shrink-0 text-[10px] text-muted">rejected</span>}
              </div>
              <div className="text-[10px] text-muted">
                {sourceLabel(c.source)}
                {c.http_status != null && ` · HTTP ${c.http_status}`}
                {c.document_type && ` · looks like: ${documentTypeLabel(c.document_type)}`}
              </div>
              {!c.selected && c.rejection_reason && (
                <div className="text-[10px] text-ink-2">{candidateRejection(c.rejection_reason)}</div>
              )}
              {(c.redirect_chain?.length ?? 0) > 1 && (
                <div className="text-[10px] text-muted">redirected {c.redirect_chain!.length} hops → {c.final_url}</div>
              )}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function DiscoveredCard({ d }: { d: DiscoveredPolicy }) {
  return (
    <div className="rounded-xl border border-line p-4">
      <div className="flex items-center justify-between gap-2">
        <span className="text-sm font-semibold text-ink">{discoveredLabel(d.type)}</span>
        <span className="text-[11px] text-muted">{confidenceLabel(d.confidence)}</span>
      </div>
      {d.title && <div className="mt-0.5 text-xs text-ink-2">{d.title}</div>}
      <CheckedLink url={d.url} />
    </div>
  );
}
