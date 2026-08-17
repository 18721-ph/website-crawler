import { useState } from "react";
import type { DiscoveredPolicy, Investigation, PolicyResult } from "../../api/types";
import { POLICY_TYPES } from "../../api/summary";
import { Card, Empty } from "../ui/Card";
import { PolicyStatusBadge } from "../ui/StatusBadge";
import { POLICY_NAME, confidenceLabel, discoveredLabel } from "../../lib/labels";

// Card-per-policy. "Confirmed" means the page was fetched AND its content matched
// (§5.2) — never inferred from a link, a URL slug, or a title. Contextual signals
// feed CONFIDENCE and let the officer click through, but never flip the status.
export function PolicyResults({ inv }: { inv: Investigation }) {
  const policies = inv.crawl?.policies;
  if (!policies) return <Card title="Policy pages"><Empty>No website data.</Empty></Card>;
  const discovered = inv.crawl?.discovered_policies ?? [];
  return (
    <>
      <Card title="Required policy pages"
        sub="Each is marked confirmed only if we opened the page and read matching content — never just because a link, URL, or title says so.">
        <div className="grid gap-3 sm:grid-cols-2">
          {POLICY_TYPES.map((t) => (
            <PolicyCard key={t} label={POLICY_NAME[t]} p={policies[t]} />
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

function PolicyCard({ label, p }: { label: string; p?: PolicyResult }) {
  const [open, setOpen] = useState(false);
  if (!p) return null;
  const hasEvidence = !!(p.excerpt || p.fetch || p.unverified_reason);
  return (
    <div className="rounded-xl border border-line p-4">
      <div className="flex items-center justify-between gap-2">
        <span className="text-sm font-semibold text-ink">{label}</span>
        <PolicyStatusBadge status={p.status} reason={p.unverified_reason} />
      </div>

      {/* Always show the URL actually checked (clickable), and the confidence. */}
      <CheckedLink url={p.link_url} />
      {p.status !== "not_found" && (
        <div className="mt-1 text-[11px] text-muted"
          title="How sure we are this is the right page (anchor text, URL, title and content combined). It does NOT by itself confirm the policy — only content does.">
          Confidence: {confidenceLabel(p.confidence)}
          {p.probed && " · found by trying a common address"}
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
          {p.link_text && <div>Link on their site: <span className="break-all">{p.link_text}</span></div>}
          {p.fetch && <>
            <div>We opened: <span className="break-all font-mono">{p.fetch.final_url}</span>
              {" "}<span title={`HTTP status ${p.fetch.http_status}`}>(server responded {p.fetch.http_status})</span></div>
            <div title={p.fetch.content_signals.length ? `Matched: ${p.fetch.content_signals.join(", ")}` : undefined}>
              How well the page content matched: <b>{Math.round((p.fetch.signal_score ?? 0) * 100)}%</b>
            </div>
          </>}
          {p.unverified_reason === "guard_blocked" &&
            <div className="text-sev-high">The link pointed to an internal/private address and was refused for safety.</div>}
          {p.excerpt && <div className="mt-1 rounded bg-page p-2 italic text-ink">"{p.excerpt}…"</div>}
        </div>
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
