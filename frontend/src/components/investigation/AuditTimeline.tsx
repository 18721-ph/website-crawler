import type { AuditEvent, Investigation } from "../../api/types";
import { Card } from "../ui/Card";

// The append-only AuditLog is now exposed on the detail response as
// `audit_events` (H3), so this renders the REAL feed — every recorded action,
// who did it, when. If the field is somehow absent (an older/partial record),
// we fall back to a lifecycle derived from the record's timestamps.
const ACTION_LABELS: Record<string, string> = {
  created: "Investigation created",
  started: "Pipeline started",
  completed: "Investigation completed",
  failed: "Investigation failed",
  report_viewed: "Report viewed",
  decision_recorded: "Officer decision recorded",
  score_pushed_to_portal: "Score pushed to portal",
  ssrf_guard_tripped: "SSRF guard tripped",
};

export function AuditTimeline({ inv }: { inv: Investigation }) {
  const feed = inv.audit_events ?? [];
  if (feed.length === 0) return <DerivedTimeline inv={inv} />;

  return (
    <Card title="Audit timeline"
      sub="Append-only audit log for this investigation — who did what, and when.">
      <ol className="relative ml-2 border-l border-line">
        {feed.map((e) => (
          <li key={e.id} className="mb-4 ml-4">
            <span className="absolute -left-[7px] mt-1 h-3 w-3 rounded-full bg-brand-purple" />
            <div className="text-sm font-semibold text-ink">
              {ACTION_LABELS[e.action] ?? e.action}
            </div>
            <div className="text-xs text-muted">{fmt(e.created_at)} · {e.officer_id}</div>
            {describe(e) && (
              <div className="mt-0.5 break-words text-xs text-ink-2">{describe(e)}</div>
            )}
          </li>
        ))}
      </ol>
    </Card>
  );
}

function describe(e: AuditEvent): string | null {
  const d = (e.detail || {}) as Record<string, unknown>;
  switch (e.action) {
    case "created":
      return (d.input_url as string) || (d.domain as string) || null;
    case "report_viewed":
      return d.cache_hit ? "served from cache" : null;
    case "decision_recorded":
      return `${d.decision}${d.overrides_recommendation ? " · overrode recommendation" : ""}`;
    case "ssrf_guard_tripped":
      return (d.normalized_url as string) || "target resolved to a private address";
    default: {
      const keys = Object.keys(d);
      return keys.length
        ? keys.map((k) => `${k}: ${String(d[k])}`).join(" · ")
        : null;
    }
  }
}

// Fallback for records without an `audit_events` feed: derive from lifecycle
// timestamps + officer_decision on the record (the pre-H3 behaviour).
function DerivedTimeline({ inv }: { inv: Investigation }) {
  const events: Array<{ when: string | null; label: string; detail?: string }> = [
    { when: inv.created_at, label: "Investigation created", detail: inv.input_url },
    { when: inv.started_at, label: "Pipeline started" },
  ];
  if (inv.ssrf_blocked)
    events.push({ when: inv.finished_at, label: "SSRF guard tripped", detail: "target resolved to a private address" });
  events.push({
    when: inv.finished_at,
    label: inv.status === "done" ? "Investigation completed"
      : inv.status === "failed" ? "Investigation failed" : "In progress",
    detail: inv.failure_reason || undefined,
  });
  const od = inv.risk?.officer_decision;
  if (od?.decision)
    events.push({
      when: od.decided_at, label: `Officer decision: ${od.decision}`,
      detail: `by ${od.decided_by}${od.overrides_recommendation ? " · overrode recommendation" : ""}${od.note ? ` — "${od.note}"` : ""}`,
    });

  return (
    <Card title="Audit timeline"
      sub="Lifecycle derived from this record (no audit feed available).">
      <ol className="relative ml-2 border-l border-line">
        {events.filter((e) => e.when).map((e, i) => (
          <li key={i} className="mb-4 ml-4">
            <span className="absolute -left-[7px] mt-1 h-3 w-3 rounded-full bg-brand-purple" />
            <div className="text-sm font-semibold text-ink">{e.label}</div>
            <div className="text-xs text-muted">{fmt(e.when!)}</div>
            {e.detail && <div className="mt-0.5 break-words text-xs text-ink-2">{e.detail}</div>}
          </li>
        ))}
      </ol>
    </Card>
  );
}

function fmt(iso: string) { try { return new Date(iso).toLocaleString(); } catch { return iso; } }
