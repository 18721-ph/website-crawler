import { useState } from "react";
import type { Investigation } from "../../api/types";
import type { DecisionDraft, Tab } from "../../pages/InvestigationReport";
import { api } from "../../api/client";
import { Card } from "../ui/Card";
import { TERMS, recommendationLabel } from "../../lib/labels";

const REC_TO_DECISION: Record<string, string> = {
  approve: "approved", review: "escalated", reject: "rejected",
};
const CHOICES = [
  { key: "approved", label: "Approve" },
  { key: "escalated", label: "Escalate" },
  { key: "rejected", label: "Reject" },
];

// Quick links back into the evidence tabs — the decision panel is NOT a one-way
// door: the officer can jump out to double-check something and come back with
// their half-typed note intact (the draft lives at the report level).
const REVIEW_LINKS: Array<{ key: Tab; label: string }> = [
  { key: "Overview", label: "Overview" },
  { key: "Policies", label: "Policies" },
  { key: "Domain", label: "Registration" },
  { key: "Network", label: "Hosting & traffic" },
  { key: "Redirects", label: "Link path" },
];

// Mirrors record_decision() exactly: the note becomes required precisely when
// the choice contradicts risk.recommendation, with a visible override warning
// BEFORE submission — not a rejected request after.
export function DecisionPanel({ inv, onRecorded, draft, onDraftChange, onReviewEvidence }:
  {
    inv: Investigation;
    onRecorded: (updated: Investigation) => void;
    draft: DecisionDraft;
    onDraftChange: (d: DecisionDraft) => void;
    onReviewEvidence: (tab: Tab) => void;
  }) {
  const rec = inv.risk?.recommendation;
  const existing = inv.risk?.officer_decision;
  const { choice, note } = draft;
  const setChoice = (c: string) => onDraftChange({ ...draft, choice: c });
  const setNote = (n: string) => onDraftChange({ ...draft, note: n });
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  if (existing?.decision) {
    return (
      <Card title="Officer decision">
        <p className="text-sm text-ink">
          Recorded: <b className="capitalize">{existing.decision}</b>
          {existing.overrides_recommendation && " (overrode the recommendation)"}.
        </p>
        {existing.note && <p className="mt-1 text-sm text-muted">Note: "{existing.note}"</p>}
        <p className="mt-1 text-xs text-muted">By {existing.decided_by}. The automated score can't be changed.</p>
      </Card>
    );
  }

  const contradicts = choice != null && rec != null && REC_TO_DECISION[rec] !== choice;

  async function submit() {
    setErr(null);
    if (!choice) return;
    if (contradicts && !note.trim()) {
      setErr(TERMS.note_required);
      return;
    }
    setBusy(true);
    const res = await api.recordDecision(inv.id, choice, note.trim() || null);
    setBusy(false);
    if (res.ok) onRecorded(res.data);
    else setErr((res.data as { error?: { message: string } })?.error?.message || "Could not record the decision.");
  }

  return (
    <Card title="Your decision"
      sub="Record your decision for this merchant. A note is required if you disagree with the recommendation.">
      {/* Not a one-way door: jump back to any evidence, then return here. */}
      <div className="mb-4 flex flex-wrap items-center gap-2 rounded-lg bg-page px-3 py-2 text-xs text-muted">
        <span>Want to double-check something first?</span>
        {REVIEW_LINKS.map((l) => (
          <button key={l.key} onClick={() => onReviewEvidence(l.key)}
            className="rounded-full bg-white px-2.5 py-1 font-semibold text-brand-purple hover:bg-brand-purple-soft">
            {l.label}
          </button>
        ))}
        <span className="text-muted/80">— your note is kept.</span>
      </div>

      <div className="flex flex-wrap gap-2">
        {CHOICES.map((c) => (
          <button key={c.key} onClick={() => setChoice(c.key)}
            className={`rounded-full border px-5 py-2.5 text-sm font-semibold transition ${
              choice === c.key
                ? "border-brand-purple bg-brand-purple text-white"
                : "border-line text-brand-purple hover:bg-brand-purple-soft"}`}>
            {c.label}
          </button>
        ))}
      </div>

      {choice && (
        <div className="mt-4">
          {contradicts && (
            <div className="mb-2 rounded-lg bg-sev-med-soft px-3 py-2 text-sm text-sev-med">
              ⚠ This goes against the recommendation to <b>{recommendationLabel(rec)}</b>. {TERMS.note_required}
            </div>
          )}
          <label className="mb-1.5 block text-[13px] font-semibold text-ink">
            Note {contradicts ? "(required)" : "(optional)"}
          </label>
          <textarea value={note} onChange={(e) => setNote(e.target.value)}
            rows={3} placeholder="Reason for this decision…"
            className="w-full rounded-lg border border-line p-3 text-sm text-ink outline-none focus:border-brand-purple focus:ring-2 focus:ring-brand-purple-soft" />
        </div>
      )}

      {err && <div className="mt-3 rounded-lg bg-sev-high-soft px-3 py-2 text-sm text-sev-high">{err}</div>}

      <div className="mt-4">
        <button onClick={submit} disabled={!choice || busy}
          className="inline-flex items-center gap-2 rounded-full bg-brand-purple px-5 py-2.5 text-sm font-semibold text-white hover:bg-brand-purple-hover disabled:opacity-50">
          ✓ {busy ? "Submitting…" : "Submit decision"}
        </button>
      </div>
    </Card>
  );
}
