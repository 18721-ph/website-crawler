import { useState } from "react";
import type { Investigation } from "../../api/types";
import { api } from "../../api/client";
import { Card } from "../ui/Card";

const REC_TO_DECISION: Record<string, string> = {
  approve: "approved", review: "escalated", reject: "rejected",
};
const CHOICES = [
  { key: "approved", label: "Approve" },
  { key: "escalated", label: "Escalate" },
  { key: "rejected", label: "Reject" },
];

// Mirrors record_decision() exactly: the note becomes required precisely when
// the choice contradicts risk.recommendation, with a visible override warning
// BEFORE submission — not a rejected request after.
export function DecisionPanel({ inv, onRecorded }:
  { inv: Investigation; onRecorded: (updated: Investigation) => void }) {
  const rec = inv.risk?.recommendation;
  const existing = inv.risk?.officer_decision;
  const [choice, setChoice] = useState<string | null>(null);
  const [note, setNote] = useState("");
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
        <p className="mt-1 text-xs text-muted">By {existing.decided_by}. The automated score is immutable.</p>
      </Card>
    );
  }

  const contradicts = choice != null && rec != null && REC_TO_DECISION[rec] !== choice;

  async function submit() {
    setErr(null);
    if (!choice) return;
    if (contradicts && !note.trim()) {
      setErr("A note is required to override the recommendation.");
      return;
    }
    setBusy(true);
    const res = await api.recordDecision(inv.id, choice, note.trim() || null);
    setBusy(false);
    if (res.ok) onRecorded(res.data);
    else setErr((res.data as { error?: { message: string } })?.error?.message || "Could not record decision.");
  }

  return (
    <Card title="Officer decision"
      sub="A note is required when your decision overrides the automated recommendation.">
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
              ⚠ This overrides the automated recommendation of <b className="capitalize">{rec}</b>. A note is required.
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
