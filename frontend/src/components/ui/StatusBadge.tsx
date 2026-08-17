// Status badges preserve the schema's enum distinctions — crucially, the
// "couldn't verify" states render visually DISTINCT (the `unverified` tone) from
// a clean pass, never collapsed to a generic ok/fail. Plain-language wording and
// the fuller hover detail come from lib/labels (the single glossary source).

import type { Display, Tone } from "../../lib/labels";
import { bandLabel, moduleStatus, policyStatus } from "../../lib/labels";

const TONES: Record<Tone, string> = {
  ok: "bg-sev-low-soft text-sev-low",
  warn: "bg-sev-med-soft text-sev-med",
  bad: "bg-sev-high-soft text-sev-high",
  unverified: "bg-unverified-soft text-unverified",
  neutral: "bg-brand-purple-soft text-brand-purple",
};

export function Badge({ tone, title, children }:
  { tone: Tone; title?: string; children: React.ReactNode }) {
  return (
    <span title={title}
      className={`inline-flex items-center gap-1 rounded-full px-2.5 py-0.5 text-xs font-semibold ${TONES[tone]}`}>
      {children}
    </span>
  );
}

// Render a Display (label + tone + hover tip) from the glossary as a badge.
export function TermBadge({ d }: { d: Display }) {
  return <Badge tone={d.tone ?? "neutral"} title={d.tip}>{d.label}</Badge>;
}

// Module-level status (found/not_found/redacted/blocked/error/skipped)
export function ModuleStatusBadge({ status }: { status?: string }) {
  return <TermBadge d={moduleStatus(status)} />;
}

// Policy status — the §5.2 distinctions, each kept separate.
export function PolicyStatusBadge({ status, reason }:
  { status?: string; reason?: string | null }) {
  return <TermBadge d={policyStatus(status, reason)} />;
}

export function BandBadge({ band }: { band?: string | null }) {
  return <TermBadge d={bandLabel(band)} />;
}
