// Status badges preserve the schema's enum distinctions — crucially, the
// "couldn't verify" states (blocked / error / link_found_unverified) render
// visually DISTINCT from a clean pass, never collapsed to a generic ok/fail.

type Tone = "ok" | "warn" | "bad" | "unverified" | "neutral";

const TONES: Record<Tone, string> = {
  ok: "bg-sev-low-soft text-sev-low",
  warn: "bg-sev-med-soft text-sev-med",
  bad: "bg-sev-high-soft text-sev-high",
  unverified: "bg-unverified-soft text-unverified",
  neutral: "bg-brand-purple-soft text-brand-purple",
};

export function Badge({ tone, children }: { tone: Tone; children: React.ReactNode }) {
  return (
    <span className={`inline-flex items-center gap-1 rounded-full px-2.5 py-0.5 text-xs font-semibold ${TONES[tone]}`}>
      {children}
    </span>
  );
}

// Module-level status (found/not_found/redacted/blocked/error/skipped)
export function ModuleStatusBadge({ status }: { status?: string }) {
  const map: Record<string, [Tone, string]> = {
    found: ["ok", "found"],
    redacted: ["warn", "privacy-protected"],
    not_found: ["warn", "not found"],
    blocked: ["unverified", "could not verify · blocked"],
    error: ["unverified", "could not verify · error"],
    skipped: ["unverified", "skipped"],
  };
  const [tone, label] = map[status ?? ""] ?? ["neutral", status ?? "—"];
  return <Badge tone={tone}>{label}</Badge>;
}

// Policy status — the §5.2 distinctions, each kept separate.
export function PolicyStatusBadge({ status, reason }:
  { status?: string; reason?: string | null }) {
  switch (status) {
    case "verified": return <Badge tone="ok">verified</Badge>;
    case "not_found": return <Badge tone="warn">not found</Badge>;
    case "link_dead": return <Badge tone="bad">dead link</Badge>;
    case "link_irrelevant_content": return <Badge tone="bad">irrelevant content</Badge>;
    case "blocked": return <Badge tone="unverified">could not verify · blocked</Badge>;
    case "link_found_unverified":
      return <Badge tone="unverified">
        unverified · {reason === "guard_blocked" ? "points inward" : "could not fetch"}
      </Badge>;
    default: return <Badge tone="neutral">{status ?? "—"}</Badge>;
  }
}

export function BandBadge({ band }: { band?: string | null }) {
  const tone: Tone = band === "high" ? "bad" : band === "medium" ? "warn" : "ok";
  return <Badge tone={tone}>{band ?? "—"} risk</Badge>;
}
