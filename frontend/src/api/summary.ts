// Frontend-side selectors: derive the Layer-1 "executive summary" from the real
// nested Investigation record (no new backend endpoint). This is the thin
// transform the task calls for when the raw shape is awkward to consume directly.

import type { Investigation, PolicyResult } from "./types";

export const POLICY_TYPES = ["privacy", "terms", "refund_return", "shipping", "cookie"] as const;

export interface ExecutiveSummary {
  band: "low" | "medium" | "high" | null;
  score: number | null;
  recommendation: string | null;
  domainAgeDays: number | null;
  sslValid: boolean | null;      // true = found + no problems
  sslProblems: string[];
  policiesVerified: number;
  policiesTotal: number;
  policiesUnverified: number;    // couldn't-verify (distinct from failed)
  redirectedOffsite: boolean;
  subdomainCount: number;
  botBlocked: boolean;
  unverifiedChecks: string[];
}

function registrable(host: string): string {
  // cheap eTLD+1-ish for the offsite comparison; the backend already scored the
  // authoritative version, this is display-only.
  const parts = host.replace(/^www\./, "").split(".");
  return parts.length <= 2 ? parts.join(".") : parts.slice(-2).join(".");
}

export function isUnverifiable(p: PolicyResult | undefined): boolean {
  if (!p) return false;
  if (p.status === "blocked") return true;
  return p.status === "link_found_unverified";
}

export function summarize(inv: Investigation): ExecutiveSummary {
  const ssl = inv.ssl;
  const sslValid = ssl && ssl.status === "found" ? (ssl.problems || []).length === 0 : null;

  const policies = inv.crawl?.policies ?? {};
  let verified = 0, unverified = 0;
  for (const t of POLICY_TYPES) {
    const p = policies[t];
    if (!p) continue;
    if (p.status === "verified") verified++;
    else if (isUnverifiable(p)) unverified++;
  }

  let redirectedOffsite = false;
  if (inv.normalized_url && inv.final_url) {
    try {
      const a = registrable(new URL(inv.normalized_url).hostname);
      const b = registrable(new URL(inv.final_url).hostname);
      redirectedOffsite = a !== b;
    } catch { /* ignore */ }
  }

  return {
    band: inv.risk?.band ?? null,
    score: inv.risk?.score ?? null,
    recommendation: inv.risk?.recommendation ?? null,
    domainAgeDays: inv.whois?.domain_age_days ?? null,
    sslValid,
    sslProblems: ssl?.problems ?? [],
    policiesVerified: verified,
    policiesTotal: POLICY_TYPES.length,
    policiesUnverified: unverified,
    redirectedOffsite,
    subdomainCount: inv.subdomains?.items?.length ?? 0,
    botBlocked: inv.crawl?.bot_challenge_detected ?? false,
    unverifiedChecks: inv.risk?.unverified_checks ?? [],
  };
}
