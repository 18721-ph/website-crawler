// Officer-facing wording — the SINGLE source of truth for display language.
//
// The audience is a compliance/KYC officer, not an engineer. Technical terms are
// TRANSLATED to what they mean for a compliance decision, never removed — the
// underlying evidence still shows, just explained. Components import strings from
// here rather than hardcoding jargon, so wording stays consistent and is easy to
// adjust in ONE place.
//
// This is DISPLAY ONLY. It never renames an API field, a schema key, or a status
// enum value (whois, ssl, verified, link_dead, unverified_checks, …) — those stay
// exactly as the data layer defines them; we only change what the officer reads.
//
// A short `label` is what shows on the badge/heading; `tip` is the fuller,
// precise wording (shown on hover) for anyone who wants the detail.

export type Tone = "ok" | "warn" | "bad" | "unverified" | "neutral";

export interface Display { label: string; tip?: string; tone?: Tone }

// --- Section / module headings (jargon → plain) ----------------------------
export const SECTION = {
  whois: "Domain registration details",
  whoisShort: "Domain registration",
  dns: "Where this website's traffic is directed",
  dnsShort: "Traffic routing (DNS)",
  ssl: "Website security certificate",
  subdomains: "Other web addresses linked to this website",
  subdomainsShort: "Linked web addresses",
  redirects: "Where this link actually leads",
  tech: "Software and services this website uses",
  policies: "Policy pages",
  pricing: "Pricing & products",
  risk: "Risk assessment",
  audit: "Activity log",
} as const;

// --- Header summary stat labels (compact label + hover tip) -----------------
export const STAT = {
  score: { label: "Risk score", tip: "Automated risk score out of 100." },
  age: { label: "Website age", tip: "How long this website has existed (domain registration age)." },
  ssl: { label: "Security certificate", tip: "The website's security (SSL/TLS) certificate." },
  policies: { label: "Policy pages", tip: "How many required policy pages we could confirm by reading them." },
  redirect: { label: "Destination", tip: "Whether this link stays on the expected website or sends visitors elsewhere." },
  subdomains: { label: "Linked addresses", tip: "Other web addresses linked to this same website." },
} as const;

// --- General glossary (for tooltips / reference) ----------------------------
// A plain-language explanation per technical term. Extend as needed.
export const TERMS: Record<string, string> = {
  whois: "Domain registration details — who registered this website's address and when.",
  domain_age: "How long this website has existed.",
  dns: "Where this website's traffic is directed (its DNS records).",
  ssl: "The website's security certificate (SSL/TLS) — proves the site is who it says it is and encrypts traffic.",
  subdomains: "Other web addresses linked to this same website.",
  redirect_chain: "Where this link actually leads to, step by step.",
  tech_stack: "The software and services this website is built with.",
  nameservers: "The servers that tell the internet where to find this domain.",
  hard_flag: "A serious, confirmed issue.",
  unverified_checks: "Items we couldn't confirm automatically — they need manual review, and were never counted as a clean pass.",
  note_required: "Please explain why you're going against the recommendation.",
  privacy_protected: "The registration owner's details are hidden behind a privacy service.",
  chain_valid: "The certificate traces back to a trusted authority.",
  bot_challenge: "The website blocked our automated checks (a bot challenge).",
  cache: "Reusing a check run within the last 24 hours instead of re-running it.",
};

// --- Risk level (band) ------------------------------------------------------
export function bandLabel(band?: string | null): Display {
  switch (band) {
    case "high": return { label: "High risk", tone: "bad" };
    case "medium": return { label: "Medium risk", tone: "warn" };
    case "low": return { label: "Low risk", tone: "ok" };
    default: return { label: "Risk level —", tone: "neutral" };
  }
}

// --- Investigation lifecycle status -----------------------------------------
export function investigationStatus(status?: string): Display {
  switch (status) {
    case "done": return { label: "Complete", tone: "ok" };
    case "failed": return { label: "Failed", tone: "bad" };
    case "running": return { label: "In progress", tone: "warn" };
    case "pending": return { label: "Queued", tone: "warn" };
    default: return { label: status ?? "—", tone: "neutral" };
  }
}

// --- Recommendation ---------------------------------------------------------
export function recommendationLabel(rec?: string | null): string {
  switch (rec) {
    case "approve": return "Approve";
    case "review": return "Review manually";
    case "reject": return "Reject";
    default: return rec ? rec : "—";
  }
}

// --- Module-level status (found / not_found / blocked / error / …) ----------
// "Could not confirm" states are DELIBERATELY a distinct tone (unverified) from
// a clean pass — softer wording must never read the same as "confirmed, no issue".
export function moduleStatus(status?: string): Display {
  switch (status) {
    case "found": return { label: "Found", tone: "ok", tip: "We retrieved this information." };
    case "not_found": return { label: "Not found", tone: "warn", tip: "Not found on the website." };
    case "redacted": return { label: "Owner hidden", tone: "warn", tip: TERMS.privacy_protected };
    case "blocked": return { label: "Could not confirm — needs review", tone: "unverified",
      tip: "The website blocked our automated checks. Needs manual review — this is NOT a clean pass." };
    case "error": return { label: "Could not confirm — needs review", tone: "unverified",
      tip: "A technical problem prevented this check. Needs manual review — this is NOT a clean pass." };
    case "skipped": return { label: "Not checked", tone: "unverified", tip: "This check was not run." };
    default: return { label: status ?? "—", tone: "neutral" };
  }
}

// --- Policy status — the §5.2 distinctions, each kept separate ---------------
export function policyStatus(status?: string, reason?: string | null): Display {
  switch (status) {
    case "verified":
      return { label: "Confirmed", tone: "ok", tip: "Confirmed — we fetched and read the actual page." };
    case "not_found":
      return { label: "Not found", tone: "warn", tip: "Not found on the website." };
    case "link_dead":
      return { label: "Link doesn't work", tone: "bad", tip: "The link on their site doesn't work (dead link)." };
    case "link_irrelevant_content":
      return { label: "Page doesn't match", tone: "bad",
        tip: "A link exists, but the page doesn't match what it claims to be." };
    case "blocked":
      return { label: "Could not confirm — needs review", tone: "unverified",
        tip: "The website blocked us from reading this page. Needs manual review — NOT a clean pass." };
    case "link_found_unverified":
      return reason === "guard_blocked"
        ? { label: "Could not confirm — needs review", tone: "unverified",
            tip: "The link points to an internal/private address and was refused for safety. Needs manual review." }
        : { label: "Could not confirm — needs review", tone: "unverified",
            tip: "A link exists but we couldn't fetch the page. Needs manual review — NOT a clean pass." };
    default:
      return { label: status ?? "—", tone: "neutral" };
  }
}

export const POLICY_NAME: Record<string, string> = {
  privacy: "Privacy policy",
  terms: "Terms of service",
  refund_return: "Refund / return policy",
  shipping: "Shipping policy",
  cookie: "Cookie policy",
};

// v1.6 document-type registry (schema §5.2.2) → plain names. A page's document
// TYPE is what it IS; it is separate from the five required compliance slots.
export const DOCUMENT_TYPE_LABEL: Record<string, string> = {
  privacy_policy: "Privacy policy",
  privacy_choices: "Privacy choices / opt-out",
  terms: "Terms of service",
  refund_return: "Refund / return policy",
  shipping_delivery: "Shipping / delivery policy",
  cookie: "Cookie policy",
  subscription_terms: "Subscription terms",
  sms_terms: "SMS / messaging terms",
  accessibility: "Accessibility",
  legal_notice: "Legal notice",
  other_legal: "Other legal / policy page",
};

export function documentTypeLabel(type?: string | null): string {
  if (!type) return "";
  return DOCUMENT_TYPE_LABEL[type] ?? type.replace(/_/g, " ");
}

// Plain names for the OTHER policy/legal pages found beyond the five required
// (crawl.discovered_policies). v1.6: `type` is a document-type from the registry
// above; fall back to the older best-guess labels, then a de-underscored string.
export const DISCOVERED_POLICY_LABEL: Record<string, string> = {
  aml_kyc: "Anti-money laundering / KYC",
  acceptable_use: "Acceptable use",
  accessibility: "Accessibility",
  dispute_resolution: "Dispute resolution",
  store_credit: "Store credit terms",
  disclaimer: "Disclaimer",
  community_guidelines: "Community guidelines",
  warranty: "Warranty",
  security: "Security / responsible disclosure",
  modern_slavery: "Modern slavery statement",
  intellectual_property: "Intellectual property",
  data_protection: "Data protection",
  anti_bribery: "Anti-bribery / anti-corruption",
  other_legal: "Other legal / policy page",
};

export function discoveredLabel(type: string): string {
  return DISCOVERED_POLICY_LABEL[type] ?? DOCUMENT_TYPE_LABEL[type] ?? type.replace(/_/g, " ");
}

// v1.6: why a candidate was rejected / penalised (schema §5.2.3) → officer wording.
export function candidateRejection(reason?: string | null): string {
  if (!reason) return "";
  if (reason === "privacy_choices_not_primary_privacy")
    return "This is a privacy choices / opt-out page, not the main privacy policy.";
  if (reason.startsWith("topic_mismatch"))
    return "The page's main topic read as a different policy — accepted only as a fallback.";
  const map: Record<string, string> = {
    content_did_not_verify: "The page content didn't match this policy.",
    link_dead: "The link didn't work (dead or error page).",
    guard_blocked: "The link pointed to an internal/private address — refused for safety.",
    fetch_error: "We couldn't fetch this page.",
    link_found_unverified: "We couldn't fetch this page.",
  };
  return map[reason] ?? reason.replace(/_/g, " ");
}

// Provenance of a chosen/attempted candidate → plain words.
export function sourceLabel(source?: string | null): string {
  const map: Record<string, string> = {
    footer: "footer link", nav: "menu link", body: "page link",
    policy_index: "policy index page", probe: "common address (guessed)",
  };
  return source ? (map[source] ?? source.replace(/_/g, " ")) : "";
}

// Confidence → short plain phrase (for the graded 0–1 signal alongside status).
export function confidenceLabel(c: number | null | undefined): string {
  if (c == null) return "";
  const pct = Math.round(c * 100);
  const word = c >= 0.75 ? "strong" : c >= 0.5 ? "moderate" : c >= 0.25 ? "weak" : "very weak";
  return `${pct}% · ${word}`;
}

// --- SSL certificate problems (jargon → plain) ------------------------------
export function sslProblem(problem: string): Display {
  const map: Record<string, string> = {
    expired: "Security certificate has expired",
    self_signed: "Certificate wasn't issued by a trusted authority",
    hostname_mismatch: "Certificate doesn't match this website's address",
    untrusted_chain: "Certificate's trust chain couldn't be verified",
    weak_protocol: "Uses an outdated, insecure security protocol",
  };
  return { label: map[problem] ?? problem.replace(/_/g, " "), tone: "bad", tip: `Technical: ${problem}` };
}

// --- Redirect verdicts ------------------------------------------------------
export const REDIRECT = {
  offsite: { label: "Sends visitors to a different website than expected", tone: "bad" as Tone },
  onsite: { label: "Stays on the expected website", tone: "ok" as Tone },
  hopBlocked: { label: "Blocked — pointed to an internal address", tone: "bad" as Tone,
    tip: "This hop resolved to a private/internal address and was refused by the safety guard." },
  hopAllowed: { label: "Allowed", tone: "ok" as Tone },
};

// --- Website-age tag --------------------------------------------------------
export function websiteAge(days: number | null | undefined): Display | null {
  if (days == null) return null;
  if (days < 90) return { label: `Very new · ${days} days old`, tone: "bad",
    tip: "This website was registered very recently — a common trait of throwaway/fraudulent sites." };
  if (days < 365) return { label: `Under a year · ${days} days old`, tone: "warn",
    tip: "This website is less than a year old." };
  return { label: `Established · ${Math.floor(days / 365)}y ${days % 365}d`, tone: "ok",
    tip: "This website has existed for over a year." };
}
