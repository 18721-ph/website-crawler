// Types mirror investigation-schema.md — the ACTUAL current API response (the
// full nested Investigation record), not any wishlist summary shape. Fields are
// optional/loose where the pipeline may leave them null.

export type ModuleStatus =
  | "found" | "not_found" | "redacted" | "blocked" | "error" | "skipped";

export type PolicyStatus =
  | "verified" | "link_dead" | "link_irrelevant_content"
  | "link_found_unverified" | "not_found" | "blocked";

// v1.6: per-candidate debug trace (schema §5.2.3) — answers "why this / why not that?"
export interface PolicyCandidate {
  url: string;
  source: string;                // footer | nav | body | policy_index | probe
  anchor: string;
  rank: number;
  final_url?: string | null;
  http_status?: number | null;
  redirect_chain?: Array<{ url: string; http_status: number | null; ssrf_verdict?: string }>;
  title?: string | null;
  headings?: string[];
  document_type?: string | null;
  policy_scores?: Record<string, number>;
  evidence?: string[];
  selected?: boolean;
  rejection_reason?: string | null;
}

export interface PolicyResult {
  status: PolicyStatus;
  confidence: number;            // v1.5: 0–1 blended multi-signal score
  link_url: string | null;       // v1.5: the URL actually checked (any attempted status)
  link_text: string | null;
  document_type?: string | null; // v1.6: page's primary document type (registry, §5.2.2)
  source?: string | null;        // v1.6: provenance of the chosen candidate
  evidence?: string[];           // v1.6: signals behind the document type
  candidates?: PolicyCandidate[];// v1.6: full per-candidate trace
  unverified_reason: "guard_blocked" | "fetch_error" | null;
  probed?: boolean;
  fetch: {
    http_status: number;
    final_url: string;
    content_length: number;
    content_signals: string[];
    signal_score: number;        // content-only relevance (decides `verified`)
  } | null;
  excerpt: string | null;
}

export interface DiscoveredPolicy {
  type: string;
  url: string;
  title: string | null;
  confidence: number;
}

export interface RiskIndicator {
  rule_key: string;
  weight: number;
  explanation: string;
}

export interface Risk {
  ruleset_version: number;
  score: number;
  band: "low" | "medium" | "high";
  indicators: RiskIndicator[];
  unverified_checks: string[];
  band_recommendation: string;
  hard_flag_recommendation: string;
  unverified_recommendation: string;
  recommendation: "approve" | "review" | "reject";
  officer_decision: {
    decision: "approved" | "rejected" | "escalated" | null;
    decided_by: string | null;
    decided_at: string | null;
    overrides_recommendation: boolean;
    note: string | null;
  };
}

export interface Investigation {
  id: string;
  schema_version: string;
  officer_id: string;
  merchant_id: string | null;
  source: string;
  status: "pending" | "running" | "done" | "failed";
  failure_reason: string | null;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  input_url: string;
  normalized_url: string | null;
  domain: string | null;
  final_url: string | null;
  ssrf_blocked: boolean;
  redirect_chain: Array<{
    url: string; http_status: number | null; ip: string | null;
    ssrf_verdict: "allowed" | "blocked";
  }>;
  resolved_ips: { hostname: string; addresses: string[]; resolved_at: string } | null;
  robots_txt: unknown;
  whois: {
    status: ModuleStatus; protocol_used?: string; registration_date: string | null;
    updated_date: string | null; expiry_date: string | null; registrar: string | null;
    nameservers: string[]; privacy_protected: boolean; domain_age_days: number | null;
    raw_excerpt?: string | null;
  } | null;
  dns: {
    status: ModuleStatus; a_aaaa_source?: string;
    records: Record<string, string[]>; lookup_errors?: Record<string, string>;
  } | null;
  ssl: {
    status: ModuleStatus; issuer: string | null; subject: string | null;
    valid_from: string | null; valid_until: string | null; sans: string[];
    problems: string[]; chain_valid: boolean;
  } | null;
  subdomains: {
    status: ModuleStatus; sources_run: string[];
    items: Array<{ name: string; source: string; sources: string[];
      confidence: string; resolves: boolean | null }>;
  } | null;
  crawl: {
    status: "found" | "blocked" | "error";
    pages_crawled: number; pages_limit: number; render_engine_used: string;
    bot_challenge_detected: boolean;
    policies: Record<string, PolicyResult>;
    discovered_policies?: DiscoveredPolicy[];
    crawler_version?: string;    // v1.6: crawler code build (stale-worker safeguard)
    pricing: {
      status: ModuleStatus; currencies_seen: string[];
      samples: Array<{ raw: string; currency: string | null; amount: number | null; page_url: string }>;
      js_rendered_suspected: boolean;
    };
    contacts: { status: ModuleStatus; emails: string[]; phones: string[];
      social_links: Array<{ platform: string; url: string }> };
    age_gate: { status: ModuleStatus; indicators: string[]; note: string };
    limitations: string[];
  } | null;
  tech_stack: {
    status: ModuleStatus;
    technologies: Array<{ name: string; category: string; confidence: string }>;
  } | null;
  risk: Risk | null;
  cache_hit: boolean;
  // H3: the full append-only audit trail for this investigation, oldest-first.
  // Optional so list/summary consumers (which never include it) stay valid.
  audit_events?: AuditEvent[];
}

export interface AuditEvent {
  id: number;
  action: string;
  officer_id: string;
  source: string;
  detail: Record<string, unknown>;
  created_at: string;
}

export interface InvestigationSummary {
  id: string; domain: string | null; input_url: string; status: string;
  officer_id: string; merchant_id: string | null; created_at: string;
  finished_at: string | null; score: number | null; band: string | null;
  recommendation: string | null;
}

export interface ApiError { error: { code: string; message: string; detail?: unknown }; }
