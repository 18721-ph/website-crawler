"""
Ruleset v1 — the initial scoring config (risk-scoring-config.md §5).

This literal is the single source of truth: the seed migration writes it into
the ScoringRuleset table, and tests import it directly. Compliance tunes weights
by creating version N+1 in the DB; this literal is only the starting point.

Rule fields (engine reads these):
  key, description, explanation   — identity + officer-facing text
  input                           — dotted path into the investigation (supports one `*`)
  status_input                    — path to the field-level status for the verifiable check
  module_status_input             — path to the owning module's status; if that status is
                                     error/blocked/skipped the rule is unverifiable (the
                                     whole module couldn't run). Omit for module-status rules.
  operator, value                 — condition
  weight                          — points on a confirmed firing
  hard_flag                       — confirmed firing floors recommendation at review
  when_unverifiable               — flag | score_half | ignore (§4)
  unverifiable_statuses           — field statuses that mean "couldn't check"
  group                           — non-cumulative group; only the max-weight firing counts
  check_label                     — name added to unverified_checks when unverifiable
"""

MODULE_UNVERIFIABLE = ("error", "blocked", "skipped")

RULESET_V1 = {
    "version": 1,
    "notes": "Initial compliance rubric (Phase 7). Starting weights; tune by "
             "creating version 2.",
    "bands": {"low": [0, 29], "medium": [30, 59], "high": [60, 100]},
    "recommendations": {"low": "approve", "medium": "review", "high": "reject"},
    "rules": [
        # --- domain age (non-cumulative group: only the higher weight counts) ---
        {"key": "domain_age_lt_90d",
         "description": "Domain registered fewer than 90 days ago",
         "explanation": "Very new domains correlate strongly with fraudulent storefronts.",
         "input": "whois.domain_age_days", "status_input": "whois.status",
         "operator": "lt", "value": 90, "weight": 15, "hard_flag": False,
         "when_unverifiable": "flag", "unverifiable_statuses": ["error", "skipped"],
         "group": "domain_age", "check_label": "whois"},
        {"key": "domain_age_lt_365d",
         "description": "Domain registered fewer than 365 days ago",
         "explanation": "Domains under a year old carry elevated onboarding risk.",
         "input": "whois.domain_age_days", "status_input": "whois.status",
         "operator": "lt", "value": 365, "weight": 8, "hard_flag": False,
         "when_unverifiable": "flag", "unverifiable_statuses": ["error", "skipped"],
         "group": "domain_age", "check_label": "whois"},
        {"key": "domain_expiring_90d",
         "description": "Domain registration expires within 90 days",
         "explanation": "A near-expiry registration is unusual for an established merchant.",
         "input": "derived.days_to_domain_expiry", "status_input": "whois.status",
         "operator": "lt", "value": 90, "weight": 5, "hard_flag": False,
         "when_unverifiable": "flag", "unverifiable_statuses": ["error", "skipped"],
         "check_label": "whois"},
        {"key": "whois_privacy_protected",
         "description": "WHOIS record is privacy/GDPR redacted",
         "explanation": "Registrant details are privacy-protected (informational).",
         "input": "whois.status", "status_input": "whois.status",
         "operator": "eq", "value": "redacted", "weight": 3, "hard_flag": False,
         "when_unverifiable": "ignore", "unverifiable_statuses": []},
        # --- SSL ---
        {"key": "ssl_missing",
         "description": "No TLS certificate on the site",
         "explanation": "A storefront with no HTTPS certificate is a serious red flag.",
         "input": "ssl.status", "status_input": "ssl.status",
         "operator": "eq", "value": "not_found", "weight": 12, "hard_flag": False,
         "when_unverifiable": "flag", "unverifiable_statuses": ["error", "skipped"],
         "check_label": "ssl"},
        {"key": "ssl_expired",
         "description": "TLS certificate is expired",
         "explanation": "An expired certificate on a live storefront always warrants review.",
         "input": "ssl.problems", "status_input": "ssl.status",
         "operator": "contains", "value": "expired", "weight": 10, "hard_flag": True,
         "when_unverifiable": "flag", "unverifiable_statuses": ["error", "skipped"],
         "check_label": "ssl"},
        {"key": "ssl_problem_other",
         "description": "TLS certificate has a non-expiry problem",
         "explanation": "Self-signed, hostname-mismatched, or weak-protocol certificates.",
         "input": "ssl.problems", "status_input": "ssl.status",
         "operator": "contains_any",
         "value": ["self_signed", "hostname_mismatch", "weak_protocol", "untrusted_chain"],
         "weight": 8, "hard_flag": False, "when_unverifiable": "flag",
         "unverifiable_statuses": ["error", "skipped"], "check_label": "ssl"},
        # --- DNS ---
        {"key": "no_mx_records",
         "description": "Domain has no MX (mail) records",
         "explanation": "A merchant domain with no mail records is atypical.",
         "input": "dns.records.MX", "status_input": "dns.status",
         "operator": "is_empty", "value": None, "weight": 4, "hard_flag": False,
         "when_unverifiable": "flag", "unverifiable_statuses": ["error", "skipped"],
         "check_label": "dns"},
        # --- policies (content-verified; §5.2) ---
        {"key": "privacy_policy_not_verified",
         "description": "Privacy policy not content-verified",
         "explanation": "No privacy policy could be verified by fetching and reading it.",
         "input": "crawl.policies.privacy.status", "status_input": "crawl.policies.privacy.status",
         "module_status_input": "crawl.status",
         "operator": "ne", "value": "verified", "weight": 10, "hard_flag": False,
         "when_unverifiable": "score_half",
         "unverifiable_statuses": ["blocked", "link_found_unverified"],
         "check_label": "privacy_policy"},
        {"key": "terms_not_verified",
         "description": "Terms of service not content-verified",
         "explanation": "No terms of service could be verified by fetching and reading it.",
         "input": "crawl.policies.terms.status", "status_input": "crawl.policies.terms.status",
         "module_status_input": "crawl.status",
         "operator": "ne", "value": "verified", "weight": 8, "hard_flag": False,
         "when_unverifiable": "score_half",
         "unverifiable_statuses": ["blocked", "link_found_unverified"],
         "check_label": "terms"},
        {"key": "refund_policy_not_verified",
         "description": "Refund/return policy not content-verified",
         "explanation": "No refund/return policy could be verified by fetching and reading it.",
         "input": "crawl.policies.refund_return.status",
         "status_input": "crawl.policies.refund_return.status",
         "module_status_input": "crawl.status",
         "operator": "ne", "value": "verified", "weight": 8, "hard_flag": False,
         "when_unverifiable": "score_half",
         "unverifiable_statuses": ["blocked", "link_found_unverified"],
         "check_label": "refund_policy"},
        {"key": "policy_link_dead_or_fake",
         "description": "A policy link is dead or resolves to irrelevant content",
         "explanation": "A policy link that 404s or points to a placeholder is active "
                        "deception — worse than an honestly-absent policy.",
         "input": "crawl.policies.*.status", "status_input": None,
         "module_status_input": "crawl.status",
         "operator": "in", "value": ["link_dead", "link_irrelevant_content"],
         "weight": 6, "hard_flag": False, "when_unverifiable": "ignore",
         "unverifiable_statuses": []},
        {"key": "policy_link_guard_blocked",
         "description": "A policy link resolves to a private/internal address",
         "explanation": "A policy link pointing at an internal IP is confirmed and highly "
                        "unusual; a legitimate merchant has no reason to do this.",
         "input": "crawl.policies.*.unverified_reason", "status_input": None,
         "module_status_input": "crawl.status",
         "operator": "eq", "value": "guard_blocked", "weight": 6, "hard_flag": True,
         "when_unverifiable": "ignore", "unverifiable_statuses": []},
        # --- contacts / commerce ---
        {"key": "no_contact_info",
         "description": "No contact information found",
         "explanation": "No email, phone, or address could be found on the site.",
         "input": "crawl.contacts.status", "status_input": "crawl.contacts.status",
         "module_status_input": "crawl.status",
         "operator": "eq", "value": "not_found", "weight": 8, "hard_flag": False,
         "when_unverifiable": "flag",
         "unverifiable_statuses": ["blocked", "error", "skipped"],
         "check_label": "contact_info"},
        {"key": "age_gate_present",
         "description": "Age-restricted commerce indicator present",
         "explanation": "Age-gate language detected (age-restricted commerce indicator).",
         "input": "crawl.age_gate.status", "status_input": "crawl.age_gate.status",
         "module_status_input": "crawl.status",
         "operator": "eq", "value": "found", "weight": 6, "hard_flag": False,
         "when_unverifiable": "ignore", "unverifiable_statuses": []},
        {"key": "crawler_blocked",
         "description": "Site blocked the compliance crawler",
         "explanation": "A merchant site that blocks the crawler cannot be auto-approved "
                        "on protocol checks alone.",
         "input": "crawl.status", "status_input": "crawl.status",
         "operator": "eq", "value": "blocked", "weight": 10, "hard_flag": True,
         "when_unverifiable": "flag", "unverifiable_statuses": []},
        {"key": "no_pricing_found",
         "description": "No pricing found on the storefront",
         "explanation": "No prices or currencies were detected on the site.",
         "input": "crawl.pricing.status", "status_input": "crawl.pricing.status",
         "module_status_input": "crawl.status",
         "operator": "eq", "value": "not_found", "weight": 4, "hard_flag": False,
         "when_unverifiable": "flag",
         "unverifiable_statuses": ["blocked", "error", "skipped"],
         "check_label": "pricing"},
        # --- redirect ---
        {"key": "redirect_offsite",
         "description": "Site redirects to a different registrable domain",
         "explanation": "The final URL is on a different registrable domain than the input.",
         "input": "derived.redirect_offsite", "status_input": None,
         "operator": "eq", "value": True, "weight": 7, "hard_flag": False,
         "when_unverifiable": "flag", "unverifiable_statuses": []},
    ],
}
