# Phase 0 — Investigation Data Model & Report Schema

**Status:** Agreed (revised per review) · **Version:** 1.6 · **Date:** 2026-08-17

> v1.6 (2026-08-17, Phase 5 policy-detection redesign — the KLYYR benchmark): all
> additive; the risk engine still reads only `status`. (1) `crawl.policies.*.document_type`
> — a page's PRIMARY document type (from MAIN content with footer/nav stripped, plus
> context), from an EXTENSIBLE registry SEPARATE from the required compliance category
> (§5.2.2). It disambiguates "Your Privacy Choices" (`privacy_choices`) from the primary
> Privacy Policy. Topic dominance is otherwise SOFT: a content-verified page whose
> dominant topic is a DIFFERENT specific policy is penalised and kept only as a fallback
> — never hard-dropped — so chrome-diluted sites don't lose real pages. (2)
> `crawl.policies.*.source` (where the winning candidate came from: `footer`/`nav`/`body`/
> `policy_index`/`probe`) and `*.evidence` (positive/negative signals behind the type). (3)
> `crawl.policies.*.candidates` — a per-candidate DEBUG TRACE (§5.2.3): source, fetched
> status, redirect chain, final URL, doc-type, scores, evidence, and a rejection reason,
> so "why did it say Terms?" is answerable without reading source. (4) A policy/legal
> INDEX page is recognised STRUCTURALLY and followed; its linked documents become
> candidates with `source=policy_index` (§5.2.1). (5) `crawl.crawler_version` — the
> crawler code build, mirrored on `/healthz`, an OPERATIONAL stale-worker safeguard
> (never risk-scored). `discovered_policies[].type` is now a registry document-type.
> v1.5 (2026-08-17, Phase 5 policy-detection redesign): all additive. (1)
> `crawl.policies.*.confidence` (0–1) — a blended MULTI-SIGNAL score (anchor text
> + URL/query + page title + body content) that SUPPLEMENTS `status`, never
> replaces it: content is still the sole authority for `verified` (§5.2), while a
> strong-context-but-thin-content page stays `link_irrelevant_content` yet carries
> high confidence so the officer sees "strong circumstantial evidence — check it
> yourself." `fetch.signal_score` (content-only) is unchanged. (2) New sibling
> `crawl.discovered_policies` — policy/legal pages beyond the five required types;
> informational, the risk engine MUST NOT read it. (3) `crawl.policies.*.link_url`
> is now GUARANTEED to be the resolved URL actually checked for every attempted
> status (verified AND link_dead/link_irrelevant_content/link_found_unverified),
> so an officer can always click through — null only on genuine `not_found`. (4)
> Documented the pre-existing `crawl.policies.*.probed` boolean.
> v1.4 (2026-08-15, Phase 5 §5.2 finalization): documented the `verified`
> thresholds (signal_score ≥ 0.4, text ≥ 400 chars) inline; additive
> `crawl.policies.*.unverified_reason` (guard_blocked vs fetch_error) so a policy
> link resolving to an internal address is preserved as a signal, not folded into
> ordinary timeouts. v1.3 (Phase 4): additive — `subdomains.items[].sources`.
> v1.2 (Phase 3): additive — `ssl.problems` value `untrusted_chain`;
> `dns.a_aaaa_source` value `fresh_lookup`. v1.1: post-review amendments (fixes 1-8).

This is the single contract every module (Phases 3–7) writes into. No module may invent
its own result shape; if a module needs a new field, this document gets a version bump first.

---

## 1. Core principles

1. **No false negatives.** Every check returns a `status` that distinguishes
   "checked and absent" from "could not check." `null` alone is never a valid result.
2. **Policy pages are content-verified.** A link labelled "Privacy Policy" proves nothing.
   The crawler must follow the link and verify the fetched content. The fetched page is
   the source of truth (see §5.2).
3. **Every outbound fetch has passed Phase 2** (normalization + SSRF guard). Modules
   receive vetted URLs; they never construct raw requests to unvalidated hosts.
   The SSRF check is a **reusable function, not a one-time gate**: it is called fresh
   immediately before every outbound fetch (initial fetch, every redirect hop, every
   page during the Phase 5 crawl) — never off a resolution cached from earlier in a
   long-running investigation.
4. **Results are append-only evidence.** Officers may override the *decision*, never the
   collected evidence or the original automated score.

## 2. Universal module status enum

Every module result object carries `status`, one of:

| Status | Meaning |
|---|---|
| `found` | Check ran, evidence found |
| `not_found` | Check ran completely, evidence definitively absent |
| `redacted` | Data exists but is privacy-protected (e.g. GDPR WHOIS) |
| `blocked` | Target refused us (CAPTCHA, WAF, bot challenge, 403) — **not** a negative finding |
| `error` | Our side failed (timeout, DNS failure, parser crash) — **not** a negative finding |
| `skipped` | Module intentionally not run (feature off, cache hit, SSRF guard trip) |

`blocked`, `error`, and `skipped` must surface in the report as "could not verify," and the
risk engine treats them differently from `not_found` (see risk-scoring-config.md §4).

## 3. Investigation record (top level)

```jsonc
{
  "id": "uuid",
  "schema_version": "1.2",

  // Attribution (immutable after creation — mirrored to the audit log)
  "officer_id": "string",            // from verified handoff token or session
  "merchant_id": "string|null",
  "source": "portal",                // v1: portal handoff only — no auth path exists for
                                     // direct access; a future direct mode needs its own
                                     // auth design and its own source value
  "created_at": "ISO-8601",
  "started_at": "ISO-8601|null",
  "finished_at": "ISO-8601|null",

  // Lifecycle
  "status": "pending | running | done | failed",
  "failure_reason": "string|null",

  // Phase 2 output
  "input_url": "string",             // exactly what the officer typed
  "normalized_url": "string",        // scheme-forced, tracking params stripped
  "final_url": "string|null",        // after following redirects
  "redirect_chain": [                // every hop, in order
    { "url": "string", "http_status": 301, "ip": "string", "ssrf_verdict": "allowed | blocked" }
  ],
  "ssrf_blocked": false,             // true ⇒ investigation halted, no fetches occurred
  "resolved_ips": {                  // captured by the Phase 2 SSRF guard's resolution;
    "hostname": "example.com",       // Phase 3 dns reuses this for A/AAAA instead of
    "addresses": ["1.2.3.4"],        // re-querying (consistency + no lookup race)
    "resolved_at": "ISO-8601"
  },
  "robots_txt": { "status": "found | not_found | error", "crawl_delay": null, "disallowed_paths": [] },

  // Module results — each shape defined below
  "whois": { },
  "dns": { },
  "ssl": { },
  "subdomains": { },
  "crawl": { },
  "tech_stack": { },
  "risk": { },

  // Caching — a cache hit returns the ORIGINAL investigation_id; no new record is
  // created. Per-officer access to a cached report is captured by the audit_log
  // `report_viewed` action with detail {"cache_hit": true} (§8).
  "cache_hit": false
}
```

## 4. Domain-intelligence modules (Phase 3–4)

### 4.1 `whois`
```jsonc
{
  "status": "found | redacted | not_found | error",
  "protocol_used": "rdap | whois",
  "registration_date": "ISO-8601|null",
  "updated_date": "ISO-8601|null",
  "expiry_date": "ISO-8601|null",
  "registrar": "string|null",
  "nameservers": ["string"],
  "privacy_protected": true,          // GDPR-redacted ⇒ status=redacted, not not_found
  "domain_age_days": 1234,            // derived; null if registration_date unknown
  "raw_excerpt": "string|null"        // bounded, for officer inspection
}
```

### 4.2 `dns`
```jsonc
{
  "status": "found | not_found | error",
  "records": {
    "A": ["1.2.3.4"], "AAAA": [], "MX": [], "TXT": [], "NS": [], "CNAME": []
  },
  "a_aaaa_source": "phase2_resolution | fresh_lookup",
                                          // phase2_resolution: A/AAAA copied from
                                          // top-level resolved_ips (the guard's lookup).
                                          // fresh_lookup (added Phase 3): module ran
                                          // standalone with no Phase 2 resolution
  "lookup_errors": { "MX": "timeout" }   // per-type failures don't fail the module
}
```
The module issues its own MX/TXT/NS/CNAME queries (the guard never touched those), but
reuses Phase 2's resolution for A/AAAA to avoid a duplicate query and a race where the
IP changes between the two lookups.

### 4.3 `ssl`
```jsonc
{
  "status": "found | not_found | error",   // not_found = no TLS on 443 at all
  "issuer": "string|null",
  "subject": "string|null",
  "valid_from": "ISO-8601|null",
  "valid_until": "ISO-8601|null",
  "sans": ["string"],
  "problems": ["self_signed" | "expired" | "hostname_mismatch" | "weak_protocol"
               | "untrusted_chain"],   // untrusted_chain added in Phase 3: verification
                                       // failed for a reason not classified above
  "chain_valid": true
}
```

### 4.4 `subdomains`
```jsonc
{
  "status": "found | not_found | error",
  "sources_run": ["ct_log", "crawl_link"],       // brute_force only when enabled
  "items": [
    { "name": "shop.example.com",
      "source": "ct_log | brute_force | crawl_link",  // highest-priority source
      "sources": ["ct_log", "crawl_link"],       // ALL methods that found it (v1.3):
                                                  // multi-method corroboration is a
                                                  // compliance signal, preserved here
      "confidence": "high | medium | low",        // from the primary (source) method
      "resolves": true }
  ]
}
```
Source priority (drives `source`/`confidence`): `ct_log` (high) > `crawl_link`
(medium) > `brute_force` (medium). `sources` lists every method independently,
sorted by that priority.

## 5. Crawl module (Phase 5)

```jsonc
{
  "status": "found | blocked | error",
  "pages_crawled": 14,
  "pages_limit": 25,
  "render_engine_used": "static | playwright | mixed",
  "bot_challenge_detected": false,     // true ⇒ status=blocked, report says "could not verify"
  "crawler_version": "1.6.0+ab12cd3",  // v1.6: crawler code build (also on /healthz) —
                                       // OPERATIONAL stale-worker safeguard, never risk-scored
  "policies": { },                     // §5.2 — the five REQUIRED, risk-scored types
  "discovered_policies": [ ],          // §5.2.1 — informational; risk engine MUST NOT read
  "pricing": { },                      // §5.3
  "contacts": { },                     // §5.4
  "age_gate": { },                     // §5.5
  "limitations": ["string"]            // e.g. "prices appear JS-rendered; Playwright not triggered";
                                       // "shared_template_content_suspected" (v1.5)
}
```

### 5.2 Policy verification — content is the source of truth

For each of `privacy`, `terms`, `refund_return`, `shipping`, `cookie`:

```jsonc
{
  "status": "verified | link_dead | link_irrelevant_content |
             link_found_unverified | not_found | blocked",
  "confidence": 0.0,                  // v1.5: 0–1 BLENDED multi-signal score (anchor text +
                                      // URL/query + page title + body). SUPPLEMENTS status,
                                      // never overrides it — content alone decides `verified`
                                      // (below). A strong-context/thin-content page is
                                      // link_irrelevant_content WITH high confidence.
  "link_url": "string|null",          // v1.5: GUARANTEED = the resolved URL actually checked,
                                      // for EVERY attempted status (verified and
                                      // link_dead/link_irrelevant_content/link_found_unverified)
                                      // so the officer can always click through. null ONLY on
                                      // genuine not_found (no candidate existed).
  "link_text": "string|null",         // the anchor text of the chosen candidate
  "document_type": "string|null",     // v1.6: the page's PRIMARY document type (§5.2.2),
                                      // e.g. "privacy_policy" | "privacy_choices" | "terms" |
                                      // "refund_return" | "shipping_delivery" | "cookie" |
                                      // "other_legal" | null. SEPARATE from the required
                                      // category; on a chrome-diluted fallback it honestly
                                      // reports the mis-typed dominant topic (see candidates)
  "source": "string|null",            // v1.6: provenance of the chosen candidate —
                                      // footer | nav | body | policy_index | probe
  "evidence": ["string"],             // v1.6: positive/negative signals behind document_type
  "candidates": [ ],                  // v1.6: per-candidate debug trace (§5.2.3)
  "probed": false,                    // v1.5 (documenting existing): true ⇒ found via the
                                      // well-known-path probe, not a crawled link
  "fetch": {                          // null when no link found OR link unfetchable
    "http_status": 200,
    "final_url": "string",            // after redirects (re-SSRF-checked per hop)
    "content_length": 18234,
    "content_signals": ["gdpr_mention", "data_collection_language", "contact_clause"],
    "signal_score": 0.87              // 0–1 relevance of fetched CONTENT to policy type
                                      // (content-only — this is what decides `verified`)
  },
  "unverified_reason": "guard_blocked | fetch_error | null",  // v1.4: WHY a link_found_unverified
                                      // happened — "guard_blocked" (link resolved to a
                                      // private/internal address; itself a signal, cf.
                                      // policy_link_dead_or_fake) vs "fetch_error" (our-side
                                      // timeout/connection failure — bad luck). null otherwise.
  "excerpt": "string|null"            // first ~300 chars of the verified policy, for the officer
}
```

**Candidate ranking & multi-candidate verification (v1.5, binding):** a policy
type may have SEVERAL candidate links on a site. They are ranked by signal
strength — an anchor whose text plainly names the policy ("Returns and Refunds
Policy") outranks a bare path/query substring; a policy token appearing ONLY in a
query param of an unrelated flow (`?return=%2F` on a login URL) is NOT a match
(matching is token/phrase-aware, not raw substring). The top-ranked candidates
(bounded, ≤5) are fetched and content-classified IN ORDER; the first that CONTENT-
verifies **and** is (topic-dominance) primarily this policy type wins. A content-
verified page whose dominant topic is a DIFFERENT specific policy is penalised and
kept only as a fallback (never hard-dropped, except the one hard rule that
`privacy_choices` is never the primary Privacy Policy). If none verify, the best-
ranked attempted candidate's URL and its status/confidence are still reported (never
a blank `not_found` when a real candidate was tried). This replaces the old first-
substring-match-wins selection.

**Policy-index discovery (v1.6, binding):** a policy/legal INDEX page (e.g. an "All
Policies"/legal-centre page listing several distinct policy links) is recognised
STRUCTURALLY — by exposing a structured set of policy-named internal links, NOT by
any hardcoded URL — then fetched and its linked documents added as candidates with
`source=policy_index` and classified INDIVIDUALLY. The index itself is never
classified as every policy. This is bounded (≤3 index pages) and still robots- and
SSRF-guarded like any other fetch. It is how a policy linked ONLY from such an index
(KLYYR's Terms) is found at all.

### 5.2.1 `discovered_policies` (v1.5 — informational, NOT risk-scored)

Every policy/legal-looking page found beyond the five required types — privacy
choices/opt-out, subscription terms, SMS terms, accessibility, legal notice, AML,
dispute-resolution, store-credit terms, etc. The risk engine MUST NOT read this
list; it is context for the officer.

```jsonc
[
  { "type": "string",        // v1.6: a document-type from the registry (§5.2.2),
                             //   e.g. "privacy_choices", "subscription_terms", "other_legal"
    "url": "string",         // resolved URL actually checked (through the SSRF guard)
    "title": "string|null",  // page <title> / main heading
    "confidence": 0.0 }      // 0–1 blended multi-signal score for the best-guess label
]
```

### 5.2.2 Document-type taxonomy (v1.6) — `DISCOVERED_DOCUMENT_TYPE` ≠ `REQUIRED_POLICY_CATEGORY`

A page's **document type** is what the document IS; the **required category** is one
of the five compliance slots the risk engine scores. They are deliberately separate:
a page can be a real legal document (`privacy_choices`) that is NOT the required
Privacy Policy. The type registry (`DISCOVERED_TYPES` in `parse.py`) is EXTENSIBLE,
not a rigid enum. Minimum members: `privacy_policy`, `privacy_choices`, `terms`,
`refund_return`, `shipping_delivery`, `cookie`, `other_legal`; also recognised:
`subscription_terms`, `sms_terms`, `accessibility`, `legal_notice`. Type is decided
by MAIN content (footer/nav stripped so chrome can't dominate) plus title/anchor
context and competing-topic (negative) evidence — never by URL/title/anchor alone.

### 5.2.3 Per-candidate debug trace — `policies.*.candidates` (v1.6)

Each attempted candidate for a required type is recorded, so an officer can answer
"why did it pick / reject this?" without reading source. The winning candidate is
flagged `selected: true` (exactly one when a link resolved).

```jsonc
[
  { "url": "string", "source": "footer|nav|body|policy_index|probe",
    "anchor": "string", "rank": 0.0,
    "final_url": "string|null", "http_status": 200,
    "redirect_chain": [ { "url": "…", "http_status": 302, "ssrf_verdict": "allowed" } ],
    "title": "string|null", "headings": ["string"],
    "document_type": "string|null",
    "policy_scores": { "privacy": 0.0, "terms": 0.0, "refund_return": 0.0,
                       "shipping": 0.0, "cookie": 0.0 },
    "evidence": ["string"],
    "selected": true,                 // present on the winner
    "rejection_reason": "string|null" // e.g. "privacy_choices_not_primary_privacy",
  }                                   //       "topic_mismatch:cookie", "content_did_not_verify"
]
```

**Verification thresholds (binding — these decide whether a policy counts as
present at all, and feed directly into risk scoring):** a policy is `verified`
only when the fetched page's `signal_score` **≥ 0.4** (`POLICY_SIGNAL_THRESHOLD`)
**and** its visible text is **≥ 400 characters** (`POLICY_MIN_TEXT_LENGTH`) — a
short placeholder can score high by keyword luck but is not a real document.
Both constants live in `investigations/crawl/parse.py`; keep this line and those
constants in sync — they are the single most consequential numbers in the schema.

**Status semantics (binding on Phase 5 implementation):**

| Status | When |
|---|---|
| `verified` | Link found **and** fetched **and** content matches the policy type (`signal_score ≥ 0.4` **and** text ≥ 400 chars) |
| `link_dead` | Link found but fetch returned 4xx/5xx or unreachable |
| `link_irrelevant_content` | Link found, page fetched fine, but content is not that policy (placeholder, homepage, lorem ipsum) |
| `link_found_unverified` | Link found but we could not fetch it — see `unverified_reason` (`fetch_error` = our-side timeout; `guard_blocked` = link resolved inward, SSRF-blocked). **Not** counted as verified |
| `not_found` | Full crawl completed, no candidate link or page discovered |
| `blocked` | Site blocked crawling before we could determine anything |

A policy may **only** be reported "present" when status is `verified`. Link presence alone
is at best `link_found_unverified` and scores as unverified in the risk engine.

### 5.3 `pricing`
```jsonc
{
  "status": "found | not_found | blocked | error",
  "currencies_seen": ["USD", "KES"],
  "samples": [ { "raw": "$49.99", "currency": "USD", "amount": 49.99, "page_url": "string" } ],
  "js_rendered_suspected": false      // ⇒ add note to crawl.limitations
}
```

### 5.4 `contacts`
```jsonc
{
  "status": "found | not_found | blocked | error",
  "emails": ["string"], "phones": ["string"], "addresses": ["string"],
  "social_links": [ { "platform": "string", "url": "string" } ]
}
```

### 5.5 `age_gate`
```jsonc
{
  "status": "found | not_found | blocked | error",
  "indicators": ["18_plus_language", "21_plus_language", "verification_dialog"],
  "note": "Age-restricted commerce indicator only — not a legal age-of-consent determination."
}
```

## 6. `tech_stack` (Phase 6)
```jsonc
{
  "status": "found | not_found | error",
  "technologies": [ { "name": "Shopify", "category": "ecommerce", "confidence": "high" } ]
}
```

## 7. `risk` (Phase 7)

```jsonc
{
  "ruleset_version": "int",            // FK to the scoring config version that ran
  "score": 62,                          // 0–100, deterministic given inputs + ruleset
  "band": "low | medium | high",
  "indicators": [
    { "rule_key": "domain_age_lt_90d", "weight": 15,
      "explanation": "Domain was registered 41 days ago; very new domains correlate with fraud." }
  ],
  "unverified_checks": ["privacy_policy", "whois"],   // every check whose input status fell
                                                      // in its rule's unverifiable_statuses
                                                      // (see risk-scoring-config.md §4)

  // Recommendation resolution — all four values stored so an officer can see WHY a
  // recommendation was floored. Final value = max severity of the three inputs
  // (severity order: approve < review < reject). This makes the "no false all-clear"
  // guarantee a testable engine function, not prose.
  "band_recommendation": "approve | review | reject",       // from score → band mapping
  "hard_flag_recommendation": "approve | review | reject",  // floor from triggered hard_flag rules
  "unverified_recommendation": "approve | review | reject", // "review" iff unverified_checks non-empty
  "recommendation": "approve | review | reject",            // = max_severity(the three above)

  // Officer decision — original score is never mutated
  "officer_decision": {
    "decision": "approved | rejected | escalated | null",
    "decided_by": "string|null",
    "decided_at": "ISO-8601|null",
    "overrides_recommendation": false,
    "note": "string|null"              // REQUIRED when overrides_recommendation=true
  }
}
```

## 8. Audit log (separate append-only table, Phase 8)

`audit_log(id, investigation_id, officer_id, action, source, detail_json, created_at)` —
no UPDATE/DELETE grants for the app DB role; enforced at the database level, not just ORM.
Actions: `created`, `started`, `completed`, `failed`, `report_viewed`, `decision_recorded`,
`score_pushed_to_portal`, `ssrf_guard_tripped`.

Cache hits create no new investigation record — the viewing officer's access is captured as
`action="report_viewed", investigation_id=<original>, officer_id=<viewing officer>,
detail={"cache_hit": true}`, preserving "who looked at this and when" without a redundant row.
SSRF trips always have a real `investigation_id` to reference because the record is created
*before* Phase 2 runs (see api-contract.md §2.1).
