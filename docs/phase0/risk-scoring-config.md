# Phase 0 — Risk Scoring Rubric (Versioned Config)

**Status:** Agreed (revised per review) · **Version:** 1.2 · **Date:** 2026-08-15

> v1.2 (2026-08-15, Phase 7): added rule `policy_link_guard_blocked` (hard_flag)
> — named decision below. Everything else unchanged from v1.1.

Weights live in the database, not in code. Compliance tunes them without a deploy;
every investigation records which ruleset version scored it.

---

## 1. Storage model

```
scoring_ruleset
  id            PK
  version       int, unique, monotonically increasing
  created_by    officer/admin id
  created_at    timestamp
  is_active     bool  (exactly one active at a time; activating vN deactivates vN-1)
  notes         text  (why this version exists)
  rules         JSONB (array of rule objects, schema below)
```

Rulesets are immutable once created — editing means creating version N+1.
`investigation.risk.ruleset_version` records which version ran, so historical scores
remain explainable forever.

## 2. Rule object schema

```jsonc
{
  "key": "domain_age_lt_90d",          // stable identifier, snake_case
  "description": "Domain registered fewer than 90 days ago",
  "explanation": "Very new domains correlate strongly with fraudulent storefronts.",
  "weight": 15,                         // points added to score when triggered
  "input": "whois.domain_age_days",     // dotted path into the Investigation record
  "operator": "lt | lte | gt | gte | eq | ne | in | contains | exists | status_is",
  "value": 90,
  "hard_flag": false,                   // true ⇒ triggering this rule floors the final
                                        //   recommendation at "review" (§3)
  "when_unverifiable": "flag",          // see §4: "flag" | "score_half" | "ignore"
  "unverifiable_statuses": []           // which input statuses count as "couldn't check"
                                        //   (vs. confirmed negative) — see §4
}
```

Example of a rule over a non-universal enum, declaring exactly which statuses are
"couldn't check" versus "confirmed negative":

```jsonc
{
  "key": "privacy_policy_not_verified",
  "input": "crawl.policies.privacy.status",
  "operator": "ne", "value": "verified",
  "weight": 10,
  "hard_flag": false,
  "when_unverifiable": "score_half",
  "unverifiable_statuses": ["blocked", "link_found_unverified"]
}
```

The engine is a pure function: `score(investigation, ruleset) → (score, indicators[])`.
Same inputs + same ruleset version ⇒ same output, always (Phase 7 DoD).

## 3. Score → band → recommendation

Thresholds are part of the ruleset (also tunable):

```jsonc
"bands": { "low": [0, 29], "medium": [30, 59], "high": [60, 100] },
"recommendations": { "low": "approve", "medium": "review", "high": "reject" }
```

Score is capped at 100.

**Recommendation resolution (binding engine step).** The final recommendation is the
maximum severity of three independently computed inputs (severity order:
`approve < review < reject`):

```
band_recommendation       = recommendations[band(score)]
hard_flag_recommendation  = "review" if any triggered rule has hard_flag=true else "approve"
unverified_recommendation = "review" if unverified_checks is non-empty else "approve"

recommendation = max_severity(band_recommendation,
                              hard_flag_recommendation,
                              unverified_recommendation)
```

All four values are stored on `investigation.risk` (schema doc §7) so an officer can see
*why* a recommendation was floored. Example hard-flag rule: `ssl_expired` — an expired
certificate on a live storefront always warrants human review regardless of total score.
(Note: an SSRF trip never reaches this engine — `ssrf_blocked: true` halts the
investigation in Phase 2 with status `failed`, so no rule can fire on it.)

## 4. Unverifiable ≠ absent (core policy)

Each rule declares which of its input's statuses count as "couldn't check" via
`unverifiable_statuses` — the engine never infers this from a non-universal enum.
Engine logic when a rule's condition matches:

```
if input_status in rule.unverifiable_statuses:
    apply rule.when_unverifiable behaviour (below)
    append the check to risk.unverified_checks
else:
    apply full weight — this is a confirmed finding, not a gap
```

For rules whose input is a module-level status, the universal unverifiable statuses are
`blocked | error | skipped`. For policy rules, `not_found`, `link_dead`, and
`link_irrelevant_content` are **confirmed negative findings** (the last two arguably
worse than absence — hence `policy_link_dead_or_fake` stacking extra weight) and score
full weight; only `blocked` and `link_found_unverified` are genuinely unverifiable.

Per-rule `when_unverifiable`:

| Mode | Behaviour |
|---|---|
| `flag` (default) | Adds 0 points but appends the check to `risk.unverified_checks` and shows "could not verify" in the report |
| `score_half` | Adds ⌈weight/2⌉ points — for checks where inability to verify is itself suspicious (e.g. bot-blocking the crawler) |
| `ignore` | No effect (rare; for informational rules) |

The "no false all-clear" guarantee is enforced structurally, not by prose: non-empty
`unverified_checks` sets `unverified_recommendation = "review"`, which the §3 max-severity
resolution can never lower. It is a testable engine function.

## 5. Initial ruleset v1 (starting weights — compliance will tune)

| key | trigger | weight | hard_flag | when_unverifiable | unverifiable_statuses |
|---|---|---|---|---|---|
| `domain_age_lt_90d` | whois.domain_age_days < 90 | 15 | — | flag | blocked, error, skipped |
| `domain_age_lt_365d` | < 365 (non-cumulative with above; engine takes max) | 8 | — | flag | blocked, error, skipped |
| `domain_expiring_90d` | expiry within 90 days | 5 | — | flag | blocked, error, skipped |
| `whois_privacy_protected` | whois.status = redacted | 3 | — | ignore | — |
| `ssl_missing` | ssl.status = not_found | 12 | — | flag | error, skipped |
| `ssl_expired` | ssl.problems contains `expired` | 10 | **yes** | flag | error, skipped |
| `ssl_problem_other` | ssl.problems contains any of self_signed, hostname_mismatch, weak_protocol | 8 | — | flag | error, skipped |
| `no_mx_records` | dns.records.MX empty | 4 | — | flag | error, skipped |
| `privacy_policy_not_verified` | policies.privacy.status ≠ verified | 10 | — | score_half | blocked, link_found_unverified |
| `terms_not_verified` | policies.terms.status ≠ verified | 8 | — | score_half | blocked, link_found_unverified |
| `refund_policy_not_verified` | policies.refund_return.status ≠ verified | 8 | — | score_half | blocked, link_found_unverified |
| `policy_link_dead_or_fake` | any policy status ∈ {link_dead, link_irrelevant_content} | 6 (extra) | — | — | — (only fires on confirmed findings) |
| `policy_link_guard_blocked` | any policy `unverified_reason` = guard_blocked | 6 (extra) | **yes** | — | — (confirmed finding) |
| `no_contact_info` | contacts.status = not_found | 8 | — | flag | blocked, error, skipped |
| `age_gate_present` | age_gate.status = found | 6 | — | ignore | — |
| `crawler_blocked` | crawl.status = blocked | 10 | **yes** | — | — (this rule *is* the unverifiable case — firing it is the confirmed finding) |
| `redirect_offsite` | final domain ≠ input domain (registrable part) | 7 | — | — | — |
| `no_pricing_found` | pricing.status = not_found on a storefront | 4 | — | flag | blocked, error, skipped |

Note the policy rules score on **not `verified`**, with `unverifiable_statuses` limited to
`blocked` and `link_found_unverified`: a confirmed-dead or irrelevant policy link gets
**full** weight (it's a finding, not a gap) *plus* `policy_link_dead_or_fake` stacked on
top — so a fake policy link always scores strictly worse than either "couldn't check" or
honest absence. Active deception ranks worst. This encodes the requirement that link
presence is never accepted as evidence.

Hard flags in v1: `ssl_expired` (an expired certificate on a live storefront always
warrants human eyes), `crawler_blocked` (a merchant site that blocks the compliance
crawler cannot be auto-approved on protocol checks alone), and `policy_link_guard_blocked`
(below).

**Named decision — `guard_blocked` vs `fetch_error` (Phase 7, 2026-08-15).** Phase 5
records *why* a policy link ended `link_found_unverified`: `guard_blocked` (the link
resolved to a private/internal address and the SSRF guard refused it) or `fetch_error`
(our side timed out / connection failed). These are treated **differently** here, by
deliberate decision, not by which field happens to be read first:

- `guard_blocked` is a **confirmed, unusual finding** — a legitimate merchant has no
  reason to point its privacy/terms link at an internal IP. Consistent with how
  `ssl_expired` and `policy_link_dead_or_fake` were reasoned (confirmed-and-unusual earns
  the floor), it fires the dedicated `policy_link_guard_blocked` rule with `hard_flag:
  true`, flooring the recommendation at `review`. It stacks on top of the per-policy
  `*_not_verified` rule (which still counts the link as unverifiable), exactly as
  `policy_link_dead_or_fake` stacks.
- `fetch_error` is **bad luck on our side** — it stays a plain unverifiable case: the
  per-policy rule's `unverifiable_statuses` (`link_found_unverified`) applies `score_half`
  and adds the check to `unverified_checks`, but there is **no** hard flag. Our inability
  to fetch is not evidence against the merchant.

## 6. Override audit

Officer decisions live in `risk.officer_decision` (schema doc §7): original score and
recommendation are immutable; the decision, decider, timestamp, and mandatory note (when
contradicting the recommendation) are stored alongside and mirrored to the audit log.
