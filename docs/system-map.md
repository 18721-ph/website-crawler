# System Map — Merchant Website Due-Diligence Crawler

**Date:** 2026-08-17 · A standalone orientation guide for anyone new to this
codebase. Read this first; then the phase-0 contracts in
[phase0/](./phase0/); the security audit is in [audit-report.md](./audit-report.md).

This is an **internal KYC tool**: a compliance officer, arriving from a merchant
portal, enters a merchant's website URL; the system runs domain intelligence
(WHOIS/DNS/SSL/subdomains), crawls the site, content-verifies its policy pages,
fingerprints its tech, scores risk against a versioned ruleset, and returns an
auditable report the officer acts on.

---

## 6.1 Architecture overview — how a request actually flows

```
                         ┌─────────── officer's browser ───────────┐
                         │                                          │
       (1) portal "Web Crawler" button  or  (dev) mint-a-token URL  │
                         │                                          ▼
                         ▼                                   ┌─────────────┐
                    ┌─────────┐   /static/* (from disk)      │   React SPA  │
   browser  ──────► │  nginx  │──────────────────────────►  │ (dist bundle)│
                    │  :80    │   everything else (proxy)    └─────────────┘
                    └────┬────┘                                    ▲
                         │ proxy_pass                              │ JSON
                         ▼                                         │
                    ┌──────────┐   OriginCheckMiddleware +         │
                    │ gunicorn │   session gate (gateway)          │
                    │ (Django) │──────────────┬────────────────────┘
                    └──────────┘              │
              /start (JWT handoff)     /api/v1/investigate  ──► create row (400 no-row / 422 row)
              → establish session             │                     │ .delay()
              /  (spa_index: gate+meta)        ▼                     ▼
                                        Postgres  ◄────────────  Celery worker
                                                                     │
                                        run_investigation pipeline:  │
                     net (guard+fetch+render) → services (whois/dns/ssl/subdomains)
                     → crawl (discover→rank→classify→verify) → risk (score) → save
```

**Two ways in, one session model.** Identity is *always* the server-side session
cookie, never a header or query param.

1. **Portal handoff (production path).** The portal's "Web Crawler" button sends
   the officer to `/start?token=<JWT>`. `gateway` verifies the short-lived,
   single-use HS256 token (iss/aud/exp, jti replay-guarded, ±30 s leeway,
   fail-closed if the jti store is down) and exchanges it for a session. Every
   other route is gated: no session ⇒ redirect to `/handoff-required`.
2. **Dev bypass (local only).** `DEV_AUTH_BYPASS_ENABLED=1` grants a placeholder
   dev identity so local testing doesn't race the token window. It is a
   **contained exception**, not a weakening: it is off by default, touches only
   the session check (never the token verification or the Origin lockdown), and
   the app **refuses to boot** with it on and `DEBUG=False` (`gateway.E001`).

The **pipeline runs async in Celery** (or in-process when `CELERY_TASK_ALWAYS_EAGER=1`).
Modules are saved **atomically at the end** in one `save()`, so while an
investigation is `pending`/`running` every module field is null — the frontend
polls status and shows an honest "in progress", never a fabricated per-module
animation. Each module is wrapped so a crash is isolated to that module's `error`
status and never sinks the whole pipeline.

---

## 6.2 Directory-by-directory rationale

### `backend/config/` — Django project wiring
The project's spine. `settings.py` is entirely env-driven (falls back to SQLite
when `POSTGRES_HOST` is unset so tests/CI run serverless); `urls.py` routes
`admin/`, `healthz`, `api/v1/` and delegates everything else to `gateway`;
`celery.py`/`wsgi.py`/`asgi.py` are the process entrypoints; `log.py` is the JSON
log formatter (message = event name, `extra=` fields become top-level keys so a
log platform can alert without regex).

### `backend/investigations/net/` — the SSRF trust boundary
Every outbound byte in the system passes through here; nothing else is allowed to
open a socket. Three distinct concerns:
- **`guard.py`** — `normalize_url` (canonicalize officer input, drop tracking
  params, reject credentials/bad schemes) and `assert_public_target` /
  `resolve_public_addresses`: resolve a host and require **every** answer IP to be
  public, raising `SSRFBlockedError` otherwise. This is a *reusable function
  called fresh before every fetch*, never a one-time gate.
- **`fetch.py`** — `safe_fetch`: manual per-hop redirect following (each hop
  re-guarded), a **pinned transport** that connects to the *validated IP* while
  using the hostname only for Host header + TLS SNI (the DNS-rebinding defense),
  byte ceiling, timeouts, and `redis_rate_limit` (per-host politeness that
  degrades *open* — it is not a security control).
- **`rendered_fetch.py`** — a *separate concern from guard/fetch*: SSRF-safe
  headless rendering for JS sites. It drives async Playwright but **intercepts
  every browser request and fulfils it from `safe_fetch`** — so the browser never
  opens its own socket, and the guard + IP-pinning cover XHR/fetch/subresources,
  not just the navigation. Anything it can't route-and-pin (non-GET, `ws://`,
  `file://`) is failed closed; images/fonts/analytics/prefetch are skipped for
  speed; a hard overall-timeout guarantees termination.

### `backend/investigations/services/` — per-signal domain intelligence
One file per signal, each returning a distinguishable `status` (never a bare
null): `whois_service` (RDAP via `safe_fetch`, guarded port-43 fallback,
GDPR→redacted), `dns_service` (A/AAAA copied from the guard's resolution; own
MX/TXT/NS via dnspython), `ssl_service` (pinned-IP TLS handshake; problems like
expired/self-signed/hostname-mismatch), `subdomain_service` (crt.sh CT logs via
`safe_fetch`), `tech_service` (in-house Wappalyzer-style fingerprinter).

### `backend/investigations/crawl/` — discover → rank → classify → verify
This is a **pipeline, not a single check** (v1.5 redesign):
1. **Discovery** (`_gather_candidates`, `extract_links_with_region`,
   `parse_sitemap_urls`): gather candidate URLs broadly — crawled-page links
   tagged nav/footer/body, `sitemap.xml`, and mention-gated well-known-path
   probes (last resort) — same-domain, robots-filtered, deduped by a key that
   **preserves content query params** (`?page=create+a+return`) while stripping
   tracking/flow params (`?return=`, `utm_*`).
2. **Ranking** (`rank_policy_candidate`): token/phrase-aware scoring — an anchor
   the site labels plainly outranks a bare path match, and a policy word inside a
   redirect param is *not* a match. This replaces the old first-substring-wins
   that let a login `?return=` win the refund slot.
3. **Classification** (`classify_policy_content`, `POLICY_CONTENT_SIGNALS`,
   `is_verified_policy`): score the fetched page's **content** against
   policy-specific signal categories. **Content alone decides `verified`**
   (score ≥ 0.4 AND text ≥ 400 chars).
4. **Multi-candidate verification & selection** (`_resolve_policy_type`): fetch
   the top-ranked candidates *in order* (render-on-weak for JS pages), accept the
   first whose content verifies; if none do, keep the best-ranked attempt with its
   URL + a blended **`confidence`** (anchor+URL+title+content) — so a
   plainly-labelled-but-thin page reads as high-confidence-unverified, never a
   blank. **Shared-template detection** (`near_duplicate`) flags chrome-dominated
   sites where every page looks the same.
`parse.py` is the pure, network-free analysis layer under all of this;
`service.py` owns the bounded BFS crawl + the state machine.

### `backend/investigations/risk/` — deterministic scoring
`default_ruleset.py` seeds a versioned `ScoringRuleset` (weights tunable in the DB
without a deploy); `engine.py` scores an investigation **purely and
deterministically** (no clock/random in output). It reads each policy's **`status`
enum** (`verified`, `link_dead`, …) via rules like `privacy_policy_not_verified`.
The v1.5 **`confidence`** field is *supplementary display/tuning data* — the engine
deliberately still keys on `status`, so the verified/not boundary is unchanged.
The engine **deliberately never reads `discovered_policies`**: those are
informational context for the officer, not scored evidence. Final recommendation =
the most severe of the band, hard-flag, and unverified sub-recommendations.

### `backend/gateway/` — the auth boundary + SPA shell
`auth.py` (token verify, session establish, `current_officer`, and the
`dev_bypass_officer` helper), `middleware.py` (Origin/Referer lockdown as a cheap
second layer on state-changing `/api/` calls), `checks.py` (the `gateway.E001`
boot check), `views.py` (`start` handoff, `handoff_required`/`handoff_error`
pages, `spa_index` which serves the React shell **and injects the officer/merchant
meta tags** while enforcing the session gate). The dev bypass lives here as an
**explicit, contained exception** to "no session without a verified token" — not a
hole, because it is `DEBUG`-subordinate and a boot failure otherwise.

### `backend/investigations/` (app root) — Django boilerplate + orchestration
`models.py` (the `Investigation` record + the append-only `AuditLog` with its
DB-level immutability trigger + `ScoringRuleset`), `views.py` (the REST API +
24 h cache + in-flight dedup), `serializers.py`, `tasks.py` (the Celery pipeline;
`_run_module` crash-isolation), `admin.py`. Migrations are summarized as a group:
schema-version bumps + the append-only trigger (0008) + the one-active-per-domain
constraint (0009) + the v1.5 `schema_version` bump (0010).

### `nginx/` — the production front door
`nginx.conf` serves `/static/*` straight from the collectstatic'd volume and
**reverse-proxies everything else to gunicorn**. It exists instead of
Django/WhiteNoise serving everything so the app server isn't also shipping JS
bundles, and so the edge is the natural home for future rate-limiting / security
headers / TLS. It never serves `index.html` itself — the gated `spa_index` stays
the sole authority on the session gate and meta injection.

### `frontend/` — the React SPA
`src/App.tsx` (routes: dashboard / new-investigation / list / report / ruleset),
`components/Layout.tsx` (persistent sidebar + logo + breadcrumbs), and the
report's **three-layer information architecture**: Layer 1 executive summary
(`InvestigationHeader`), Layer 2 evidence (the per-module cards, `PolicyResults`
with its required + "other policies found" sections and clickable checked-URLs),
Layer 3 raw detail (expanders showing fetch metadata / signal scores). `src/lib/
labels.ts` is the **single glossary source of truth** — every officer-facing
string (jargon→plain, status→plain, confidence phrasing) lives here so wording
stays consistent and is tunable in one place. `src/api/` is the typed client +
the frontend-side executive-summary selector.

### `docs/` — contracts, ops, and hardening
Audience-segmented: `phase0/` is the **binding contract** (investigation schema,
API contract, risk-scoring config) that everything else is built against —
engineers change it *version-first*. `observability.md` (ops: log events →
alerts), `runbooks.md` (ops/on-call: incident playbooks tied to real events),
`loadtest-baseline.md` (engineers: measured ceilings incl. the render path),
`phase10-hardening.md` (engineers: the H1–H5 hardening ledger),
`audit-report.md` + this file (reviewers/new-joiners).

### `backend/scratchpad/`-style diagnostics (e.g. `policy_diag.py`)
**Not part of the runtime.** These are development-time tracers (the policy
pipeline instrumentation used to root-cause the Jumia misses). **Recommendation:**
their *findings* are absorbed into the code and the schema, but the tracer itself
should either be **promoted into a permanent Layer-3 raw-trace feature** on the
crawl result (the intent flagged during the redesign) or **removed** once that
lands — it should not linger as an untracked script.

### `backend/loadtest/`
The reproducible crawl-module load harness (`crawl_loadtest.py`). Kept in the repo
rather than deleted after use so the concurrency-ceiling numbers in
`loadtest-baseline.md` can be **re-measured** after any architecture change
(exactly what happened when the Playwright render path was added) instead of
becoming stale folklore.

---

## 6.3 The "why essential" test

For each meaningfully distinct piece: *what breaks, or what risk reappears, if it
were removed?*

- **`net/guard.py`** — remove it and every fetch becomes an SSRF primitive: a
  merchant URL (or a redirect, or a rendered page's JS) could reach cloud
  metadata (`169.254.169.254`), internal admin panels, or `localhost`. This is the
  single most load-bearing file in the threat model.
- **`net/fetch.py` pinned transport** — remove the IP-pinning and DNS-rebinding
  reopens: an attacker flips their DNS record between the guard's check and the
  connect, and the guard's verdict is bypassed. The guard alone is necessary but
  not sufficient without this.
- **`net/rendered_fetch.py` interception** — remove it (let Playwright fetch
  natively) and the browser becomes an *un-guarded* outbound path — the largest
  SSRF regression possible here, since page JS can reach internal addresses.
- **`gateway/` session gate + `E001`** — remove the gate and the tool has no auth;
  remove `E001` and a misconfigured prod could silently run with the dev bypass on
  (anyone reaches any investigation with no token).
- **`crawl/` ranking + multi-candidate** — revert to first-match-wins and the
  Jumia-class bug returns: a login `?return=` link wins the refund slot, real
  policies are reported "not found", and compliance decisions rest on false
  negatives (the whole point of the tool).
- **`risk/engine.py` determinism / status-keying** — make it read `confidence`
  instead of `status`, and the verified/not boundary the ruleset depends on
  becomes fuzzy; make it read `discovered_policies` and unscored context leaks
  into the score. Remove determinism and identical inputs stop producing identical
  scores — auditability dies.
- **`AuditLog` immutability trigger** — remove it and "who looked at / decided
  what, when" becomes editable at the DB shell — fatal for a KYC audit trail.
- **`nginx/`** — remove it and either the app server serves static under load
  (couples static delivery to investigation throughput) or `spa_index`'s gate/meta
  is bypassed if something else serves `index.html` directly.
- **Dev bypass / token tool** — remove them and nothing *breaks* in production
  (they're off there); remove their `DEBUG`-guards and they become production
  auth-bypass and token-forgery tools. Their safety *is* their guards.
- **`docs/phase0/` contracts** — remove them and modules drift into inventing
  their own result shapes; the schema is what lets the frontend, risk engine, and
  serializer agree without coordination.
