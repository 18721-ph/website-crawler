# Crawler → Merchant Onboarding Portal: Integration Guide

This repository contains a **reusable Django app** (`backend/crawler/`) that
performs a one-shot, stateless website inspection for merchant due diligence.
It was refactored from a standalone product (own frontend, auth, database,
Celery/Redis, risk engine) into a library the Merchant Onboarding Portal embeds.

## What remains

```
backend/
  crawler/                 the reusable Django app — the thing you integrate
    service.py             inspect_website(url) -> dict   ← THE ENTRY POINT
    views.py, urls.py      optional thin DRF endpoint (portal-authz required)
    net/
      guard.py             URL normalization + SSRF guard (per-hop, reusable)
      fetch.py             safe_fetch: pinned-IP transport, redirect handling,
                           byte ceiling, timeouts, politeness pacing
      rendered_fetch.py    optional Playwright rendering; every browser request
                           is routed back through safe_fetch (fail-closed)
    services/              whois, dns, ssl, subdomain, tech fingerprinting
    crawl/                 bounded BFS crawl + policy/content extraction
    domain_utils.py        PSL-based registrable-domain helper
    tests/                 223 tests, no network, no DB
  config/                  dev/test harness ONLY — the portal does not use it
  conftest.py, pyproject.toml, requirements*.txt, manage.py
```

## What was removed (and why)

| Removed | Why |
|---|---|
| React frontend, nginx, SPA-serving views | Portal owns the UI; a new frontend will be built inside the portal |
| `gateway` app (JWT handoff, sessions, origin lockdown, dev bypass) | Portal owns authentication/authorization |
| Risk engine (`risk/`, `ScoringRuleset`, seeded rulesets) | Out of scope for the inspection capability |
| All models (`Investigation`, `AuditLog`, `ScoringRuleset`) + 10 migrations + admin | Crawler must not persist crawl data; results are transient |
| Celery (tasks, beat, worker images) + Redis (broker, jti replay store, 24h result cache, DRF throttle counters) | All were standalone-architecture concerns; portal supplies execution infrastructure |
| docker-compose, Dockerfiles, loadtest, healthz, structured-log formatter | Standalone deployment/ops tooling |
| Per-officer API throttle | Keyed on the removed session identity; portal enforces admission control |

The per-domain *politeness* rate limiter (1 req/s per target hostname) was the
only Redis use inside crawl logic; it is now in-process
(`crawler/net/fetch.py::polite_rate_limit`). It is politeness, not security —
per-process pacing is acceptable for on-demand onboarding inspections.

## Entry point

```python
from crawler.service import inspect_website
from crawler.net.guard import URLValidationError

try:
    result = inspect_website("merchant-shop.example")   # returns a plain dict
except URLValidationError as exc:
    ...  # syntactically bad input — map to your 400
```

* Synchronous, thread-safe, returns a JSON-serializable `dict`.
* **Raises** only `URLValidationError` (bad input, checked before any network I/O).
* Every network-level outcome (SSRF block, DNS failure, redirect loop, timeout)
  is a **structured result** with `status: "failed"` and a distinguishable
  `failure_reason` — never an exception.
* One intelligence module crashing degrades to `{"status": "error"}` for that
  module only; the rest of the result is still produced.
* Optional kwarg `max_pages` bounds the crawl (default 25 pages, depth 2).

## CrawlResult structure (schema_version 2.0)

```jsonc
{
  "schema_version": "2.0",
  "crawler_version": "1.6.0+<git>",
  "input_url":      "merchant-shop.example",        // as submitted
  "normalized_url": "https://merchant-shop.example/",
  "domain":         "merchant-shop.example",        // registrable domain (eTLD+1)
  "status":         "done" | "failed",
  "failure_reason": null | "ssrf_blocked" | "unresolvable_host" |
                    "redirect_loop" | "too_many_redirects" | "fetch_failed: …",
  "ssrf_blocked":   false,
  "started_at":     "…ISO8601…", "finished_at": "…ISO8601…",

  // The explicit redirect answer (Phase 5 requirement):
  "redirect": {
    "status": "no_redirect" | "single_redirect" | "multiple_redirects" |
              "redirect_loop" | "too_many_redirects" | "blocked" | "fetch_failed",
    "redirect_count": 2,
    "hops": ["https://example.com/", "https://www.example.com/",
             "https://www.example.com/home"],           // in order, for display
    "chain": [ {"url": "...", "http_status": 301, "ip": "…",
                "ssrf_verdict": "allowed" }, … ],       // full per-hop detail
    "final_url": "https://www.example.com/home",
    "final_status": 200
  },

  "resolved_ips": {"hostname": "…", "addresses": ["…"], "resolved_at": "…"},
  "robots_txt":   {"status": "found|not_found|error", "crawl_delay": null, "disallowed_paths": []},

  // Each module returns a typed dict with its own "status"
  // ("found" / "not_found" / "redacted" / "error" / "blocked" — an errored
  // module is always distinguishable from a clean negative):
  "whois":      { "status", "registrar", "registration_date", "expiry_date",
                  "nameservers", "privacy_protected", "domain_age_days", … },
  "dns":        { "status", "records": {"A","AAAA","MX","TXT","NS","CNAME"}, "lookup_errors", … },
  "ssl":        { "status", "issuer", "subject", "valid_from", "valid_until",
                  "sans", "problems": ["expired","self_signed",…], "chain_valid" },
  "subdomains": { "status", "sources_run", "items": [{"name","source","sources","confidence","resolves"}] },
  "crawl":      { "status", "pages_crawled", "policies": {privacy|terms|refund_return|shipping|cookie:
                    {"status": "verified|link_found_unverified|link_dead|link_irrelevant_content|not_found|blocked",
                     "confidence", "link_url", "excerpt", "candidates": […trace…]}},
                  "discovered_policies", "pricing" (currencies/samples),
                  "contacts" (emails/phones/social), "age_gate", "limitations" },
  "tech_stack": { "status", "technologies": [{"name","category","confidence"}] }
}
```

Policy statuses are **content-verified**: `verified` means the page was fetched
and its text classified as that policy — never inferred from a link existing.

## What to copy vs. what must NOT be reintroduced

**Copy/integrate:** `backend/crawler/` only (the whole app, including `tests/`).
Everything the inspection needs lives inside that package.

**Optional:** `crawler/views.py` + `crawler/urls.py` (the DRF endpoint) — see
below; skip them entirely if the portal calls `inspect_website` directly.
`rest_framework` is only needed if you mount them.

**Test-only — do not deploy:** `backend/config/` (harness settings/urls),
`backend/conftest.py`, `backend/manage.py`, `backend/pyproject.toml`,
`requirements-dev.txt`. The crawler never imports `config`; it runs under the
portal's own settings module.

**Must NOT be reintroduced** (removed deliberately; re-adding any of these is a
regression): crawler-owned authentication/sessions/JWT handoff; crawler models,
migrations, or any persistent crawl/investigation/audit record; a crawler
Celery app, broker, beat, or result backend; Redis in any role (the politeness
limiter is in-process on purpose); result caching (the old 24h domain cache);
a crawler frontend or static-serving/nginx layer; the risk engine; healthz or
other standalone ops endpoints.

The preferred integration is the **direct Python call** —
`inspect_website(url)` from a portal view, service, or portal-owned task. The
DRF endpoint exists only for convenience and adds nothing the direct call
doesn't have.

## Integration steps

1. Copy/vendor `backend/crawler/` into the portal backend (or install the repo).
2. Add `"crawler"` to the portal's `INSTALLED_APPS` (needs `rest_framework`
   too only if you mount the optional view). No migrations will be created —
   the app has no models.
3. Call `inspect_website(url)` from portal code and hand the dict to your
   frontend / store it under *your* retention rules if you choose to.
4. (Optional) mount the HTTP endpoint:
   ```python
   path("api/v1/crawler/", include("crawler.urls"))
   ```
   and set `CRAWLER_API_PERMISSION_CLASSES = ["portal.permissions.IsOnboardingOfficer", …]`.
   The view **refuses to serve** if this setting is absent — the crawler ships
   no authorization and will not run open by accident.

### Celery/Redis requirements: none — but read this

The crawler introduces **no** broker, cache, or worker of its own. A full
inspection is bounded but slow: typically **20 s – 3 min** (politeness pacing at
1 req/s per host, up to 25 pages, WHOIS/DNS/SSL/crt.sh lookups; longer if
Playwright rendering is enabled). Therefore:

* If the portal already has Celery: wrap the call in a portal-owned task —
  `inspect_website` is a plain synchronous function and needs nothing else.
* Only if your gateway/request timeout comfortably exceeds the crawl duration
  should you call it inline in a request (the optional bundled view does this).

Do **not** re-add a second Celery/Redis stack for the crawler.

## Required dependencies

```
Django, djangorestframework (only for the optional view),
urllib3, certifi, dnspython, cryptography, python-dateutil,
tldextract, beautifulsoup4
```
Optional: `playwright` (+ `python -m playwright install --with-deps chromium`)
for JS rendering — several hundred MB; install only on workers that render.

## Settings / environment variables

| Setting | Default | Meaning |
|---|---|---|
| `RENDER_ENABLED` (env or setting) | off | opt-in headless-Chromium rendering of JS-heavy pages |
| `RENDER_MAX_CONCURRENCY` | 2 | concurrent renders per process (a render is a whole browser tab) |
| `CRAWLER_API_PERMISSION_CLASSES` | — | dotted DRF permission paths; required only to mount `crawler.urls` |

All other former env vars (POSTGRES_*, REDIS_URL, JWT_*, PORTAL_ORIGIN,
CRAWLER_ORIGINS, INVESTIGATION_CACHE_HOURS, throttle rates, …) are gone.

## Security assumptions (preserved — do not weaken)

* **SSRF guard**: `assert_public_target` runs **fresh before every outbound
  request** — initial fetch, every redirect hop, every crawled page, every
  rendered subresource. Private/loopback/link-local (incl. cloud metadata
  169.254.169.254)/reserved/multicast/non-global targets are refused; a mixed
  public+private DNS answer fails the whole host.
* **DNS rebinding**: the transport connects to the exact guard-validated IP;
  the hostname is used only for the Host header and TLS SNI/verification.
  Resolution happens once per hop, in the guard.
* **Rendering**: the browser never opens its own socket — every request is
  intercepted and fulfilled through `safe_fetch`; WebSockets, non-GET and
  non-http(s) schemes are blocked (fail closed).
* **Bounds**: connect 5 s / read 10 s timeouts, 3 MB body ceiling (12 MB for
  rendered subresources), max 10 redirects, explicit loop detection, bounded
  crawl budget, bounded render budget and hard per-render timeout.
* Scheme allowlist http/https; embedded credentials rejected; robots.txt
  honored during the crawl.
* **Logging privacy**: crawler loggers (`crawler.*`, `security.ssrf`) never log
  page content, response bodies, headers, or full URLs — hostnames only (URLs
  embedded in module-error messages are reduced to `scheme://host` before
  logging). Nothing is written to disk during an inspection (the PSL helper's
  tldextract cache is disabled). Results exist only in the returned dict; if
  the portal wants an audit trail it must build one deliberately, under its own
  retention policy. Note: exception MESSAGES raised to the caller (e.g.
  `failure_reason`) may contain the target URL — if the portal logs full
  tracebacks/results, that is the portal's retention decision.
* The caller is expected to run the crawler with **no inbound trust**: treat
  `inspect_website` input as untrusted user input (it is designed for that),
  and put portal authorization in front of any route that reaches it.

## Decisions where multiple approaches were possible

1. **Sync function vs. bundled async machinery** — chose a plain synchronous
   `inspect_website`. Rationale: the portal already owns execution
   infrastructure; shipping a queue would duplicate it (the crawl itself is
   sequential I/O; parallelizing modules wasn't worth new infrastructure).
2. **Optional DRF view kept** — a portal that wants an instant endpoint can
   mount it, but it hard-fails without portal-supplied permission classes.
   Alternative (no view at all) was rejected to keep integration friction low.
3. **Politeness limiter in-process** rather than deleted or Redis-backed —
   preserves the crawler's outbound behavior with zero infrastructure.
4. **App renamed `investigations` → `crawler`** — the old name described the
   removed persistence model; with no models/migrations the rename is
   mechanical and makes the integration (`INSTALLED_APPS += ["crawler"]`) clear.
5. **`config/` retained as a test harness** — pytest-django needs a settings
   module; keeping a minimal one lets the suite run with
   `pip install -r requirements-dev.txt && pytest` (no Docker, no DB, no Redis).

## Running the tests

```
cd backend
pip install -r requirements.txt -r requirements-dev.txt
python -m pytest -q          # 223 tests; network + DB fully mocked/blocked
python -m pytest -q -m live  # optional: hits real rdap.org / badssl.com / crt.sh
```
