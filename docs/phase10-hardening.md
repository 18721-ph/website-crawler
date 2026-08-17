# Phase 10 — Named hardening items

Accepted-for-now decisions that must be resolved before real merchant traffic,
tracked explicitly rather than left as "how it happens to work." Precedent: the
DNS-rebinding note (Phase 2) was surfaced this way and later actually fixed.

## H1 — Static / SPA serving in production (RESOLVED 2026-08-17)

**Was:** the built SPA (`frontend/dist`) bind-mounted and served by `runserver`'s
staticfiles handler — a dev convenience, not a deployment artifact (Django should
not serve static in production, and `runserver` is not a production server).

**Fix (done): nginx in front** — the standard, single-responsibility Django+SPA
split (chosen over WhiteNoise so the app server doesn't also serve JS bundles, and
so the edge is a natural home for future rate-limiting / security headers / TLS).

- `nginx/nginx.conf` (committed): `location /static/` is served straight from disk
  (a shared `staticfiles` volume); **everything else proxies to gunicorn**. nginx
  NEVER serves `index.html` itself.
- The web service now runs **gunicorn** and `collectstatic --clear` gathers the
  SPA bundle AND Django admin/DRF assets into the shared volume nginx reads
  (`STATIC_ROOT`). Under gunicorn `/static/*` would otherwise fall into the SPA
  catch-all — nginx intercepting it first is what makes the deployed shape correct.
- **`spa_index` is preserved as the single routing/auth authority:** the SPA shell
  (`/`) still proxies to Django, so the session gate AND the officer/merchant
  `<meta>` injection remain. Verified live: `GET /` through nginx returns the
  Django shell WITH the injected `officer-email` meta (not a raw nginx index.html).
- **Non-breaking transition:** the Origin lockdown / CSRF trust became multi-valued
  (`CRAWLER_ORIGINS`), so fronting the app with nginx (`:8080`) adds an entry
  origin WITHOUT dropping the still-valid direct/vite `:8000` origin — the exact
  silent origin/routing breakage this project has hit before during moves.

**Live-verified (2026-08-17):** through nginx `:8080` — `/static/assets/*.js` →
200 `application/javascript`; `/static/admin/css/base.css` → 200 (collectstatic
gathered Django assets too); `/healthz` → 200 proxied to gunicorn; `/` → 200 Django
shell with meta.

**CI guard:** a `nginx-routing` job (`.github/workflows/ci.yml`) stands up the real
compose stack (postgres/redis/web/nginx — deliberately NOT the heavy Chromium
worker; `CELERY_TASK_ALWAYS_EAGER` lets healthz pass) and asserts a `/static/` path
serves from disk and `/healthz` reaches gunicorn — so a routing regression can't
land silently.

*Note:* the dev compose keeps `DEBUG=1` (dev bypass etc.); a real production
deployment additionally sets `DEBUG=0`, `SESSION_COOKIE_SECURE=1`, a real
`JWT_HANDOFF_SECRET`, and TLS termination at nginx.

## H2 — DNS rebinding (RESOLVED, kept for the record)

Fixed in Phase 2: `net/fetch.py` pins the socket to the guard-validated IP; the
hostname is used only for Host header + TLS SNI, never re-resolved at connect
time. Listed here as the precedent for how H1 should eventually be closed.

## H4 — Handoff jti store fail-closed (RESOLVED 2026-08-16)

**The question that decided priority:** when the jti store is unreachable and
`verify_handoff_token` raises, does the officer end up rejected or in? **Traced
answer: rejected.** `establish_session()` runs in `start()` only after
`verify_handoff_token` *returns* claims; a store failure raises before the
return, so no session is created and no `Set-Cookie` is sent — it fails closed.
The only defect was the *form* of the failure: an uncaught exception → 500
(ugly, and in a misconfigured `DEBUG=True` prod would leak the decoded claims in
the traceback), plus the fragility that a future refactor moving
`establish_session` earlier could silently turn incidental fail-closed into
fail-open.

**Fix (done):** `verify_handoff_token` now catches a store failure on the jti
`cache.add`, logs it (`gateway.auth` logger — an operational signal for H-logging
below), and raises `HandoffError` → the same clean **401** as any other
verification failure. Fail-closed is now explicit and intentional, not incidental.
Covered by `test_handoff_fails_closed_when_jti_store_unavailable`.

## H5 — JS rendering via Playwright (RESOLVED 2026-08-16)

**The gap:** JS-rendered SPAs (e.g. bayes.co.ke) returned near-empty static HTML,
so the crawler saw no policy/pricing/contact content. Worse, a near-empty shell
that merely referenced `cdnjs.cloudflare.com` tripped the over-broad `"cloudflare"`
bot-challenge marker and was mislabeled **blocked** — a false negative dressed as
a block. Playwright rendering was deferred.

**Two fixes shipped:**

1. **Marker tightening (`crawl/parse.py`).** `"cloudflare"` / `"access denied"` are
   now *weak* markers that only count as a challenge when a blocking HTTP status
   (401/403/429/503) corroborates them; on a 200 only unambiguous phrases
   ("attention required", "checking your browser", "just a moment", …) count. A
   `cdnjs.cloudflare.com` reference on a near-empty 200 is now correctly treated
   as JS-rendered, not blocked. Regression tests:
   `test_cdnjs_cloudflare_spa_is_not_a_bot_challenge`,
   `test_weak_marker_still_blocks_on_blocking_status`.

2. **SSRF-safe rendering (`net/rendered_fetch.py`, opt-in `RENDER_ENABLED`).**

**The security core — every request routes through the SAME guard as a plain
fetch, not just the initial navigation.** A headless browser is a bigger SSRF
surface: the page's own JS can issue XHR/fetch, subresource loads, redirects, and
WebSockets. We intercept **every** request with a context-level
`context.route("**/*", …)` and *fulfill* it from `safe_fetch` — which runs
`assert_public_target` fresh AND connects to the guard-validated IP with the
pinned transport. The browser therefore never opens a raw socket of its own; it
is only a JS/DOM engine, and the DNS-rebinding gap is closed (the bytes come from
the exact IP the guard approved). Coverage proof: the interceptor sees the top
document, every iframe, and every subresource for the whole context lifetime;
`test_render_routes_subresources_through_the_same_fetch` asserts a subresource is
routed through our fetch, and `test_client_js_fetch_to_internal_ip_is_aborted`
(the tier-1 test) proves client-side JS `fetch()` to a loopback canary is aborted
and the canary is **never** hit.

**Async, so a slow site can't stall the browser (H1 hardening).** `safe_fetch`
blocks (urllib3). On Playwright's single SYNC dispatcher thread, each subresource
fetch would serialise the page's dozens of scripts and, worse, prevent the
navigation timeout from ever firing — a heavy SPA (Vue app + Google Tag Manager +
vendor bundles) would stall indefinitely. So rendering uses the ASYNC Playwright
API and runs each blocking `safe_fetch` in a thread-pool executor: subresource
fetches proceed concurrently, the event loop stays responsive, and a genuine
**hard overall-timeout** (`asyncio.wait_for`, ~50 s) can always cancel a stuck
render → it degrades honestly instead of hanging. Test:
`test_hard_overall_timeout_cancels_a_stuck_render` (a 30 s stuck fetch is
cancelled in < 15 s).

**Fail closed for anything we can't route-and-pin:** non-GET methods, `ws://`
WebSockets (blocked via `route_web_socket`, never connected to a server),
`file://`/`ftp://`/other non-http(s) schemes — all aborted, recorded in
`blocked_requests`. `data:`/`blob:`/`about:` (no network I/O) proceed. Skipped
(not security, just cost/reliability): image/font/media resource types; pure
analytics/ads/tag-manager hosts (Google Tag Manager et al. — never carry policy
content, and they make heavy SPAs slow/flaky); and **speculative
`prefetch`/`prerender` requests** — bundlers emit `<link rel=prefetch>` for
*every* future route chunk (zamupay fired **218**), which through our slower
guarded proxy drowned the critical resources so the app never mounted. Skipping
them was the difference between 0 and a fully-rendered DOM.

**Waits for content, not a fixed timer.** After `domcontentloaded` we
`wait_for_load_state("networkidle")` (bounded) so an SPA's bundles/data actually
finish and its content mounts before we snapshot — a fixed settle snapshotted the
empty shell.

**Bounded, per Phase 5 intent:** rendering triggers ONLY when the near-empty-
static heuristic fires (`js_rendered_suspected`); rendered pages reveal links back
into the SAME BFS queue under the SAME `max_pages`/`max_depth`/`robots` bounds (no
budget increase); explicit timeouts (20 s nav, 20 s networkidle, 50 s hard
overall); a separate measured concurrency ceiling (`RENDER_MAX_CONCURRENCY=2`, see
loadtest-baseline.md §4). `render_engine_used` genuinely reports
`static`/`playwright`/`mixed`. A policy page that is itself a JS soft-404 SPA route
is rendered and re-classified — §5.2 content-is-truth applies to the status code
too. Render failure degrades honestly (`render_failed`, never a false empty
`not_found`).

**Well-known-path probe (for policies referenced but not hyperlinked).** Some
SPAs render their footer "Privacy Policy" / "Terms" as JS click-handlers on
`<span>`/`<div>`, NOT `<a href>` — invisible to any link-based crawler even with
perfect rendering (real case: zamupay.com). So for a policy the page MENTIONS by
name (`parse.policy_mentioned`, multi-word hints to avoid incidental matches) but
we didn't verify by link, we probe a few conventional paths
(`WELL_KNOWN_POLICY_PATHS`) and content-verify them — §5.2 still holds, a path
only counts if what it serves READS like that policy. Gated by mention (never
fan out paths on arbitrary sites) and capped at ONE render per policy type (an
SPA catch-all returns a near-empty shell for every path; rendering each guess is
expensive with low yield). Provenance is recorded (`probed: true`). Tests:
`test_well_known_path_probe_finds_unlinked_policy`,
`test_probe_does_not_run_for_unmentioned_policies`.

**Live proof (2026-08-16):**
- **bayes.co.ke** — BEFORE (static): all policies `not_found`, engine `static`.
  AFTER: engine `mixed`, `bot_challenge_detected: false`, **privacy `verified`
  (0.8), terms `verified` (1.0)**, rest honestly `not_found`.
- **zamupay.com** (Vue SPA, 218 prefetch chunks, footer links are JS handlers) —
  BEFORE: everything `not_found`. AFTER: engine `mixed`, **privacy `verified`
  (0.8) via the well-known-path probe** (`/privacy-policy`, itself a JS soft-404
  SPA route that renders a 14 k-char policy). terms honestly `not_found` — its URL
  is neither conventional nor hyperlinked, so it is genuinely undiscoverable
  without executing its specific click handler; the probe correctly refused to
  mark it (the `/terms-*` guesses render a generic fallback page, score 0.2).
  Cost: heavy SPAs take 1–2 min to fully render+probe — acceptable for opt-in
  rendering, well within the 30-min Celery task limit.

### Infra — where rendering runs (recommendation, follow-up to wire the queue)

Playwright + Chromium is the heaviest dependency in the project (~several hundred
MB + OS libs) and its safe concurrency is much lower than the static crawl's.
**Recommendation: a SEPARATE rendering-capable worker image on its own Celery
queue**, not baked into the base image:

- The base image stays lean — the web (gunicorn) and beat services never render.
  Rendering deps live only in `Dockerfile.render` / `requirements-render.txt`.
- Rendering wants its OWN `--concurrency` matched to `RENDER_MAX_CONCURRENCY`
  (measured ceiling 2 on 4 CPUs), independent of the static worker — a shared
  worker would let renders starve or OOM the light static tasks.
- Blast radius: a leaking/crashing Chromium is isolated to the render worker.

*Trade-off:* more moving parts (a second image + queue routing) vs. a bigger
single image with simpler ops.

**What is wired now (2026-08-16):** the compose `worker` service builds from
`Dockerfile.render` (Playwright + Chromium) with `RENDER_ENABLED=1`, so the dev
pipeline renders inline; `web` and `beat` stay on the lean base image and never
render. This is the "one bigger worker, simpler ops" option.

**Named follow-up (not yet wired):** the full split — route the crawl module's
render calls onto a dedicated `render` Celery queue with its OWN
`--concurrency = RENDER_MAX_CONCURRENCY`, so renders can't starve/OOM the light
static crawl tasks. Until then, keep the single render-worker's concurrency low.

## H3 — Per-investigation audit endpoint (RESOLVED 2026-08-16)

`AuditLog` was append-only and populated, but no API exposed its entries — the
frontend's `AuditTimeline` derived a lifecycle from the record's timestamps.

**Fix (done):** the detail response now carries the full trail. `AuditEventSerializer`
(read-only: `id`, `action`, `officer_id`, `source`, `detail`, `created_at`) is
nested as `audit_events` on `InvestigationSerializer`, oldest-first
(`AuditLog.Meta.ordering = ["id"]`); `InvestigationDetailView` `prefetch_related`s
it (no N+1). The list endpoint (`InvestigationSummarySerializer`) deliberately
does NOT carry it — the full per-event trail is a detail-only concern. The
frontend `AuditTimeline` now renders this real feed (created/started/completed/
report_viewed/decision_recorded/ssrf_guard_tripped/…), falling back to the derived
lifecycle only when the feed is absent. Tests:
`test_detail_response_exposes_audit_trail`, `test_decision_appears_in_the_audit_trail`,
`test_summary_list_does_not_carry_the_full_trail`.
