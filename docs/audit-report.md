# Full System Audit v2 — Security, Production & Dev Readiness

**Date:** 2026-08-17 · **Scope:** the system as it stands — nginx front door, the
Playwright JS-render path, the v1.5 policy-detection redesign, the dev-only auth
bypass + token tool, Phases 0–10. **Nature:** review only — nothing here was
fixed; findings are reported. System map lives separately in
[system-map.md](./system-map.md).

Severity legend: **critical** (stop a production rollout) · **high** · **medium**
· **low** · **informational**.

---

## Section 1 — Prior open items, re-verified (not taken on faith)

| # | Item | Status | Evidence |
|---|---|---|---|
| 1 | Request-level rate limit on `POST /api/v1/investigate/` | **NOT RESOLVED** (med) | No DRF throttle anywhere (`grep throttle/RateLimit/DEFAULT_THROTTLE` in views/settings → none). The only limiter is the *per-domain outbound* `redis_rate_limit` in `net/fetch.py` — a politeness control, not request admission. A caller can still submit investigations as fast as the session allows. |
| 2 | Retention/cleanup of old failed investigation rows | **NOT RESOLVED** (low) | No cleanup task, no `CELERY_BEAT` schedule, no prune/retention code (grep → none). Failed rows accumulate indefinitely. |
| 3 | H1–H5 (`phase10-hardening.md`) | **RESOLVED** | All five marked RESOLVED. **H5 re-verified LIVE this audit**: `test_client_js_fetch_to_internal_ip_is_aborted` → **1 passed** (the dedicated client-side-JS SSRF test, not just a status line). |
| 4 | In-flight dedup (constraint, migration 0009) | **RESOLVED, still enforced** | `models.py` `one_active_investigation_per_domain` `UniqueConstraint` present; `views.py` in-flight `deduplicated` path present; `makemigrations --check` clean. Independent of nginx/policy work (DB constraint + view logic), so unaffected by them. |
| 5 | `hard_flag`/unverifiable/recommendation resolution (Phase 0) | **INTACT** | `risk/engine.py`: `max_severity(*recs)` 3-way (band/hard_flag/unverified), `_is_unverifiable` reads `unverifiable_statuses`, `when_unverifiable` mode. Matches the documented rules. |
| 6 | Policy redesign (v1.5) | **RESOLVED** | Postgres was pending in the last report — **now confirmed 286 passed on Postgres** (clean run, bypass off) matching SQLite. The "second real-world miss" was **not a separate site** — both misses were Jumia (refund `/sp-help/?page=create+a+return`, privacy `/sp-privacy/`); both are regression-tested (`test_jumia_refund_resolves_to_genuine_page_not_login`, `test_jumia_privacy_and_cookie_get_distinct_correct_resolution`). *Context: a deeper v1.6 redesign is **planned and awaiting sign-off** — a deliberate open item, not a regression.* |
| 7 | Dev bypass + token tool refuse outside DEBUG | **RESOLVED, re-verified LIVE** | Ran the actual failure cases: `DJANGO_DEBUG=0 DEV_AUTH_BYPASS_ENABLED=1 manage.py check` → **`SystemCheckError: (gateway.E001) … never valid`** (app refuses to boot). `DJANGO_DEBUG=0 manage.py create_handoff_token …` → **`CommandError: … DEV/STAGING-ONLY tool and refuses to run`**. |

---

## Section 2 — SSRF deep-dive (the most important section)

**Every outbound-capable call site was enumerated by grep and each confirmed
routed through the guard. No ungoverned path was found** — the single most
important positive result of this audit.

| Call site | Path | Guarded? |
|---|---|---|
| `net/fetch.py` `safe_fetch` / `_pinned_transport` | plain HTTP | ✅ `assert_public_target` fresh per hop; urllib3 pool connects to the **validated IP**, hostname only as Host/SNI |
| `net/fetch.py` `fetch_robots` | robots.txt | ✅ via `safe_fetch` |
| `crawl/service.py` `_fetch_page` / `_fetch_sitemap_candidates` / `_fetch_policy_page` | crawl pages, **sitemap.xml, ranked multi-candidate** | ✅ all via injected `fetch` (= `safe_fetch`) |
| `net/rendered_fetch.py` (Playwright interceptor) | rendered subresources | ✅ every request **fulfilled from `safe_fetch`**; the browser never opens a socket |
| `services/ssl_service.py` `_handshake` | TLS handshake (`socket.create_connection`) | ✅ `resolve_public_addresses(hostname)` → connect to validated IP, `server_hostname` for SNI |
| `services/whois_service.py` `_query_server` | WHOIS port-43 (`socket.create_connection`) | ✅ `resolve_public_addresses(server)` → connect to validated IP, bounded read + timeout |
| `services/subdomain_service.py` | crt.sh | ✅ via `safe_fetch` |
| `services/tech_service.py` | tech fingerprint fetch | ✅ via `safe_fetch` |
| `net/guard.py` `socket.getaddrinfo` | DNS resolution | ✅ this *is* the guard |
| `services/dns_service.py` | dnspython MX/TXT/NS | ⓘ DNS **queries** (not HTTP) — not an SSRF surface; the resolver connects to the system DNS server, not attacker hosts. A/AAAA come from the guard's `resolved_ips`. **Low-risk, noted.** |

**DNS-rebinding pinning holds on every path** (informational, confirmed):
- Plain fetch pins to the validated IP (name never re-resolved at connect).
- SSL and WHOIS `create_connection` to the **already-validated** IP from `resolve_public_addresses`.
- Rendering: the browser is fed bytes `safe_fetch` already pulled from the validated IP — it never resolves or connects itself, so pinning holds end-to-end. (The route handler additionally fails-closed on non-GET, `ws://`, `file://`, and any non-http(s) scheme — tests `test_client_js_post_is_failed_closed`, `test_client_js_websocket_is_failed_closed`.)

**Redirect handling** — every hop independently re-validated: `safe_fetch` calls `assert_public_target(current)` fresh each hop (fix-8), so a clean-start→internal-end chain is caught at the turning hop. A *delay between hops* gains an attacker nothing: there is no cached verdict — each hop resolves + validates + pins anew. (Phase 2 has a live test against a real redirect→metadata-IP chain.)

**Distinguishable failure states preserved** (informational): `SSRFBlockedError` vs `DNSResolutionError` vs `FetchError`/`TooManyRedirectsError` vs `bot_challenge_detected` vs `js_suspected` are distinct classes/flags. The JS-render-needed signal (`looks_near_empty`/`js_suspected`) added by the render work is a **separate** flag and did **not** collapse the original SSRF/DNS/bot distinctions.

**Rate limiter degrades open, guard never does** (informational): `redis_rate_limit` swallows `RedisError` (`except redis_lib.RedisError: pass`) — politeness fails open; the guard (security) has no such branch and never degrades.

**Broader discovery is still bounded** (informational): the v1.5 candidate discovery drops robots-disallowed paths (`_gather_candidates` filters on `_disallowed`; test `test_robots_disallowed_policy_candidate_is_not_fetched`), stays same-registrable-domain, and is capped (`MAX_CANDIDATES_PER_TYPE=5`, `MAX_POLICY_RENDERS=8`, `MAX_SITEMAP_CANDIDATES=500`). No unbounded fetch surface was introduced.

**Section 2 verdict:** no critical SSRF findings. The guard's reach was successfully extended to the render, policy-discovery, SSL and WHOIS surfaces.

---

## Section 3 — Security beyond SSRF

**Auth boundary** — *informational, with a minor coverage note.* Rejection cases tested in `test_handoff_and_lockdown.py`: bad signature (`wrong_secret`), malformed, missing token, missing required claim, **single-use replay**, and jti-store-unavailable **fail-closed**. Note (low): token **expiry** and **wrong aud/iss** are enforced by the same `verify_handoff_token` decode path but are not each *individually* parametrized — worth adding for completeness. No code path creates a session without verification except the two designed dev exceptions, both re-verified live (§1.7).

**CORS/CSRF/Origin** — **finding (medium).** `CORS_ALLOWED_ORIGINS = [PORTAL_ORIGIN]` (single origin, no wildcard, `CORS_ALLOW_ALL` unset) and `CSRF_TRUSTED_ORIGINS = CRAWLER_ORIGINS` are correctly restrictive and tested (`test_cors_allowlist_is_exactly_the_portal_origin`, `test_csrf_trusted_is_crawler_own_origin_not_portal`). **But** `CRAWLER_ORIGINS` **defaults to `CRAWLER_ORIGIN` (`http://localhost:8000`) when unset** — a production deployment that forgets to set it would trust a dev origin. The dev compose value `http://localhost:8080,http://localhost:8000` is correct *for dev*. Not a code wildcard; a deployment-config trap. **Recommend:** fail loudly if `CRAWLER_ORIGINS` is a localhost value while `DEBUG=False`.

**nginx static-serving safety** — *informational, clean.* `location /static/ { alias /var/www/static/; try_files $uri =404; }` (no fallthrough to arbitrary paths), `location / { proxy_pass … }`. No `autoindex` (directory listing off by default), no server-level `root`. Trailing-slash `location`+`alias` is the traversal-safe form. It serves only `/static/` from the collected dir and proxies everything else.

**Audit-log immutability** — *informational, clean.* Migration 0008: Postgres `BEFORE UPDATE OR DELETE` trigger `RAISE EXCEPTION` **plus** `REVOKE UPDATE, DELETE … FROM PUBLIC`; SQLite `BEFORE UPDATE` `RAISE(ABORT)`. DB-level on both engines (tests `test_audit_log_rejects_update/delete_at_db_level`).

**Secrets** — *informational, clean (one note).* `.env.example` is placeholders only (`change-me`, `crawler`/`crawler`, `DEV_AUTH_BYPASS_ENABLED=0`). Secrets are env-injected; nothing hardcoded. Note (low): `JWT_HANDOFF_SECRET` and `CRAWLER_ORIGINS` are *not* in `.env.example`, so a new deployer isn't reminded to set them — the secret has an insecure default in `settings.py`.

**Dependency scan** — **finding (informational/low).** `pip-audit -r requirements.txt` → **0 vulns**; `-r requirements-render.txt` (Playwright) → **0 vulns** (Playwright's larger surface is clean); `npm audit` (frontend, incl. dev) → **0 vulns**. **`requirements-dev.txt` → 1: `pytest 8.4.2` (PYSEC-2026-1845, fix 9.0.3)** — a dev/test-only dependency, never shipped in any production image. Bump when convenient.

**Injection surface** — *informational, with one ReDoS note.* No raw-SQL interpolation of untrusted input (the audit trigger uses a static message, deliberately `%`-free — the earlier psycopg placeholder bug). Policy classification matches with `str in str` (`classify_policy_content`) and `re.search` of **escaped fixed** policy tokens (`_token_present`) — the *pattern* is never attacker-controlled, so no ReDoS there. **Finding (low):** `PHONE_RE` and the pricing regexes in `parse.py` have nested quantifiers applied to *attacker-controlled page text*; a crafted page could induce heavy backtracking. Bounded by `visible_text` length (≤ a few MB) but worth a targeted ReDoS check / `regex`-module timeout.

**Adversarial pass — actually attempted:**
- ✅ **Rendering-path SSRF (live):** `test_client_js_fetch_to_internal_ip_is_aborted` re-run → **passed**; JS `fetch()` to a loopback canary is aborted, canary never contacted.
- ✅ **Gaming candidate ranking (live):** `test_strong_signal_thin_content_is_not_verified_but_high_confidence` re-run → **passed**; a perfectly-labelled "Privacy Policy" anchor pointing at thin content lands on `link_irrelevant_content` with high confidence, **never `verified`** — the principle holds.
- ✅ **Decision override without a note:** returns **422 `note_required`** (`test_decision_override_requires_note`).
- ✅ **Redirect-delay SSRF:** neutralized by design — fresh per-hop re-validation, no cached verdict (§2).
- ⚠️ **Accessing another officer's investigation by ID** — **finding (medium).** `InvestigationDetailView.get` fetches by id with **no per-officer ownership/authorization check** — any authenticated officer can read any investigation. IDs are **UUIDv4** (not incrementing → not guessable), and a shared compliance-team model may make cross-visibility acceptable *by design*, but there is no access control and no decision recorded that this is intended. Surface it and decide explicitly.

---

## Section 4 — Production readiness

| Item | Status | Evidence |
|---|---|---|
| Structured logging | **MET** | `config/log.py` `JsonFormatter`; `LOG_FORMAT=json` in deploy |
| Alerting on Celery task failures | **MET (wired)** | `celery_task_failed` event + `observability.md` alert row + runbook |
| Alerting on SSRF trips (pre-check + redirect + **render**) | **MET** | `observability.md` documents `ssrf_guard_tripped` phases `pre_check` / `redirect_hop` / `rendered_subrequest` |
| H1–H5 status | **MET** | all RESOLVED (H1 2026-08-17, H2–H5 2026-08-16) |
| nginx serving live-verified | **MET** | this project verified: `/static/*.js`→200, `/static/admin/css/base.css`→200, `/healthz`→200 proxied, `/`→200 Django shell **with injected `officer-email` meta** |
| CI `nginx-routing` runs & passes on a real push | **PARTIAL** | the job is defined and wired to `push`/`pull_request` and its logic was verified live — but I **cannot confirm a green run on an actual push** from here (no CI/git-history access). |
| Secrets env-injected, not baked | **MET** | `.env.example` placeholders; compose env; Dockerfiles `COPY` code only |
| Migrations apply cleanly from zero on Postgres | **MET** | container `migrate` applied cleanly on the fresh pg volume; `makemigrations --check` clean; CI `test-postgres` builds schema each run |
| 3 runbooks, each tied to a real event | **MET** | `runbooks.md`: triggers `celery_task_failed`, `ssrf_guard_tripped`, `module_error` |
| Load test reflects current arch (incl. render) | **MET** | `loadtest-baseline.md` §4 "Playwright rendering — a separate, much lower ceiling" (measured) |
| Render concurrency ceiling measured, not guessed | **MET** | §4 table: ceiling **2** on 4 CPUs, ~1 render/2 CPUs, ~400 MB/slot |
| Dedicated render-queue follow-up still a deliberate deferral | **MET** | documented open in H5 infra section |
| CI runs full suite on both engines & blocks merge | **PARTIAL** | `lint-and-test-sqlite` + `test-postgres` both run the suite; "**blocks merge**" depends on branch-protection settings, which I can't verify from here |

---

## Section 5 — Development readiness (tested from near-clean, docs-only)

Both dev paths **work**, but the documentation to reach them does not exist as a
single guide.

- **Full Docker stack** — **works.** `docker compose up -d` brings up postgres/redis/web/nginx/worker; `healthz`→`{db:ok,redis:ok,celery:ok}`; the app serves via nginx `:8080`. **Undocumented prerequisites (finding, medium):** you must `npm run build` in `frontend/` *first* (collectstatic + `spa_index` need `frontend/dist`); the root `.env` is what feeds `DEV_AUTH_BYPASS_ENABLED`; the first `worker` build is heavy (Playwright + Chromium, ~1 GB). None of this is written down.
- **No-Docker fallback** — **works.** SQLite + `CELERY_TASK_ALWAYS_EAGER=1` + `runserver`; full suite **286 passed** this way. Undocumented that EAGER is what lets you skip Redis/Celery.
- **Dev-token mint-and-click** — **works** (`create_handoff_token` under `DEBUG=1`), and `DEV_AUTH_BYPASS_ENABLED` is a valid separate path.

**Finding (medium): there is no `README` or setup doc anywhere** (`ls README*` at root/`backend`/`docs` → none). Setup currently lives in `docker-compose.yml` comments and prior chat — i.e. tribal knowledge. A new engineer cannot stand this up from the repo alone. *This is a documentation failure more than a code one, and it's the highest-value dev-readiness fix.*

---

## Prioritized summary

**Stop-ship / fix before real traffic:** *(none are "critical" — no rollout-blocking security hole was found).*

**Fix soon (medium):**
1. **Per-officer authorization** on investigation detail (or an explicit, recorded decision that cross-visibility is intended). §3.
2. **Request-level rate limiting** on `POST /investigate` (abuse/DoS admission control). §1.1.
3. **`CRAWLER_ORIGINS` prod guard** — refuse a localhost value under `DEBUG=False`. §3.
4. **A setup `README`** covering both dev paths + the `npm run build` prerequisite. §5.

**Can wait (low / informational):**
5. Retention/cleanup for old failed rows (§1.2).
6. `pytest` dev-dep bump to 9.0.3 (§3).
7. ReDoS review of `PHONE_RE`/pricing regexes (§3).
8. Parametrize expiry + aud/iss handoff rejections; add `JWT_HANDOFF_SECRET`/`CRAWLER_ORIGINS` to `.env.example` (§3).

**Already fine:** SSRF reach (all 9 surfaces guarded, pinning end-to-end), audit-log immutability, nginx static safety, secrets handling, production-dep vulns (clean), H1–H5, render ceiling measured, both-engine tests green.
