# Crawl-module load test — baseline & concurrency ceiling (Phase 10)

Reproducible harness: `backend/loadtest/crawl_loadtest.py`, run in the web
container (`docker compose exec -T web python -m loadtest.crawl_loadtest`).
Measured 2026-08-16 (dev stack: 1 web, 1 worker, Postgres 16, Redis 7).

The deliverable is the **measured baseline and what it implies** — not a raised
ceiling. Per the brief, the ceiling is only raised after measuring, and with a
stated reason.

## 1. SSRF guard validation is NOT the bottleneck

| Operation | Throughput | Per call | Nature |
|---|---|---|---|
| IP validation (`resolve_public_addresses` on literals) | ~15,000/s | ~67 µs | pure CPU |
| `normalize_url` | ~35,000/s | ~28 µs | pure CPU |
| `assert_public_target` incl. real DNS | ~59/s/thread | ~17 ms | **DNS-bound** |

The guard's own added cost is microseconds. The 17 ms is DNS resolution — the
same cost any HTTP client pays, and it parallelizes across concurrent workers.
**Implication:** the guard does not constrain crawl concurrency; the DNS
resolver and target round-trips do.

## 2. Per-domain politeness limiter protects the target site

`safe_fetch`'s `redis_rate_limit` is a **global per-hostname** lock
(`ratelimit:{host}` in Redis), so it holds *across* investigations, not just
within one:

| Scenario | Measured | Behavior |
|---|---|---|
| 2 concurrent fetches, **different** domains | ~16 ms total | no cross-throttle — different hosts run freely ✅ |
| 2 concurrent fetches, **same** domain | first ~19 ms, second ~1098 ms | second waits ~1 s (min_interval) — serialized ✅ |

**Implication:** two officers investigating the *same* merchant at once have
their outbound fetches to that host serialized to ≥1 s apart, regardless of
global concurrency. Different merchants never throttle each other. `robots.txt`
is fetched and enforced *per investigation* (Phase 5), so disallow rules hold
under concurrency too.

## 3. 24h cache concurrent-submission race — FOUND and FIXED

**Finding:** 5 truly-concurrent POSTs for a never-seen domain each missed the
cache (only DONE investigations were checked) and created **5** Investigation
rows → 5 full pipelines, 5 crawls of the same target. The §2 limiter kept the
target itself safe (fetches serialized), so it was wasted compute + a doubled
per-investigation page budget, not a politeness breach — but a real defect.

**Fix:** an in-flight dedup in `InvestigateView` (a submission for a domain
already `pending`/`running` returns that id, `deduplicated: true`, even with
`force`), backed by a DB-level partial unique constraint
`one_active_investigation_per_domain` (≥1 active per domain) that closes the
truly-simultaneous race — if two requests both pass the check, only one
`create()` wins; the other catches `IntegrityError` and returns the in-flight
id. **Re-measured: 5 concurrent → 1 created, 4 deduped.** Covered by
`test_inflight_investigation_is_deduped_not_duplicated`,
`test_db_constraint_blocks_two_active_investigations_per_domain`, and siblings.

## Concurrency ceiling — recommendation

**Where the limits actually are:** not the guard (µs), not per-domain politeness
(the limiter self-regulates per host). The real bounds on how many
investigations run at once are **(a) Celery worker concurrency × per-task
resource use** (each crawl parses HTML with BeautifulSoup — CPU + memory), and
**(b) outbound DNS/bandwidth**.

**Recommendation — raise gradually, measure the worker, not the guard:**
1. Start with worker concurrency **4–8** (current dev runs a single default
   worker). This is safe on the evidence above: the guard and per-domain
   politeness scale fine; the unknown is worker CPU/RAM per concurrent crawl.
2. Before raising to N+1, measure **worker CPU and memory** and the
   `module_error` rate (observability.md) under sustained load at N — an
   elevated `module_error` rate or memory pressure is the signal that N is the
   ceiling, not a throughput number.
3. Because the per-host limiter is global, raising global concurrency does NOT
   increase load on any single target — so the ceiling is an *infra* decision
   (our workers), decoupled from politeness (already guaranteed).

Re-run `loadtest/crawl_loadtest.py` after any worker-concurrency change and
record the new numbers here.

## 4. Playwright rendering — a SEPARATE, much lower ceiling (Phase 5 / H1)

JS rendering (`net/rendered_fetch`, opt-in via `RENDER_ENABLED`) is **far** heavier
per task than a static crawl — a whole headless Chromium tab, not `requests` +
BeautifulSoup — so it is capped independently by `RENDER_MAX_CONCURRENCY` (per
process), NOT by the static-worker figure in §3.

**Measured 2026-08-16** (4-CPU dev box; each task launches Chromium and renders a
2,000-node DOM through the SSRF-safe route path; image/font/media subresources
are skipped):

| Concurrent renders | Wall | Per-render avg | Peak RSS | Verdict |
|---|---|---|---|---|
| 1 | 3.0 s | 3.0 s | 376 MB | baseline |
| 2 | 3.5 s | 3.5 s | 686 MB | near-linear — **safe** ✅ |
| 4 | 18.7 s | 18.0 s | 1,393 MB | **cliff** — 5× latency (CPU thrash) ❌ |
| 8 | 16.3 s | 15.5 s | 2,346 MB | thrashing ❌ |

**Ceiling on this box: 2.** Latency holds at ~3.5 s through concurrency 2, then
jumps 5× at 4 — four Chromium instances (each multi-threaded) oversubscribe four
cores. **Rule of thumb: ~1 concurrent render per 2 CPUs, budget ~400 MB RAM per
slot.** `RENDER_MAX_CONCURRENCY` defaults to **2** for exactly this reason;
re-measure on the target box before raising it, and set the render Celery queue's
`--concurrency` to the same number (see Dockerfile.render / H1 in
phase10-hardening.md). Reproduce with `scratchpad/render_bench.py`-shaped sweeps.

**Why so much lower than the static ceiling:** a static crawl task is I/O-bound
(DNS + socket), so many overlap cheaply; a render task is CPU+RAM-bound (layout,
JS execution) and each one wants multiple cores. Sharing one worker/queue for
both would let renders starve or OOM the light static tasks — hence the separate
queue recommendation.

**Wall-clock on real heavy SPAs is much higher than the synthetic sweep above.**
The table measures a small fixture DOM; a real asset-heavy SPA (e.g. zamupay.com:
a Vue app whose every request is re-fetched through our guarded single-connection
proxy, plus a `networkidle` wait for the app to mount, plus up to one render per
probed policy path) takes **~1–2 min per full crawl**. That is the cost of
SSRF-safe rendering (no native keep-alive/HTTP-2 multiplexing) and is acceptable
for opt-in rendering — it is well within `CELERY_TASK_TIME_LIMIT` (30 min). If it
ever needs to be faster, the lever is connection pooling in the guarded transport
(keeping the pinned-IP SSRF property), not weakening the guard.
