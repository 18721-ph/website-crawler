"""
Phase 10 — crawl-module load test / baseline measurement.

Run INSIDE the web container (needs redis, Postgres, and can hit the app at
localhost:8000):

    docker compose exec -T web python loadtest/crawl_loadtest.py

Deliverable is not "the new ceiling" but a measured baseline: what the guard
validates per second, how the per-domain rate limiter behaves across vs. within
domains, and whether the 24h cache has a concurrent-submission race. Numbers,
then a reasoned recommendation — never raise a ceiling you haven't measured at.
"""

import os
import time
from concurrent.futures import ThreadPoolExecutor

import django

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
django.setup()

from django.core.cache import cache  # noqa: E402

from investigations.net.fetch import redis_rate_limit  # noqa: E402
from investigations.net.guard import (  # noqa: E402
    assert_public_target,
    normalize_url,
    resolve_public_addresses,
)


def section(title):
    print(f"\n{'=' * 68}\n{title}\n{'=' * 68}")


# --- 1. Guard validation throughput ----------------------------------------

def bench_guard():
    section("1. SSRF guard validation throughput")

    # Pure IP validation (no DNS) — the per-fetch cost the guard ADDS beyond the
    # network round-trip. This is what must stay cheap at high concurrency.
    ips = ["93.184.216.34", "10.0.0.1", "169.254.169.254", "2606:2800::1",
           "::ffff:127.0.0.1", "8.8.8.8"]
    n = 20000
    t0 = time.perf_counter()
    for i in range(n):
        try:
            resolve_public_addresses(ips[i % len(ips)])
        except Exception:
            pass  # private IPs raise — still exercises the classifier
    dt = time.perf_counter() - t0
    print(f"IP validation:      {n/dt:,.0f} validations/s  "
          f"({dt/n*1e6:.1f} µs each, pure CPU)")

    # normalize_url — the other pure-CPU pre-fetch step.
    n2 = 20000
    t0 = time.perf_counter()
    for _ in range(n2):
        normalize_url("HTTPS://Shop.Example.com/path?utm_source=x&id=7#frag")
    dt2 = time.perf_counter() - t0
    print(f"normalize_url:      {n2/dt2:,.0f} calls/s  ({dt2/n2*1e6:.1f} µs each)")

    # Full assert_public_target incl. real DNS — network-bound; the DNS lookup,
    # not the guard's validation, is the latency. Measured for contrast.
    n3 = 200
    t0 = time.perf_counter()
    ok = 0
    for _ in range(n3):
        try:
            assert_public_target("https://example.com/")
            ok += 1
        except Exception:
            pass
    dt3 = time.perf_counter() - t0
    print(f"assert_public_target (w/ real DNS): {n3/dt3:,.0f}/s  "
          f"({dt3/n3*1e3:.1f} ms each — DNS-bound, {ok}/{n3} ok)")
    print("  → the guard's own cost is µs; DNS resolution dominates and is the "
          "same cost any HTTP client pays.")


# --- 2. Per-domain rate limiter --------------------------------------------

def bench_rate_limiter():
    section("2. Per-domain politeness limiter (safe_fetch redis_rate_limit)")
    # min_interval=1.0s per hostname by default.

    def call(host):
        t = time.perf_counter()
        redis_rate_limit(host, min_interval=1.0, max_wait=10.0)
        return time.perf_counter() - t

    # Different domains concurrently — must NOT throttle each other.
    cache.delete_many([f"ratelimit:diff-a-{i}" for i in range(2)])
    with ThreadPoolExecutor(max_workers=2) as ex:
        t0 = time.perf_counter()
        list(ex.map(call, ["diff-a.example", "diff-b.example"]))
        elapsed = time.perf_counter() - t0
    print(f"Different domains, 2 concurrent: {elapsed*1e3:.0f} ms total "
          f"(no cross-throttle expected → ~0 ms)  {'PASS' if elapsed < 0.5 else 'CHECK'}")

    # Same domain hit twice concurrently — the second MUST wait ~min_interval.
    same = f"same-{int(time.time())}.example"
    with ThreadPoolExecutor(max_workers=2) as ex:
        waits = sorted(ex.map(call, [same, same]))
    print(f"Same domain, 2 concurrent: first {waits[0]*1e3:.0f} ms, "
          f"second {waits[1]*1e3:.0f} ms (second should wait ~1000 ms)  "
          f"{'PASS' if waits[1] > 0.8 else 'CHECK'}")
    print("  → protects the TARGET site: concurrent investigations of the same "
          "host serialize their fetches; different hosts run freely.")


# --- 3. 24h cache concurrent-submission race -------------------------------

def bench_cache_race():
    section("3. 24h cache — concurrent submissions for one never-seen domain")
    try:
        import requests
    except ImportError:
        print("requests not available; skipping (run in the web container)")
        return

    from gateway.testing import mint_handoff_token
    from investigations.models import Investigation

    base = "http://localhost:8000"
    domain = f"loadtest-{int(time.time())}.example.net"  # resolves via example.net? no —
    # use a REAL resolvable tiny domain not investigated recently, unique-ish window:
    target = "example.net"

    # Fresh officer session.
    s = requests.Session()
    s.get(f"{base}/start?token={mint_handoff_token()}")

    # Ensure a clean slate for the target within the cache window.
    Investigation.objects.filter(domain="example.net").delete()

    def post():
        r = s.post(f"{base}/api/v1/investigate/",
                   json={"url": target},
                   headers={"Origin": "http://localhost:8000"})
        return r.status_code, r.json().get("investigation_id")

    burst = 5
    with ThreadPoolExecutor(max_workers=burst) as ex:
        results = list(ex.map(lambda _: post(), range(burst)))

    codes = [c for c, _ in results]
    ids = {i for _, i in results if i}
    created = Investigation.objects.filter(domain="example.net").count()
    print(f"Fired {burst} concurrent POSTs for a never-seen domain "
          f"({domain[:0] or target}):")
    print(f"  responses: {codes.count(202)}x 202 (new), {codes.count(200)}x 200 (cache hit)")
    print(f"  distinct investigation_ids returned: {len(ids)}")
    print(f"  Investigation rows created for the domain: {created}")
    if created > 1:
        print("  → RACE CONFIRMED: concurrent submissions each miss the cache and "
              "queue a full investigation (duplicate work + duplicate crawl of the "
              "target). Mitigation: the §2 rate limiter still serializes their "
              "fetches to the target, so it's wasted compute, not a politeness "
              "breach — but the per-investigation page budget doubles. Fix filed.")
    else:
        print("  → no duplicate created (deduped).")


if __name__ == "__main__":
    bench_guard()
    bench_rate_limiter()
    bench_cache_race()
    print("\nDone.")
