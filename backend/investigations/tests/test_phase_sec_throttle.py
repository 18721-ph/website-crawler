"""
Security remediation — request-level admission throttle on POST /investigate/.

Proves the throttle: (a) buckets per authenticated officer (A and B never share a
bucket, even from one IP), (b) admits below the limit and 429s above it, (c) reads
its rate from INVESTIGATE_THROTTLE_RATE, (d) never replaces authentication —
unauthenticated callers still get the normal 401, not a 429, (e) leaves the
existing dedup/cache/SSRF behavior intact, and (f) fails CLOSED (does not admit) if
the throttle cache is unavailable.

Isolation: the throttle state lives in the default cache (locmem in tests). The
autouse `_isolate_default_cache` fixture in conftest.py clears it around every test
so counts never leak between tests and the assertions reflect real throttling, not
fixture ordering.
"""

from unittest import mock

import pytest
from django.test import Client

from gateway.testing import mint_handoff_token
from investigations.models import Investigation

pytestmark = pytest.mark.django_db


def _authed(officer_id):
    """A fresh client carrying a real verified handoff session for `officer_id`.
    /start uses the real cache for the jti guard — called before any cache patch."""
    c = Client()
    assert c.get(f"/start?token={mint_handoff_token(officer_id=officer_id)}").status_code == 302
    return c


def _post(c, domain):
    return c.post("/api/v1/investigate/", {"url": domain}, content_type="application/json")


def _rate(rate):
    """Context manager overriding the investigate throttle rate for the block.

    DRF binds SimpleRateThrottle.THROTTLE_RATES to the settings dict once at import,
    so reassigning settings.REST_FRAMEWORK is NOT seen; patch.dict mutates that same
    bound dict in place (and restores it), which get_rate reads live per request."""
    return mock.patch.dict(
        "rest_framework.throttling.SimpleRateThrottle.THROTTLE_RATES",
        {"investigate": rate})


# --- rate is wired from the setting (no runtime override) -------------------

def test_rate_is_wired_from_the_setting(settings):
    from rest_framework.throttling import SimpleRateThrottle
    configured = settings.INVESTIGATE_THROTTLE_RATE
    assert settings.REST_FRAMEWORK["DEFAULT_THROTTLE_RATES"]["investigate"] == configured
    assert configured == "30/min"
    # the throttle actually reads this value
    assert SimpleRateThrottle.THROTTLE_RATES.get("investigate") == configured


# --- normal operation -------------------------------------------------------

def test_officer_below_limit_succeeds():
    with _rate("5/min"):
        c = _authed("off-A")
        for d in ("a1.example", "a2.example", "a3.example"):
            assert _post(c, d).status_code == 202, d


def test_officer_over_limit_is_429_and_same_officer_shares_bucket():
    with _rate("3/min"):
        c = _authed("off-A")
        for d in ("b1.example", "b2.example", "b3.example"):
            assert _post(c, d).status_code == 202, d
        over = _post(c, "b4.example")                  # 4th from the SAME officer
        assert over.status_code == 429                  # → throttled (shared bucket)


def test_officers_have_independent_buckets():
    """A exhausts its bucket (A→3 then A→429); B's first request still succeeds —
    B is NOT throttled because of A, proving per-officer keying not per-IP."""
    with _rate("3/min"):
        a, b = _authed("off-A"), _authed("off-B")
        for d in ("c1.example", "c2.example", "c3.example"):
            assert _post(a, d).status_code == 202, d
        assert _post(a, "c4.example").status_code == 429    # A over limit
        assert _post(b, "c5.example").status_code == 202    # B independent


def test_configured_rate_is_enforced():
    with _rate("1/min"):
        c = _authed("off-Z")
        assert _post(c, "z1.example").status_code == 202
        assert _post(c, "z2.example").status_code == 429    # threshold now 1


# --- authentication is never replaced by the throttle -----------------------

def test_unauthenticated_gets_401_never_429():
    """Even with a rate of 1/min, repeated unauthenticated requests keep getting
    the normal 401 — the throttle does not authenticate and does not throttle
    session-less callers onto an IP bucket."""
    with _rate("1/min"):
        for _ in range(3):
            r = Client().post("/api/v1/investigate/", {"url": "x.example"},
                              content_type="application/json")
            assert r.status_code == 401
            assert r.json()["error"]["code"] == "authentication_required"


# --- existing behavior intact ----------------------------------------------

def test_existing_inflight_dedup_still_works(settings):
    inflight = Investigation.objects.create(
        officer_id="off-x", input_url="busy.example",
        normalized_url="https://busy.example/", domain="busy.example",
        status=Investigation.Status.RUNNING)
    resp = _post(_authed("off-A"), "busy.example")
    assert resp.status_code == 200
    assert resp.json()["deduplicated"] is True
    assert resp.json()["investigation_id"] == str(inflight.id)


def test_existing_cache_hit_still_works(settings):
    c = _authed("off-A")
    assert _post(c, "cached2.example").status_code == 202
    second = _post(c, "cached2.example")
    assert second.status_code == 200
    assert second.json()["cache_hit"] is True


def test_existing_ssrf_block_still_422(settings):
    resp = _post(_authed("off-A"), "127.0.0.1")
    assert resp.status_code == 422
    assert resp.json()["error"]["code"] == "ssrf_blocked"


# --- Redis/cache failure → fail-closed (not admitted) -----------------------

def test_throttle_cache_failure_fails_closed_no_record(settings):
    """If the throttle's cache is unavailable, SimpleRateThrottle raises (no
    try/except) and the request is NOT admitted — no investigation is created.
    The SSRF guard is a separate control and is unaffected. Session is DB-backed,
    so it survives the cache being broken (we authenticate BEFORE breaking it)."""
    from rest_framework.throttling import SimpleRateThrottle

    c = _authed("off-A")
    c.raise_request_exception = False        # capture the 5xx instead of re-raising
    before = Investigation.objects.count()

    broken = mock.MagicMock()
    broken.get.side_effect = ConnectionError("redis down")
    with mock.patch.object(SimpleRateThrottle, "cache", broken):
        resp = _post(c, "outage.example")

    assert resp.status_code >= 500                     # not admitted (fail-closed)
    assert Investigation.objects.count() == before      # and no record was created
