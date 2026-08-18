from unittest import mock
from urllib.parse import urlsplit

import pytest

from investigations.net.fetch import FetchResult

PUBLIC_IP = "93.184.216.34"


@pytest.fixture(autouse=True)
def eager_celery(settings):
    settings.CELERY_TASK_ALWAYS_EAGER = True
    settings.CELERY_TASK_EAGER_PROPAGATES = True


@pytest.fixture(autouse=True)
def _isolate_default_cache():
    """Clear the default cache around every test. pytest-django does NOT reset the
    (locmem) cache between tests, so without this the Phase-2 per-officer admission
    throttle's counters — and the handoff jti replay store — would leak across
    tests: many tests POST /investigate as the same default officer, and their
    cumulative count would trip the throttle in later tests (a false 429). Clearing
    keeps each test's throttle/replay state its own, so assertions reflect real
    behavior, not fixture ordering."""
    from django.core.cache import cache
    cache.clear()
    yield
    cache.clear()


@pytest.fixture(autouse=True)
def _officer_session(request):
    """Authenticate the test `client` through the REAL JWT handoff so every API
    test carries a verified officer session — the same path production uses,
    not a bypass. Opt out with @pytest.mark.no_auth (e.g. to assert the API
    refuses an anonymous request)."""
    if "client" not in request.fixturenames:
        return
    if request.node.get_closest_marker("no_auth"):
        return
    if not request.node.get_closest_marker("django_db"):
        return  # session needs the DB; non-db client tests don't authenticate
    from gateway.testing import mint_handoff_token

    client = request.getfixturevalue("client")
    resp = client.get(f"/start?token={mint_handoff_token()}")
    assert resp.status_code in (302, 200), "handoff fixture failed to authenticate"


def _fake_getaddrinfo(host, *args, **kwargs):
    """Deterministic DNS for tests: localhost stays loopback (the guard must
    block it), everything else resolves public. IP literals never get here."""
    ip = "127.0.0.1" if host == "localhost" else PUBLIC_IP
    return [(2, 1, 6, "", (ip, 0))]


def _stub_safe_fetch(url, **kwargs):
    return FetchResult(
        url=url,
        final_url=url,
        status_code=200,
        headers={"Content-Type": "text/html"},
        content=b"<html>stub</html>",
        truncated=False,
        redirect_chain=[
            {"url": url, "http_status": 200, "ip": PUBLIC_IP, "ssrf_verdict": "allowed"}
        ],
        hostname=urlsplit(url).hostname,
        first_hop_addresses=[PUBLIC_IP],
    )


STUB_WHOIS = {
    "status": "found", "protocol_used": "rdap",
    "registration_date": "2015-03-01T00:00:00+00:00", "updated_date": None,
    "expiry_date": "2027-03-01T00:00:00+00:00", "registrar": "Stub Registrar",
    "nameservers": ["ns1.stub.example"], "privacy_protected": False,
    "domain_age_days": 4185, "raw_excerpt": None,
}
STUB_DNS = {
    "status": "found",
    "records": {"A": [PUBLIC_IP], "AAAA": [], "MX": ["10 mail.stub.example"],
                "TXT": [], "NS": ["ns1.stub.example"], "CNAME": []},
    "a_aaaa_source": "phase2_resolution", "lookup_errors": {},
}
STUB_SSL = {
    "status": "found", "issuer": "CN=Stub CA", "subject": "CN=stub.example",
    "valid_from": "2026-01-01T00:00:00+00:00",
    "valid_until": "2027-01-01T00:00:00+00:00",
    "sans": ["stub.example"], "problems": [], "chain_valid": True,
}
STUB_SUBDOMAINS = {
    "status": "found", "sources_run": ["ct_log"],
    "items": [{"name": "shop.stub.example", "source": "ct_log",
               "sources": ["ct_log"], "confidence": "high", "resolves": True}],
}
STUB_CRAWL = {
    "status": "found", "pages_crawled": 3, "pages_limit": 25,
    "render_engine_used": "static", "bot_challenge_detected": False,
    "policies": {p: {"status": "not_found", "link_url": None, "link_text": None,
                     "fetch": None, "unverified_reason": None, "excerpt": None}
                 for p in ("privacy", "terms", "refund_return", "shipping", "cookie")},
    "pricing": {"status": "not_found", "currencies_seen": [], "samples": [],
                "js_rendered_suspected": False},
    "contacts": {"status": "not_found", "emails": [], "phones": [], "social_links": []},
    "age_gate": {"status": "not_found", "indicators": [],
                 "note": "Age-restricted commerce indicator only — not a legal "
                         "age-of-consent determination."},
    "limitations": [],
}
STUB_TECH = {
    "status": "found",
    "technologies": [{"name": "nginx", "category": "server", "confidence": "high"}],
}


@pytest.fixture(autouse=True)
def no_real_network(request):
    """No test may hit real DNS or HTTP. Guard logic still runs for real —
    only the OS resolver, the task's fetch layer, and the Phase 3 services
    are faked. Individual tests override these patches for specific
    scenarios. Tests marked `live` opt out entirely (excluded from default
    runs via addopts)."""
    if request.node.get_closest_marker("live"):
        yield
        return
    with (
        mock.patch("investigations.net.guard.socket.getaddrinfo", _fake_getaddrinfo),
        mock.patch("investigations.tasks.safe_fetch", _stub_safe_fetch),
        mock.patch(
            "investigations.tasks.fetch_robots",
            return_value={"status": "not_found", "crawl_delay": None,
                          "disallowed_paths": []},
        ),
        mock.patch("investigations.tasks.whois_lookup", return_value=dict(STUB_WHOIS)),
        mock.patch("investigations.tasks.dns_lookup", return_value=dict(STUB_DNS)),
        mock.patch("investigations.tasks.ssl_check", return_value=dict(STUB_SSL)),
        mock.patch("investigations.tasks.discover_subdomains",
                   return_value=dict(STUB_SUBDOMAINS)),
        mock.patch("investigations.tasks.crawl_site", return_value=dict(STUB_CRAWL)),
        mock.patch("investigations.tasks.fingerprint_tech", return_value=dict(STUB_TECH)),
    ):
        yield
