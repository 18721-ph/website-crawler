"""
The stateless integration boundary: inspect_website(input_url) -> dict.

Covers what the Merchant Onboarding Portal relies on:

  * redirect inspection is EXPLICIT — no_redirect / single / multiple / loop /
    too_many / blocked / fetch_failed, with the full hop chain and final URL;
  * every failure mode is a structured result, never an exception (except
    URLValidationError for bad input, which is the caller's 400);
  * the result is JSON-serializable as returned (transient, API-ready);
  * nothing is persisted: no models, no migrations, no DB access;
  * the crawler works with no Redis, no Celery, no cache, and no auth of its own.
"""

import json
from unittest import mock

import pytest

from crawler.net.fetch import (
    FetchError,
    FetchResult,
    RedirectLoopError,
    TooManyRedirectsError,
)
from crawler.net.guard import SSRFBlockedError, URLValidationError
from crawler.service import inspect_website

PUBLIC_IP = "93.184.216.34"


def _fetch_result(url, chain, final_url=None, status=200):
    return FetchResult(
        url=url, final_url=final_url or url, status_code=status,
        headers={"Content-Type": "text/html"}, content=b"<html>ok</html>",
        truncated=False, redirect_chain=chain, hostname="merchant.example",
        first_hop_addresses=[PUBLIC_IP],
    )


def _hop(url, status=301):
    return {"url": url, "http_status": status, "ip": PUBLIC_IP,
            "ssrf_verdict": "allowed"}


# --- input validation -------------------------------------------------------

def test_invalid_url_raises_before_any_network():
    with pytest.raises(URLValidationError):
        inspect_website("http://user:pass@merchant.example/")
    with pytest.raises(URLValidationError):
        inspect_website("ftp://merchant.example/")
    with pytest.raises(URLValidationError):
        inspect_website("   ")


# --- redirect classification ------------------------------------------------

def test_no_redirect():
    result = inspect_website("merchant.example")  # conftest stub: direct 200
    r = result["redirect"]
    assert r["status"] == "no_redirect"
    assert r["redirect_count"] == 0
    assert r["final_url"] == "https://merchant.example/"
    assert r["final_status"] == 200


def test_single_redirect_chain_is_exposed():
    chain = [_hop("https://merchant.example/"),
             _hop("https://www.merchant.example/", status=200)]
    fetched = _fetch_result("https://merchant.example/", chain,
                            final_url="https://www.merchant.example/")
    with mock.patch("crawler.service.safe_fetch", return_value=fetched):
        result = inspect_website("merchant.example")
    r = result["redirect"]
    assert r["status"] == "single_redirect"
    assert r["redirect_count"] == 1
    assert r["hops"] == ["https://merchant.example/",
                         "https://www.merchant.example/"]
    assert r["final_url"] == "https://www.merchant.example/"


def test_multiple_redirects():
    chain = [_hop("https://merchant.example/"),
             _hop("https://www.merchant.example/", status=302),
             _hop("https://www.merchant.example/home", status=200)]
    fetched = _fetch_result("https://merchant.example/", chain,
                            final_url="https://www.merchant.example/home")
    with mock.patch("crawler.service.safe_fetch", return_value=fetched):
        result = inspect_website("merchant.example")
    r = result["redirect"]
    assert r["status"] == "multiple_redirects"
    assert r["redirect_count"] == 2
    # the officer-facing chain: original → intermediate → final
    assert r["hops"][0] == "https://merchant.example/"
    assert r["final_url"] == "https://www.merchant.example/home"


def test_redirect_loop_is_a_structured_failure():
    chain = [_hop("https://merchant.example/"), _hop("https://merchant.example/b")]
    err = RedirectLoopError("loop", redirect_chain=chain)
    with mock.patch("crawler.service.safe_fetch", side_effect=err):
        result = inspect_website("merchant.example")
    assert result["status"] == "failed"
    assert result["failure_reason"] == "redirect_loop"
    assert result["redirect"]["status"] == "redirect_loop"
    assert result["redirect"]["hops"] == ["https://merchant.example/",
                                          "https://merchant.example/b"]


def test_too_many_redirects_is_distinguished_from_loop():
    chain = [_hop(f"https://merchant.example/{i}") for i in range(11)]
    err = TooManyRedirectsError("depth", redirect_chain=chain)
    with mock.patch("crawler.service.safe_fetch", side_effect=err):
        result = inspect_website("merchant.example")
    assert result["failure_reason"] == "too_many_redirects"
    assert result["redirect"]["status"] == "too_many_redirects"


def test_ssrf_block_is_a_structured_failure_with_chain():
    chain = [_hop("https://merchant.example/"),
             {"url": "http://169.254.169.254/", "http_status": None,
              "ip": "169.254.169.254", "ssrf_verdict": "blocked"}]
    err = SSRFBlockedError("blocked", host="merchant.example",
                           redirect_chain=chain)
    with mock.patch("crawler.service.safe_fetch", side_effect=err):
        result = inspect_website("merchant.example")
    assert result["status"] == "failed"
    assert result["failure_reason"] == "ssrf_blocked"
    assert result["ssrf_blocked"] is True
    assert result["redirect"]["status"] == "blocked"
    assert result["redirect"]["chain"][-1]["ssrf_verdict"] == "blocked"


def test_fetch_failure_is_a_structured_failure():
    err = FetchError("connect timeout", redirect_chain=[])
    with mock.patch("crawler.service.safe_fetch", side_effect=err):
        result = inspect_website("merchant.example")
    assert result["status"] == "failed"
    assert result["failure_reason"].startswith("fetch_failed")
    assert result["redirect"]["status"] == "fetch_failed"


# --- aggregation & serialization --------------------------------------------

def test_full_result_shape_and_module_aggregation():
    result = inspect_website("merchant.example")
    assert result["status"] == "done"
    assert result["domain"] == "merchant.example"
    assert result["normalized_url"] == "https://merchant.example/"
    for module in ("whois", "dns", "ssl", "subdomains", "crawl", "tech_stack",
                   "robots_txt", "resolved_ips", "redirect"):
        assert result[module] is not None, f"{module} missing from result"
    assert result["started_at"] and result["finished_at"]


def test_result_is_json_serializable_as_returned():
    result = inspect_website("merchant.example")
    round_tripped = json.loads(json.dumps(result))
    assert round_tripped["status"] == "done"


def test_failed_result_is_json_serializable():
    err = RedirectLoopError("loop", redirect_chain=[_hop("https://m.example/")])
    with mock.patch("crawler.service.safe_fetch", side_effect=err):
        result = inspect_website("m.example")
    json.dumps(result)  # must not raise


# --- statelessness / no standalone infrastructure ---------------------------

def test_crawler_app_has_no_models_and_no_migrations():
    """The DB-persistence removal is structural: the app registry must hold no
    crawler models, and no migrations package may exist to require one."""
    import importlib.util

    from django.apps import apps

    assert list(apps.get_app_config("crawler").get_models()) == []
    assert importlib.util.find_spec("crawler.migrations") is None


def test_inspection_makes_no_database_queries():
    """This test carries NO django_db marker, so pytest-django's DB blocker is
    active: any ORM/connection use inside inspect_website would raise. Passing
    IS the no-persistence proof."""
    result = inspect_website("merchant.example")
    assert result["status"] == "done"


def test_crawler_imports_no_celery_redis_or_auth():
    """The crawler package must not depend on broker/cache/auth infrastructure —
    those belong to the integrating portal. Static scan of every non-test module."""
    import ast
    from pathlib import Path

    banned = {"celery", "redis", "jwt", "kombu", "django_redis"}
    pkg_root = Path(__file__).resolve().parent.parent
    offenders = []
    for py in pkg_root.rglob("*.py"):
        if "tests" in py.parts:
            continue
        tree = ast.parse(py.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names = [a.name.split(".")[0] for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0:
                names = [(node.module or "").split(".")[0]]
            else:
                continue
            hits = banned.intersection(names)
            if hits:
                offenders.append(f"{py.name}:{node.lineno} imports {sorted(hits)}")
    assert not offenders, offenders


def test_module_error_logging_never_carries_full_urls(caplog):
    """A module crash whose message embeds a full URL (query string and all) is
    logged with the URL reduced to scheme://host — logs must never become a
    store of crawl data. The transient result keeps the full message."""
    import logging

    boom = RuntimeError(
        "fetch failed for https://merchant.example/reset?token=SECRET123&user=a@b.c: timeout")
    logger = logging.getLogger("crawler.pipeline")
    with mock.patch("crawler.service.whois_lookup", side_effect=boom):
        handler = caplog.handler
        logger.addHandler(handler)  # crawler.* has propagate=False in settings
        try:
            with caplog.at_level(logging.WARNING, logger="crawler.pipeline"):
                result = inspect_website("merchant.example")
        finally:
            logger.removeHandler(handler)
    logged = [r for r in caplog.records if r.getMessage() == "module_error"]
    assert logged, "module_error was not logged"
    detail = logged[0].detail
    assert "SECRET123" not in detail and "reset" not in detail
    assert "https://merchant.example" in detail          # host survives for ops
    assert "SECRET123" in result["whois"]["error"]       # result keeps full detail


# --- the optional HTTP boundary ---------------------------------------------

def test_inspect_endpoint_returns_transient_result(client):
    resp = client.post("/api/v1/crawler/inspect/", {"url": "merchant.example"},
                       content_type="application/json")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "done"
    assert body["redirect"]["status"] == "no_redirect"


def test_inspect_endpoint_maps_invalid_url_to_400(client):
    resp = client.post("/api/v1/crawler/inspect/",
                       {"url": "http://u:p@merchant.example/"},
                       content_type="application/json")
    assert resp.status_code == 400
    assert resp.json()["error"]["code"] == "invalid_url"


def test_inspect_endpoint_requires_body_url(client):
    resp = client.post("/api/v1/crawler/inspect/", {},
                       content_type="application/json")
    assert resp.status_code == 400


def test_inspect_endpoint_refuses_to_serve_without_configured_permissions(
        client, settings):
    """The view must never run open by accident: with no permission classes
    configured by the integrator, it errors out rather than serving anonymously."""
    settings.CRAWLER_API_PERMISSION_CLASSES = []
    with pytest.raises(RuntimeError, match="CRAWLER_API_PERMISSION_CLASSES"):
        client.post("/api/v1/crawler/inspect/", {"url": "merchant.example"},
                    content_type="application/json")


def test_inspect_endpoint_enforces_configured_permission(client, settings):
    """A deny-all permission supplied by the integrator is honored — the portal
    can wrap the crawler with its own authorization."""
    settings.CRAWLER_API_PERMISSION_CLASSES = [
        "crawler.tests.test_service.DenyAll"]
    resp = client.post("/api/v1/crawler/inspect/", {"url": "merchant.example"},
                       content_type="application/json")
    assert resp.status_code in (401, 403)


class DenyAll:
    """Minimal DRF-shaped permission used by the test above."""

    def has_permission(self, request, view):
        return False

    def has_object_permission(self, request, view, obj):
        return False
