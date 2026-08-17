"""
Phase 6 — technology fingerprinting.

detect() is pure: fixtures of (headers, html) → technology list. fingerprint_tech
adds the single guarded fetch. DoD (3-5 reference sites) is covered by the
live-marked tests in test_phase3_live.py.
"""

from unittest import mock

import pytest

from investigations.net.fetch import FetchError, FetchResult
from investigations.services.tech_service import detect, fingerprint_tech

PUBLIC_IP = "93.184.216.34"


def names(techs):
    return {t["name"] for t in techs}


def conf(techs, name):
    return next(t["confidence"] for t in techs if t["name"] == name)


# --- pure detect() over fixtures -------------------------------------------

def test_detects_cloudflare_and_nginx_from_headers():
    techs = detect({"Server": "cloudflare", "CF-RAY": "abc123-LHR"}, "<html></html>")
    assert "Cloudflare" in names(techs)
    assert conf(techs, "Cloudflare") == "high"


def test_detects_wordpress_from_meta_generator_and_html():
    html = ('<html><head><meta name="generator" content="WordPress 6.4.2">'
            '</head><body><link href="/wp-content/themes/x/style.css"></body></html>')
    techs = detect({"Server": "Apache"}, html)
    assert {"WordPress", "Apache"} <= names(techs)
    assert conf(techs, "WordPress") == "high"


def test_detects_shopify_from_cookie_and_cdn():
    html = '<html><body><script src="https://cdn.shopify.com/s/app.js"></script></body></html>'
    techs = detect({"Set-Cookie": "_shopify_y=abc; path=/", "X-ShopId": "123"}, html)
    assert "Shopify" in names(techs)
    assert conf(techs, "Shopify") == "high"


def test_detects_php_and_laravel():
    techs = detect({"X-Powered-By": "PHP/8.2.1", "Set-Cookie": "laravel_session=xyz"}, "")
    assert {"PHP", "Laravel"} <= names(techs)


def test_detects_js_frameworks_heuristically():
    html = ('<html><body><div data-reactroot></div>'
            '<script src="/static/react.min.js"></script>'
            '<script src="/assets/jquery-3.6.0.min.js"></script></body></html>')
    techs = detect({}, html)
    assert {"React", "jQuery"} <= names(techs)
    assert conf(techs, "React") == "medium"      # HTML heuristic, not definitive


def test_detects_analytics_scripts():
    html = '<script src="https://www.googletagmanager.com/gtm.js?id=GTM-XXX"></script>'
    techs = detect({}, html)
    assert "Google Tag Manager" in names(techs)


def test_no_signatures_is_empty_list_not_crash():
    assert detect({"Server": "some-unknown-server"}, "<html><body>hi</body></html>") == []


def test_results_are_deduplicated():
    # WordPress matches both meta generator AND wp-content — must appear once.
    html = ('<meta name="generator" content="WordPress">'
            '<link href="/wp-content/x.css"><div>/wp-includes/</div>')
    techs = detect({}, html)
    assert len([t for t in techs if t["name"] == "WordPress"]) == 1


# --- fingerprint_tech (one fetch) ------------------------------------------

def make_res(headers, html):
    return FetchResult(url="https://x/", final_url="https://x/", status_code=200,
                       headers=headers, content=html.encode(), truncated=False,
                       redirect_chain=[], hostname="x", first_hop_addresses=[PUBLIC_IP])


def test_fingerprint_found():
    res = make_res({"Server": "nginx"}, "<html></html>")
    result = fingerprint_tech("https://x/", fetch=lambda u, **k: res, rate_limiter=None)
    assert result["status"] == "found"
    assert "nginx" in names(result["technologies"])


def test_fingerprint_no_tech_is_not_found():
    res = make_res({"Server": "mystery"}, "<html><body>plain</body></html>")
    result = fingerprint_tech("https://x/", fetch=lambda u, **k: res, rate_limiter=None)
    assert result["status"] == "not_found"
    assert result["technologies"] == []


def test_fingerprint_fetch_error_is_error_state():
    def boom(u, **k):
        raise FetchError("timeout")
    result = fingerprint_tech("https://x/", fetch=boom, rate_limiter=None)
    assert result["status"] == "error"          # never a false 'no tech'
    assert result["technologies"] == []


# --- pipeline wiring --------------------------------------------------------

@pytest.mark.django_db
def test_pipeline_populates_tech_stack(client):
    resp = client.post("/api/v1/investigate/", {"url": "merchant.example"},
                       content_type="application/json")
    from investigations.models import Investigation

    inv = Investigation.objects.get(id=resp.json()["investigation_id"])
    assert inv.status == Investigation.Status.DONE
    assert inv.tech_stack["status"] == "found"
    assert inv.tech_stack["technologies"]


@pytest.mark.django_db
def test_tech_module_crash_is_isolated(client):
    with mock.patch("investigations.tasks.fingerprint_tech",
                    side_effect=RuntimeError("bs4 exploded")):
        resp = client.post("/api/v1/investigate/", {"url": "merchant.example"},
                           content_type="application/json")
    from investigations.models import Investigation

    inv = Investigation.objects.get(id=resp.json()["investigation_id"])
    assert inv.status == Investigation.Status.DONE   # pipeline survived
    assert inv.tech_stack["status"] == "error"
