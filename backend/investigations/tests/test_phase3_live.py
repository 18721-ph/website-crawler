"""
Live smoke tests (Phase 3 DoD: one live test per service against known-good
domains, plus the badssl.com problem fixtures). Excluded from default and CI
runs via `addopts = -m 'not live'`; run explicitly with:

    pytest -m live investigations/tests/test_phase3_live.py

Every outbound path exercised here rides the pinned transport / guarded
sockets — these tests double as end-to-end proof that pinning works against
real TLS endpoints (SNI via server_hostname over an IP-pinned connection).
"""

import pytest

from investigations.crawl import parse
from investigations.crawl.service import crawl_site
from investigations.net.guard import resolve_public_addresses
from investigations.services.dns_service import dns_lookup
from investigations.services.ssl_service import ssl_check
from investigations.services.subdomain_service import discover_subdomains
from investigations.services.whois_service import whois_lookup

pytestmark = pytest.mark.live


def test_whois_live_known_good_domain():
    result = whois_lookup("example.com")
    assert result["status"] == "found"
    assert result["protocol_used"] in ("rdap", "whois")
    assert result["registration_date"].startswith("1995-08-14")
    assert result["domain_age_days"] > 10_000


def test_dns_live_known_good_domain():
    result = dns_lookup("google.com", None)
    assert result["status"] == "found"
    assert result["records"]["A"]
    assert result["records"]["MX"]


def test_ssl_live_valid_certificate():
    ip = resolve_public_addresses("example.com")[0]
    result = ssl_check("example.com", ip=ip)
    assert result["status"] == "found"
    assert result["chain_valid"] is True
    assert result["problems"] == []


@pytest.mark.parametrize(
    ("host", "expected_problem"),
    [
        ("expired.badssl.com", "expired"),
        ("self-signed.badssl.com", "self_signed"),
        ("wrong.host.badssl.com", "hostname_mismatch"),
    ],
)
def test_ssl_live_badssl_problem_classification(host, expected_problem):
    ip = resolve_public_addresses(host)[0]
    result = ssl_check(host, ip=ip)
    assert result["status"] == "found"
    assert expected_problem in result["problems"]
    assert result["chain_valid"] is False


def test_subdomains_live_ct_logs():
    """Real crt.sh query through the pinned transport for a domain with many
    known subdomains. crt.sh is notoriously flaky (frequent 502s); when it is
    unavailable the module correctly returns status=error and we SKIP rather
    than fail — the outage is the third party's, not ours."""
    result = discover_subdomains("github.com", resolve_items=False)
    if result["status"] == "error":
        pytest.skip("crt.sh unavailable (expected: it 502s often) — parsing "
                    "correctness is covered by mocked unit tests")
    assert result["status"] == "found"
    assert "ct_log" in result["sources_run"]
    names = [i["name"] for i in result["items"]]
    assert all(n == "github.com" or n.endswith(".github.com") for n in names)
    assert len(names) > 0


def test_crawl_live_real_site_produces_wellformed_report():
    """Real crawl through safe_fetch (guarded, pinned) + BeautifulSoup against
    a real site. Proves the network→parse→§5.2 path end-to-end. Content
    assertions are loose (live sites change); shape and non-crash are the point."""
    result = crawl_site("https://www.python.org/", rate_limiter=None,
                        max_pages=5, max_depth=1)
    if result["status"] == "blocked":
        pytest.skip("python.org challenged the crawler on this run")
    assert result["status"] == "found"
    assert result["pages_crawled"] >= 1
    assert set(result["policies"]) == set(parse.POLICY_TYPES)
    # python.org links a privacy policy; when reachable it should verify by
    # CONTENT, not merely be linked.
    privacy = result["policies"]["privacy"]
    assert privacy["status"] in (
        "verified", "link_irrelevant_content", "link_found_unverified",
        "link_dead", "not_found",
    )
    if privacy["status"] == "verified":
        assert privacy["fetch"]["signal_score"] >= parse.POLICY_SIGNAL_THRESHOLD
        assert privacy["excerpt"]


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://www.cloudflare.com/", "Cloudflare"),
        ("https://wordpress.org/", "WordPress"),
        ("https://github.com/", "GitHub Pages"),  # github.com serves Server: GitHub.com
    ],
)
def test_tech_fingerprint_live_reference_sites(url, expected):
    """Phase 6 DoD: correctly identifies the stack on known reference sites,
    through the real guarded fetch."""
    from investigations.services.tech_service import fingerprint_tech

    result = fingerprint_tech(url, rate_limiter=None)
    if result["status"] != "found":
        pytest.skip(f"{url} unreachable or challenged on this run")
    names = {t["name"] for t in result["technologies"]}
    assert expected in names, f"{expected} not in {names}"
