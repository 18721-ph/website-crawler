"""
Phase 4 — subdomain discovery. All network mocked.
DoD: given a known domain, return a deduplicated, source-tagged subdomain list
within a bounded budget; typed status distinguishes found/not_found/error.
"""

import json
from unittest import mock

import dns.exception
import pytest

from investigations.net.fetch import FetchError, FetchResult
from investigations.services import subdomain_service
from investigations.services.subdomain_service import discover_subdomains

PUBLIC_IP = "93.184.216.34"


def crt_response(entries, status_code=200):
    body = json.dumps(entries).encode()
    return FetchResult(
        url="https://crt.sh/", final_url="https://crt.sh/",
        status_code=status_code, headers={}, content=body, truncated=False,
        redirect_chain=[], hostname="crt.sh", first_hop_addresses=[PUBLIC_IP],
    )


def resolver_that(resolvable):
    """Resolver mock: names in `resolvable` resolve, others raise NXDOMAIN."""
    resolver = mock.Mock()

    def _resolve(name, rtype):
        if name in resolvable:
            return [name]
        raise dns.resolver.NXDOMAIN()

    resolver.resolve = _resolve
    return resolver


def patch_ct(entries=None, side_effect=None):
    kw = {"side_effect": side_effect} if side_effect else {"return_value": crt_response(entries)}
    return mock.patch("investigations.services.subdomain_service.safe_fetch", **kw)


# --- CT logs ----------------------------------------------------------------

def test_ct_log_names_deduped_normalized_and_tagged():
    entries = [
        {"common_name": "shop.example.com", "name_value": "shop.example.com"},
        {"common_name": "www.example.com",
         "name_value": "www.example.com\napi.example.com"},
        {"common_name": "*.example.com", "name_value": "*.example.com"},  # wildcard
        {"common_name": "SHOP.EXAMPLE.COM", "name_value": "shop.example.com."},  # dup/case/dot
        {"common_name": "other.notexample.com",  # different domain — must be filtered out
         "name_value": "other.notexample.com"},
    ]
    with patch_ct(entries), mock.patch(
        "investigations.services.subdomain_service._get_resolver",
        return_value=resolver_that({"shop.example.com", "www.example.com",
                                    "api.example.com"}),
    ):
        result = discover_subdomains("example.com")

    names = [i["name"] for i in result["items"]]
    assert result["status"] == "found"
    assert result["sources_run"] == ["ct_log"]
    assert names == ["api.example.com", "shop.example.com", "www.example.com"]  # sorted, deduped
    assert "other.notexample.com" not in names          # off-domain filtered
    assert "example.com" not in names                    # apex not listed as its own sub
    assert all(i["source"] == "ct_log" for i in result["items"])
    assert all(i["confidence"] == "high" for i in result["items"])


def test_ct_log_resolution_flag_reflects_current_dns():
    """A CT name that no longer resolves is still listed (cert existed) but
    resolves=False — high confidence, not silently dropped."""
    entries = [{"common_name": "gone.example.com", "name_value": "live.example.com"}]
    with patch_ct(entries), mock.patch(
        "investigations.services.subdomain_service._get_resolver",
        return_value=resolver_that({"live.example.com"}),  # gone.* does not resolve
    ):
        result = discover_subdomains("example.com")

    by_name = {i["name"]: i for i in result["items"]}
    assert by_name["live.example.com"]["resolves"] is True
    assert by_name["gone.example.com"]["resolves"] is False
    assert by_name["gone.example.com"]["confidence"] == "high"


def test_www_prefixed_input_queries_the_base_domain():
    captured = {}

    def fake_fetch(url, **kwargs):
        captured["url"] = url
        return crt_response([{"common_name": "api.example.com",
                              "name_value": "api.example.com"}])

    with mock.patch("investigations.services.subdomain_service.safe_fetch", fake_fetch), \
         mock.patch("investigations.services.subdomain_service._get_resolver",
                    return_value=resolver_that({"api.example.com"})):
        discover_subdomains("www.example.com")

    assert "%25.example.com" in captured["url"]  # base domain, www stripped, % encoded


# --- status semantics -------------------------------------------------------

def test_ct_empty_result_is_not_found():
    with patch_ct([]), mock.patch(
        "investigations.services.subdomain_service._get_resolver",
        return_value=resolver_that(set()),
    ):
        result = discover_subdomains("example.com")
    assert result["status"] == "not_found"
    assert result["items"] == []


def test_ct_fetch_failure_is_error_not_not_found():
    """Primary source failing must be 'could not determine', never a
    confident 'no subdomains' (no-false-negative principle)."""
    with patch_ct(side_effect=FetchError("crt.sh down")), mock.patch(
        "investigations.services.subdomain_service._get_resolver",
        return_value=resolver_that(set()),
    ):
        result = discover_subdomains("example.com")
    assert result["status"] == "error"


def test_ct_bad_json_is_error():
    bad = FetchResult(url="https://crt.sh/", final_url="https://crt.sh/",
                      status_code=200, headers={}, content=b"<html>rate limited</html>",
                      truncated=False, redirect_chain=[], hostname="crt.sh",
                      first_hop_addresses=[PUBLIC_IP])
    with mock.patch("investigations.services.subdomain_service.safe_fetch",
                    return_value=bad), \
         mock.patch("investigations.services.subdomain_service._get_resolver",
                    return_value=resolver_that(set())):
        result = discover_subdomains("example.com")
    assert result["status"] == "error"


# --- brute force (opt-in) ---------------------------------------------------

def test_brute_force_off_by_default_does_not_run():
    with patch_ct([]), mock.patch(
        "investigations.services.subdomain_service._get_resolver",
        return_value=resolver_that({"admin.example.com"}),  # would match if it ran
    ):
        result = discover_subdomains("example.com")
    assert "brute_force" not in result["sources_run"]
    assert result["items"] == []


def test_brute_force_when_enabled_finds_resolving_names():
    with patch_ct([]), mock.patch(
        "investigations.services.subdomain_service._get_resolver",
        return_value=resolver_that({"admin.example.com", "api.example.com"}),
    ):
        result = discover_subdomains(
            "example.com", enable_brute_force=True,
            wordlist=("admin", "api", "nonexistent"),
        )
    names = {i["name"]: i for i in result["items"]}
    assert set(names) == {"admin.example.com", "api.example.com"}
    assert names["admin.example.com"]["source"] == "brute_force"
    assert names["admin.example.com"]["confidence"] == "medium"
    assert names["admin.example.com"]["resolves"] is True
    assert "brute_force" in result["sources_run"]


def test_multi_source_corroboration_is_preserved():
    """A name found by ct_log AND brute_force: primary source/confidence come
    from the higher-priority method, but BOTH methods survive in `sources` —
    independent confirmation is a compliance signal, not discarded."""
    entries = [{"common_name": "api.example.com", "name_value": "api.example.com"}]
    with patch_ct(entries), mock.patch(
        "investigations.services.subdomain_service._get_resolver",
        return_value=resolver_that({"api.example.com"}),
    ):
        result = discover_subdomains(
            "example.com", enable_brute_force=True, wordlist=("api",),
        )
    matches = [i for i in result["items"] if i["name"] == "api.example.com"]
    assert len(matches) == 1                        # single deduped item
    api = matches[0]
    assert api["source"] == "ct_log"                # primary = higher priority
    assert api["confidence"] == "high"              # confidence from primary
    assert api["sources"] == ["ct_log", "brute_force"]  # BOTH preserved, priority-sorted


def test_single_source_items_still_list_that_one_source():
    entries = [{"common_name": "solo.example.com", "name_value": "solo.example.com"}]
    with patch_ct(entries), mock.patch(
        "investigations.services.subdomain_service._get_resolver",
        return_value=resolver_that({"solo.example.com"}),
    ):
        result = discover_subdomains("example.com")
    solo = result["items"][0]
    assert solo["source"] == "ct_log"
    assert solo["sources"] == ["ct_log"]


def test_multi_label_tld_sibling_not_filtered_as_offdomain():
    """PSL regression: for shop.example.co.uk the base must be example.co.uk,
    so a sibling api.example.co.uk is IN scope — the old strip-www/label-walk
    heuristic would have wrongly scoped to shop.example.co.uk and dropped it."""
    entries = [{"common_name": "api.example.co.uk", "name_value": "api.example.co.uk"}]
    with patch_ct(entries), mock.patch(
        "investigations.services.subdomain_service._get_resolver",
        return_value=resolver_that({"api.example.co.uk"}),
    ):
        result = discover_subdomains("shop.example.co.uk")
    names = [i["name"] for i in result["items"]]
    assert "api.example.co.uk" in names  # sibling kept, not filtered off-domain


# --- crawl-link merge (Phase 5 input) ---------------------------------------

def test_crawl_links_merged_and_filtered_to_base_domain():
    with patch_ct([]), mock.patch(
        "investigations.services.subdomain_service._get_resolver",
        return_value=resolver_that({"blog.example.com"}),
    ):
        result = discover_subdomains(
            "example.com",
            crawl_links=["blog.example.com", "evil.other.com", "blog.example.com"],
        )
    names = [i["name"] for i in result["items"]]
    assert names == ["blog.example.com"]  # off-domain dropped, dup collapsed
    assert result["items"][0]["source"] == "crawl_link"
    assert "crawl_link" in result["sources_run"]


# --- bounded budget ---------------------------------------------------------

def test_item_count_is_capped():
    entries = [{"common_name": f"s{n}.example.com", "name_value": f"s{n}.example.com"}
               for n in range(500)]
    with patch_ct(entries), mock.patch(
        "investigations.services.subdomain_service._get_resolver",
        return_value=resolver_that(set()),
    ):
        result = discover_subdomains("example.com", max_items=50, resolve_items=False)
    assert len(result["items"]) == 50
    assert all(i["resolves"] is None for i in result["items"])  # resolution skipped


# --- pipeline wiring --------------------------------------------------------

@pytest.mark.django_db
def test_pipeline_populates_subdomains(client):
    resp = client.post("/api/v1/investigate/", {"url": "merchant.example"},
                       content_type="application/json")
    from investigations.models import Investigation

    inv = Investigation.objects.get(id=resp.json()["investigation_id"])
    assert inv.status == Investigation.Status.DONE
    assert inv.subdomains["status"] == "found"
    assert inv.subdomains["items"][0]["source"] == "ct_log"


@pytest.mark.django_db
def test_subdomain_module_crash_is_isolated(client):
    with mock.patch("investigations.tasks.discover_subdomains",
                    side_effect=RuntimeError("crt.sh parser exploded")):
        resp = client.post("/api/v1/investigate/", {"url": "merchant.example"},
                           content_type="application/json")
    from investigations.models import Investigation

    inv = Investigation.objects.get(id=resp.json()["investigation_id"])
    assert inv.status == Investigation.Status.DONE      # pipeline survived
    assert inv.subdomains["status"] == "error"          # distinguishable
    assert inv.ssl["status"] == "found"                 # siblings unaffected


# keep a reference to the module so import-time side effects are covered
assert subdomain_service.DEFAULT_WORDLIST
