"""
The crawler's single entry point: inspect_website(input_url) -> dict.

This is the integration boundary for the Merchant Onboarding Portal. It is
STATELESS by design: the returned dict is the entire output — nothing is
persisted, cached, or queued by this module. The caller decides what (if
anything) to store, and the caller owns authentication/authorization.

Call shape:

    from crawler.service import inspect_website
    result = inspect_website("merchant-shop.example")

* Invalid INPUT raises URLValidationError (map it to your 400).
* Every network-level outcome — SSRF block, unresolvable host, redirect loop,
  timeout — comes back as a structured result with status "failed" and a
  distinguishable failure_reason, never as an exception. A module that errors
  mid-pipeline degrades to {"status": "error"} for that module only.

Security: every outbound request goes through net/fetch.safe_fetch, which runs
the SSRF guard fresh per redirect hop and connects to the guard-validated IP
(DNS-rebinding defense). This module never fetches anything raw.

Duration: a full inspection is bounded but slow — typically 20s-3min (per-domain
politeness pacing, up to 25 crawled pages, WHOIS/DNS/SSL/crt.sh lookups, and
optional JS rendering). Run it from a background worker if your request cycle
cannot wait that long; the function is synchronous and thread-safe.
"""

import logging
import re
from datetime import datetime, timezone
from urllib.parse import urlsplit

from ._version import crawler_version
from .crawl.service import crawl_site
from .domain_utils import registrable_domain
from .net.fetch import (
    FetchError,
    RedirectLoopError,
    TooManyRedirectsError,
    fetch_robots,
    polite_rate_limit,
    safe_fetch,
)
from .net.guard import (
    DNSResolutionError,
    SSRFBlockedError,
    URLValidationError,  # noqa: F401  (re-exported: the caller's 400 signal)
    normalize_url,
)
from .services.dns_service import dns_lookup
from .services.ssl_service import ssl_check
from .services.subdomain_service import discover_subdomains
from .services.tech_service import fingerprint_tech
from .services.whois_service import whois_lookup

log = logging.getLogger("crawler.pipeline")
ssrf_log = logging.getLogger("security.ssrf")

SCHEMA_VERSION = "2.0"


_URL_IN_TEXT = re.compile(r"https?://[^\s\"'<>]+")


def _strip_urls(text: str) -> str:
    """Reduce any URL embedded in an error message to scheme://host — module
    errors are logged, and logs must never carry full URLs (paths/query strings
    can hold tokens or PII). The unsanitized message still reaches the caller
    inside the transient result."""
    def _host_only(m):
        parts = urlsplit(m.group(0))
        return f"{parts.scheme}://{parts.hostname or ''}"
    return _URL_IN_TEXT.sub(_host_only, text)


def _run_module(fn, *args, **kwargs):
    """Module isolation: one service crashing must never sink the inspection —
    it becomes a distinguishable 'error' state in the result instead.
    SSRF blocks are the exception: those always propagate."""
    try:
        return fn(*args, **kwargs)
    except SSRFBlockedError:
        raise
    except Exception as exc:
        # `extra` keys must not collide with reserved LogRecord attributes
        # (e.g. `module`) — logging raises if they do. URLs in the message are
        # reduced to their host before logging (privacy: logs are not a data store).
        log.warning("module_error", extra={"module_name": getattr(fn, "__name__", str(fn)),
                                           "detail": _strip_urls(str(exc))[:200]})
        return {"status": "error", "error": str(exc)[:200]}


def _crawl_link_hosts(crawl_result) -> list[str]:
    """Hostnames surfaced by the crawl (policy/pricing page URLs), fed to
    subdomain discovery as crawl_link candidates."""
    if not isinstance(crawl_result, dict):
        return []
    hosts: set[str] = set()
    for pol in (crawl_result.get("policies") or {}).values():
        if pol.get("link_url"):
            hosts.add(urlsplit(pol["link_url"]).hostname or "")
        if (pol.get("fetch") or {}).get("final_url"):
            hosts.add(urlsplit(pol["fetch"]["final_url"]).hostname or "")
    for sample in (crawl_result.get("pricing") or {}).get("samples", []):
        if sample.get("page_url"):
            hosts.add(urlsplit(sample["page_url"]).hostname or "")
    return sorted(h for h in hosts if h)


def _redirect_summary(chain: list, *, final_url=None, final_status=None,
                      failure=None) -> dict:
    """The explicit redirect answer the onboarding officer needs:
    did the URL redirect, through what, and where did it end up?

    status values:
      no_redirect         fetched directly, no Location hops
      single_redirect     exactly one hop before the final URL
      multiple_redirects  two or more hops
      redirect_loop       the chain revisited a URL it had already been through
      too_many_redirects  exceeded the bounded redirect depth (never looped)
      blocked             a hop pointed at a non-public/internal target (SSRF)
      fetch_failed        a network failure ended the chain
    """
    chain = chain or []
    hops = [h.get("url") for h in chain]
    redirect_count = max(len(chain) - 1, 0)
    if failure is not None:
        status = failure
    elif redirect_count == 0:
        status = "no_redirect"
    elif redirect_count == 1:
        status = "single_redirect"
    else:
        status = "multiple_redirects"
    return {
        "status": status,
        "redirect_count": redirect_count,
        "chain": chain,          # every hop: url, http_status, ip, ssrf_verdict
        "hops": hops,            # just the URLs, in order, for display
        "final_url": final_url,
        "final_status": final_status,
    }


def inspect_website(
    input_url: str,
    *,
    max_pages: int | None = None,
    rate_limiter=polite_rate_limit,
    fetch=None,
) -> dict:
    """Run the full website inspection and return the transient result dict.

    Raises URLValidationError for syntactically unacceptable input (no network
    I/O happens first). Everything else — including hostile targets — returns a
    structured result. `fetch`/`rate_limiter` are injectable for tests only.
    """
    # Resolved at call time (not def time) so tests can patch the module attr.
    if fetch is None:
        fetch = safe_fetch
    normalized = normalize_url(input_url)  # raises URLValidationError
    hostname_guess = urlsplit(normalized).hostname or ""
    started_at = datetime.now(timezone.utc)

    result: dict = {
        "schema_version": SCHEMA_VERSION,
        "crawler_version": crawler_version(),
        "input_url": input_url,
        "normalized_url": normalized,
        "domain": registrable_domain(hostname_guess),
        "status": "done",
        "failure_reason": None,
        "ssrf_blocked": False,
        "started_at": started_at.isoformat(),
        "finished_at": None,
        "redirect": None,
        "resolved_ips": None,
        "robots_txt": None,
        "whois": None,
        "dns": None,
        "ssl": None,
        "subdomains": None,
        "crawl": None,
        "tech_stack": None,
    }

    try:
        fetched = fetch(normalized, rate_limiter=rate_limiter)
        result["redirect"] = _redirect_summary(
            fetched.redirect_chain, final_url=fetched.final_url,
            final_status=fetched.status_code)
        result["resolved_ips"] = {
            "hostname": fetched.hostname,
            "addresses": fetched.first_hop_addresses,
            "resolved_at": datetime.now(timezone.utc).isoformat(),
        }
        result["robots_txt"] = fetch_robots(normalized)

        # Domain intelligence on the merchant's CLAIMED hostname (the normalized
        # input, not the redirect destination — an offsite redirect is itself a
        # finding, surfaced by the redirect block above).
        hostname = fetched.hostname
        first_ip = (fetched.first_hop_addresses or [None])[0]
        result["whois"] = _run_module(whois_lookup, hostname)
        result["dns"] = _run_module(dns_lookup, hostname, result["resolved_ips"])
        result["ssl"] = _run_module(ssl_check, hostname, ip=first_ip)

        # Bounded crawl + content extraction from the post-redirect landing
        # page, respecting robots.txt. Policy pages are content-verified,
        # never inferred from link presence.
        crawl_kwargs = {"robots": result["robots_txt"]}
        if max_pages is not None:
            crawl_kwargs["max_pages"] = max_pages
        result["crawl"] = _run_module(crawl_site, fetched.final_url, **crawl_kwargs)

        # Subdomain discovery: CT logs plus subdomains surfaced during the crawl.
        crawl_links = _crawl_link_hosts(result["crawl"])
        result["subdomains"] = _run_module(
            discover_subdomains, hostname, crawl_links=crawl_links)

        # Technology fingerprinting on the landing page.
        result["tech_stack"] = _run_module(fingerprint_tech, fetched.final_url)

    except SSRFBlockedError as exc:
        # The target — or a redirect hop mid-chain — pointed at a non-public
        # address. Logged as an abuse signal (hostname only, never the full URL).
        result["status"] = "failed"
        result["failure_reason"] = "ssrf_blocked"
        result["ssrf_blocked"] = True
        result["redirect"] = _redirect_summary(exc.redirect_chain, failure="blocked")
        ssrf_log.warning("ssrf_guard_tripped", extra={
            "domain": result["domain"], "host": exc.host})
    except DNSResolutionError:
        result["status"] = "failed"
        result["failure_reason"] = "unresolvable_host"
        result["redirect"] = _redirect_summary([], failure="fetch_failed")
    except RedirectLoopError as exc:
        result["status"] = "failed"
        result["failure_reason"] = "redirect_loop"
        result["redirect"] = _redirect_summary(exc.redirect_chain,
                                               failure="redirect_loop")
    except TooManyRedirectsError as exc:
        result["status"] = "failed"
        result["failure_reason"] = "too_many_redirects"
        result["redirect"] = _redirect_summary(exc.redirect_chain,
                                               failure="too_many_redirects")
    except FetchError as exc:
        result["status"] = "failed"
        result["failure_reason"] = f"fetch_failed: {exc}"[:255]
        result["redirect"] = _redirect_summary(exc.redirect_chain,
                                               failure="fetch_failed")

    result["finished_at"] = datetime.now(timezone.utc).isoformat()
    return result
