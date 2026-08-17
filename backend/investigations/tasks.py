"""
Investigation pipeline task.

Phase 2 scope: normalized URL → guarded initial fetch (redirect chain, final
URL, fresh resolution) → robots.txt. Phases 3-7 chain their modules after
this. Every outbound request in here goes through safe_fetch, which invokes
the SSRF guard fresh per hop — this task never fetches anything raw.
"""

import logging
from urllib.parse import urlsplit

from celery import shared_task
from django.utils import timezone

from ._version import crawler_version
from .crawl.service import crawl_site
from .models import AuditLog, Investigation, ScoringRuleset
from .net.fetch import FetchError, fetch_robots, redis_rate_limit, safe_fetch
from .net.guard import SSRFBlockedError, normalize_url
from .risk.engine import compute_derived, score
from .services.dns_service import dns_lookup
from .services.ssl_service import ssl_check
from .services.subdomain_service import discover_subdomains
from .services.tech_service import fingerprint_tech
from .services.whois_service import whois_lookup

log = logging.getLogger("investigations.pipeline")
ssrf_log = logging.getLogger("security.ssrf")


def _run_module(fn, *args, **kwargs):
    """Module isolation: one service crashing must never sink the pipeline —
    it becomes a distinguishable 'error' state in the report instead.
    SSRF blocks are the exception: those always propagate.
    Module errors are logged (elevated per-module error rate is a Phase-10
    alerting signal) but never raised."""
    try:
        return fn(*args, **kwargs)
    except SSRFBlockedError:
        raise
    except Exception as exc:
        # NB: keys in `extra` must not collide with reserved LogRecord attributes
        # (e.g. `module`) — logging raises if they do, which inside this except
        # block would break the module-isolation guarantee. Use safe key names.
        log.warning("module_error", extra={"module_name": getattr(fn, "__name__", str(fn)),
                                           "detail": str(exc)[:200]})
        return {"status": "error", "error": str(exc)[:200]}


def _score_investigation(investigation) -> dict:
    """Build the engine's input view from the investigation's module outputs,
    compute derived inputs with the clock, and score against the active ruleset."""
    ruleset = ScoringRuleset.active()
    if ruleset is None:
        return {"status": "error", "error": "no active scoring ruleset"}
    view = {
        "normalized_url": investigation.normalized_url,
        "final_url": investigation.final_url,
        "whois": investigation.whois,
        "dns": investigation.dns,
        "ssl": investigation.ssl,
        "subdomains": investigation.subdomains,
        "crawl": investigation.crawl,
        "tech_stack": investigation.tech_stack,
    }
    view["derived"] = compute_derived(view, timezone.now())
    return score(view, ruleset.as_config())


def _crawl_link_hosts(crawl_result) -> list[str]:
    """Hostnames surfaced by the crawl (policy/pricing page URLs), fed to Phase
    4 as crawl_link candidates. Partial by design — only hosts appearing in the
    schema §5 result, not the full link graph; subdomain_service filters these
    to the registrable domain and tags them `crawl_link`."""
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


@shared_task
def report_crawler_version() -> str:
    """Return the crawler code-version of the WORKER that runs this — /healthz calls
    it to confirm the worker and the API share a build. A prefork worker that loaded
    pre-redesign code at startup (the KLYYR stale-worker incident) is otherwise
    invisible. Deliberately trivial and side-effect free."""
    return crawler_version()


@shared_task(bind=True)
def run_investigation(self, investigation_id: str):
    investigation = Investigation.objects.get(id=investigation_id)

    investigation.status = Investigation.Status.RUNNING
    investigation.started_at = timezone.now()
    investigation.save(update_fields=["status", "started_at"])
    AuditLog.record(investigation_id=investigation.id, officer_id=investigation.officer_id,
                    action=AuditLog.Action.STARTED, source=investigation.source)

    target = investigation.normalized_url or normalize_url(investigation.input_url)

    try:
        result = safe_fetch(target, rate_limiter=redis_rate_limit)
        investigation.final_url = result.final_url
        investigation.redirect_chain = result.redirect_chain
        # Fresh resolution from the fetch-time guard — Phase 3's DNS module
        # reuses this for A/AAAA (schema §4.2) instead of re-querying.
        investigation.resolved_ips = {
            "hostname": result.hostname,
            "addresses": result.first_hop_addresses,
            "resolved_at": timezone.now().isoformat(),
        }
        investigation.robots_txt = fetch_robots(target)

        # Phase 3 — domain intelligence on the merchant's claimed hostname
        # (the normalized input, not the redirect destination; the offsite
        # redirect itself is a Phase 7 risk signal).
        hostname = result.hostname
        first_ip = (result.first_hop_addresses or [None])[0]
        investigation.whois = _run_module(whois_lookup, hostname)
        investigation.dns = _run_module(dns_lookup, hostname, investigation.resolved_ips)
        investigation.ssl = _run_module(ssl_check, hostname, ip=first_ip)

        # Phase 5 — bounded crawl + content extraction, starting from the
        # post-redirect landing page and respecting robots.txt. Policy pages
        # are content-verified, never inferred from link presence (§5.2).
        investigation.crawl = _run_module(
            crawl_site, result.final_url, robots=investigation.robots_txt
        )

        # Phase 4 — subdomain discovery. CT logs (passive) plus any subdomains
        # surfaced as links during the crawl (source-tagged crawl_link).
        crawl_links = _crawl_link_hosts(investigation.crawl)
        investigation.subdomains = _run_module(
            discover_subdomains, hostname, crawl_links=crawl_links
        )

        # Phase 6 — technology fingerprinting on the landing page.
        investigation.tech_stack = _run_module(fingerprint_tech, result.final_url)

        # Phase 7 — risk engine. Consumes every module above against the active
        # versioned ruleset. Derived (date-relative / cross-field) inputs are
        # computed here with the clock so the engine itself stays pure.
        investigation.risk = _run_module(_score_investigation, investigation)

        investigation.status = Investigation.Status.DONE
    except SSRFBlockedError as exc:
        # A redirect hop turned inward after the view's pre-check passed —
        # the TOCTOU case the guard exists for.
        investigation.ssrf_blocked = True
        investigation.redirect_chain = exc.redirect_chain
        investigation.status = Investigation.Status.FAILED
        investigation.failure_reason = "ssrf_blocked"
        AuditLog.record(investigation_id=investigation.id,
                        officer_id=investigation.officer_id,
                        action=AuditLog.Action.SSRF_GUARD_TRIPPED,
                        source=investigation.source, detail={"phase": "redirect_hop"})
        ssrf_log.warning("ssrf_guard_tripped", extra={
            "investigation_id": str(investigation.id),
            "officer_id": investigation.officer_id, "domain": investigation.domain,
            "phase": "redirect_hop"})
    except FetchError as exc:
        investigation.redirect_chain = exc.redirect_chain
        investigation.status = Investigation.Status.FAILED
        investigation.failure_reason = f"fetch_failed: {exc}"[:255]

    investigation.finished_at = timezone.now()
    investigation.save()
    AuditLog.record(
        investigation_id=investigation.id, officer_id=investigation.officer_id,
        action=(AuditLog.Action.COMPLETED if investigation.status == Investigation.Status.DONE
                else AuditLog.Action.FAILED),
        source=investigation.source,
    )
    return {"investigation_id": str(investigation_id), "status": investigation.status}
