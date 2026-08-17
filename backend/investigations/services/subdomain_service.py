"""
Phase 4 — Subdomain discovery (schema §4.4).

Passive-first, safe by default:

  ct_log       Certificate Transparency logs (crt.sh) — PRIMARY source.
               Fetched through safe_fetch, so crt.sh is SSRF-guarded and
               IP-pinned like every other outbound call.
  brute_force  Optional, OFF by default. Rate-limited resolution of a small
               curated wordlist against the base domain. Enabled per
               investigation only.
  crawl_link   Merged in later from Phase 5's crawl (accepted here as an input
               so this module owns the dedup/merge, not the caller).

Each finding is tagged with its source(s) and a confidence level, deduped, and
resolution-checked within a bounded budget. Result per schema §4.4 (v1.3):
{status, sources_run, items[{name, source, sources, confidence, resolves}]}.

The registrable base is computed by the shared PSL-based
domain_utils.registrable_domain — the same helper WHOIS uses — so multi-label
TLDs are handled correctly and a legitimate sibling subdomain can't be silently
filtered out as "off-domain".

Corroboration is preserved: a name found by several methods keeps ALL of them
in `sources` (independent confirmation is a compliance signal), while `source`
+ `confidence` carry the single highest-priority pair for §4.4 back-compat.

Known limitation (documented, not hidden): when brute_force is enabled AND
ct_log errors, names may still be found by brute force and the module reports
`found` — the ct_log failure is then visible only via no ct_log appearing in
any item's `sources`, not a per-source error flag (§4.4 has no such field).
The default pipeline runs ct_log only, where a failure surfaces cleanly as
status=error.
"""

import json

from ..domain_utils import is_subdomain_of, registrable_domain
from ..net.fetch import FetchError, safe_fetch
from .dns_service import _get_resolver

CRT_SH_URL = "https://crt.sh/?q=%25.{domain}&output=json"
CRT_SH_MAX_BYTES = 5_000_000

DEFAULT_WORDLIST = (
    "www", "mail", "webmail", "shop", "store", "api", "admin", "portal",
    "app", "secure", "login", "blog", "dev", "staging", "test", "cdn",
    "static", "m", "mobile", "ftp", "vpn", "remote",
)

# Bound the work: cap items returned and resolution attempts so a domain with
# thousands of CT entries can't blow the time budget.
MAX_ITEMS = 200

CONFIDENCE = {"ct_log": "high", "crawl_link": "medium", "brute_force": "medium"}
# When a name comes from several sources, the highest-priority one wins its tag.
SOURCE_PRIORITY = {"ct_log": 0, "crawl_link": 1, "brute_force": 2}


def discover_subdomains(
    hostname: str,
    *,
    crawl_links: list[str] | None = None,
    enable_brute_force: bool = False,
    wordlist=None,
    max_items: int = MAX_ITEMS,
    resolve_items: bool = True,
) -> dict:
    base = registrable_domain(hostname)
    sources_run: list[str] = []
    # name -> set of sources that found it (corroboration is preserved, not
    # collapsed to the winner — "found by two independent methods" is itself a
    # compliance signal).
    found: dict[str, set[str]] = {}

    # 1. CT logs — primary, passive.
    ct_names, ct_ok = _query_crt_sh(base)
    sources_run.append("ct_log")
    for name in ct_names:
        _record(found, name, "ct_log")

    # 2. Crawl links (from Phase 5) — merged and deduped here.
    if crawl_links:
        sources_run.append("crawl_link")
        for link in crawl_links:
            name = _clean_name(link)
            if name and is_subdomain_of(name, base):
                _record(found, name, "crawl_link")

    # 3. Brute force — optional, off by default.
    if enable_brute_force:
        sources_run.append("brute_force")
        resolver = _get_resolver()
        for label in (wordlist or DEFAULT_WORDLIST):
            candidate = f"{label}.{base}"
            if _resolves(candidate, resolver):
                _record(found, candidate, "brute_force")

    # Never list the apex itself as its own subdomain.
    found.pop(base, None)

    resolver = _get_resolver() if resolve_items else None
    items = []
    for name in sorted(found)[:max_items]:
        srcs = found[name]
        # Primary source = highest priority; drives the single source/confidence
        # pair. Full corroboration list rides alongside in `sources`.
        primary = min(srcs, key=lambda s: SOURCE_PRIORITY[s])
        sources_sorted = sorted(srcs, key=lambda s: SOURCE_PRIORITY[s])
        if "brute_force" in srcs:
            resolves = True  # brute force only records names that resolved
        elif resolve_items:
            resolves = _resolves(name, resolver)
        else:
            resolves = None
        items.append({
            "name": name,
            "source": primary,
            "sources": sources_sorted,
            "confidence": CONFIDENCE[primary],
            "resolves": resolves,
        })

    if items:
        status = "found"
    elif not ct_ok:
        # Primary source failed and nothing else turned anything up:
        # "could not determine", not a confident "no subdomains".
        status = "error"
    else:
        status = "not_found"

    return {"status": status, "sources_run": sources_run, "items": items}


# --- CT logs ----------------------------------------------------------------

def _query_crt_sh(base: str) -> tuple[set[str], bool]:
    """Returns (names, ok). ok=False means the CT lookup itself failed —
    distinct from a successful lookup that returned nothing."""
    try:
        result = safe_fetch(CRT_SH_URL.format(domain=base), max_bytes=CRT_SH_MAX_BYTES)
    except FetchError:
        return set(), False
    if result.status_code != 200:
        return set(), False
    try:
        entries = json.loads(result.content.decode("utf-8", errors="replace"))
    except (json.JSONDecodeError, ValueError):
        return set(), False

    names: set[str] = set()
    for entry in entries:
        raw = f"{entry.get('common_name', '')}\n{entry.get('name_value', '')}"
        for line in raw.splitlines():
            name = _clean_name(line)
            if name and is_subdomain_of(name, base):
                names.add(name)
    return names, True


# --- helpers ----------------------------------------------------------------

def _record(found: dict, name: str, source: str) -> None:
    found.setdefault(name, set()).add(source)


def _clean_name(value: str) -> str | None:
    name = value.strip().lower().rstrip(".")
    if name.startswith("*."):  # wildcard cert — take the covered base label
        name = name[2:]
    if not name or " " in name or "@" in name:
        return None
    return name


def _resolves(hostname: str, resolver) -> bool:
    import dns.exception

    for rtype in ("A", "AAAA"):
        try:
            resolver.resolve(hostname, rtype)
            return True
        except dns.exception.DNSException:
            continue
    return False
