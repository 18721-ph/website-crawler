"""
Registrable-domain (eTLD+1) extraction — the single source of truth for
"what is the base domain of this hostname."

Before this module the answer was computed two different heuristic ways:
whois_service walked up label suffixes; subdomain_service stripped a leading
`www.`. Both were non-PSL and both were wrong for multi-label TLDs
(shop.example.co.uk → the naive strip yields `example.co.uk` only by luck;
label-walking could query `co.uk`). Getting it wrong in subdomain discovery is
a *silent false negative* — a legitimate sibling subdomain filtered out as
"off-domain" — which is exactly where the no-false-negative guarantee must
hold. So the logic is centralized here and shared by WHOIS, subdomain
discovery, and (Phase 5) the crawler's in-scope link detection.

Uses tldextract with the BUNDLED Public Suffix List snapshot and live fetching
disabled (`suffix_list_urls=()`): no runtime network call — deterministic,
offline-safe in Docker, and entirely outside the SSRF surface. Refresh the PSL
by bumping the tldextract pin in requirements, never at runtime.
"""

import tldextract

# suffix_list_urls=() → use only the packaged PSL snapshot; never fetch.
# cache_dir=None → never write the snapshot to disk either: the crawler must
# not touch the filesystem during an inspection (and must run fine in a
# read-only container). The bundled list is parsed once per process instead.
_extract = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)


def registrable_domain(hostname: str) -> str:
    """eTLD+1 for a hostname:

        www.shop.example.co.uk -> example.co.uk
        example.com            -> example.com
        merchant.example       -> merchant.example   (unknown suffix: fallback)
        127.0.0.1              -> 127.0.0.1           (IP literal: fallback)

    Never returns ""; when tldextract cannot identify a registrable domain
    (bare IP, localhost, reserved/unknown suffix) it returns the cleaned
    hostname so callers still have a usable, non-empty base to work with.
    """
    host = hostname.strip().lower().rstrip(".")
    if not host:
        return host
    ext = _extract(host)
    if ext.domain and ext.suffix:
        return f"{ext.domain}.{ext.suffix}"
    return host


def is_subdomain_of(name: str, base: str) -> bool:
    """True if `name` is `base` itself or a subdomain of it."""
    return name == base or name.endswith("." + base)
