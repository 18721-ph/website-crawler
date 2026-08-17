"""
Phase 2 — URL normalization and the SSRF guard.

The guard (`assert_public_target`) is a REUSABLE FUNCTION, not a one-time gate
(schema doc §1 principle 3 / review fix 8): it must be called fresh immediately
before EVERY outbound fetch — the initial fetch, every redirect hop, every page
during the Phase 5 crawl. Never cache a verdict across fetches: DNS answers
change (rebinding), and a redirect can point anywhere.

DNS rebinding is defended in depth with fetch.py: this guard resolves and
validates, and fetch.py's transport then connects DIRECTLY to the validated IP
(hostname used only for Host header + TLS SNI) — the name is never re-resolved
at connect time, so flipping a DNS record between check and connect gains an
attacker nothing. If you ever add an outbound call that does NOT go through
safe_fetch, you are re-opening that hole.
"""

import ipaddress
import socket
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

ALLOWED_SCHEMES = {"http", "https"}

TRACKING_PARAMS = {
    "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content",
    "gclid", "fbclid", "msclkid", "mc_cid", "mc_eid", "igshid", "ref_src",
}


class URLValidationError(ValueError):
    """Syntactically unacceptable input URL. Per contract §2.1 this is a 400
    and NO Investigation record is created."""


class DNSResolutionError(Exception):
    """Hostname did not resolve. Distinct from an SSRF block: this is an
    'unable to determine' state, not a policy rejection."""


class SSRFBlockedError(Exception):
    """Target is not a public address (or used a disallowed scheme mid-chain).
    The single most important exception in this codebase."""

    def __init__(self, message, *, host=None, addresses=None, redirect_chain=None):
        super().__init__(message)
        self.host = host
        self.addresses = addresses or []
        # populated by safe_fetch when the block happens mid-redirect-chain
        self.redirect_chain = redirect_chain or []


@dataclass
class GuardVerdict:
    hostname: str
    addresses: list = field(default_factory=list)


def normalize_url(raw: str) -> str:
    """Officer input → canonical https-defaulted URL, or URLValidationError.

    Cheap, deterministic, no network I/O — safe to run before record creation.
    """
    if not raw or not raw.strip():
        raise URLValidationError("URL is empty.")
    candidate = raw.strip()
    if "://" not in candidate:
        candidate = "https://" + candidate

    try:
        parts = urlsplit(candidate)
    except ValueError as exc:
        raise URLValidationError(f"URL could not be parsed: {exc}") from exc

    scheme = parts.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise URLValidationError(f"Scheme '{scheme}' is not allowed (http/https only).")

    if parts.username is not None or parts.password is not None:
        raise URLValidationError("URLs with embedded credentials are not allowed.")

    try:
        hostname = parts.hostname
        port = parts.port  # raises ValueError on nonsense ports
    except ValueError as exc:
        raise URLValidationError(f"Invalid host/port: {exc}") from exc
    if not hostname:
        raise URLValidationError("URL has no hostname.")

    hostname = hostname.lower().rstrip(".")
    try:
        hostname.encode("idna")
    except UnicodeError as exc:
        raise URLValidationError(f"Hostname is not IDNA-encodable: {exc}") from exc

    netloc = f"[{hostname}]" if ":" in hostname else hostname
    if port is not None:
        netloc += f":{port}"

    query = urlencode(
        [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True)
         if k.lower() not in TRACKING_PARAMS]
    )
    # fragment is client-side only: always dropped
    return urlunsplit((scheme, netloc, parts.path or "/", query, ""))


def _assert_ip_public(ip: ipaddress.IPv4Address | ipaddress.IPv6Address, host: str) -> None:
    # IPv4-mapped IPv6 (::ffff:127.0.0.1) must be judged as its embedded IPv4.
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        _assert_ip_public(ip.ipv4_mapped, host)
        return

    blocked_because = None
    if ip.is_loopback:
        blocked_because = "loopback"
    elif ip.is_link_local:
        blocked_because = "link-local"  # includes 169.254.169.254 (cloud metadata)
    elif ip.is_private:
        blocked_because = "private range"
    elif ip.is_unspecified:
        blocked_because = "unspecified (0.0.0.0 / ::)"
    elif ip.is_multicast:
        blocked_because = "multicast"
    elif ip.is_reserved:
        blocked_because = "reserved"
    elif isinstance(ip, ipaddress.IPv6Address) and ip.is_site_local:
        blocked_because = "site-local"
    elif not ip.is_global:
        # catch-all: CGNAT 100.64/10, benchmarking ranges, anything else
        # the stdlib knows is not globally routable
        blocked_because = "not globally routable"

    if blocked_because:
        raise SSRFBlockedError(
            f"Refusing non-public target {host} ({ip}): {blocked_because}.",
            host=host,
            addresses=[str(ip)],
        )


def resolve_public_addresses(hostname: str) -> list[str]:
    """Resolve hostname and require EVERY resulting address to be public.

    One private address among public ones fails the whole host — a mixed
    answer is exactly what a rebinding/split-horizon attack looks like.
    """
    try:
        literal = ipaddress.ip_address(hostname)
    except ValueError:
        literal = None
    if literal is not None:
        _assert_ip_public(literal, hostname)
        return [str(literal)]

    try:
        infos = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise DNSResolutionError(f"Hostname '{hostname}' did not resolve: {exc}") from exc

    addresses = sorted({info[4][0].split("%")[0] for info in infos})
    if not addresses:
        raise DNSResolutionError(f"Hostname '{hostname}' returned no addresses.")
    for addr in addresses:
        _assert_ip_public(ipaddress.ip_address(addr), hostname)
    return addresses


def assert_public_target(url: str) -> GuardVerdict:
    """The guard. Call fresh immediately before every outbound request.

    Validates scheme (redirects can point at file:// or gopher://) and requires
    all resolved addresses to be public. Raises SSRFBlockedError or
    DNSResolutionError; returns the verdict with the addresses it validated.
    """
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise SSRFBlockedError(
            f"Refusing disallowed scheme '{scheme}' (target: {url[:120]}).", host=parts.hostname
        )
    hostname = (parts.hostname or "").lower()
    if not hostname:
        raise SSRFBlockedError(f"Target has no hostname: {url[:120]}")
    addresses = resolve_public_addresses(hostname)
    return GuardVerdict(hostname=hostname, addresses=addresses)
