"""
Phase 2 — the only sanctioned way to make an outbound HTTP request.

Anti-SSRF properties, all in this module:

1. Every hop goes through assert_public_target() FRESH (schema §1 principle 3 /
   review fix 8): redirects are followed manually, never by the HTTP library,
   so a chain that starts clean and ends at a private IP is caught at the hop
   that turns bad.
2. DNS-rebinding defense: the socket connects to the EXACT IP the guard just
   validated — the hostname is never re-resolved at connect time, so an
   attacker who flips their DNS record between our check and the connect gains
   nothing. The hostname rides along only as the Host header and, for HTTPS,
   the TLS SNI / certificate-verification name (urllib3 `server_hostname`).
3. Explicit connect/read timeouts and a byte ceiling on every request.
"""

import threading
import time
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit, urlunsplit

import certifi
import urllib3

from .guard import SSRFBlockedError, assert_public_target

USER_AGENT = "MerchantDDCrawler/0.1 (internal KYC due diligence)"
CONNECT_TIMEOUT = 5
READ_TIMEOUT = 10
MAX_BYTES = 3_000_000
MAX_REDIRECTS = 10
REDIRECT_STATUSES = {301, 302, 303, 307, 308}


class FetchError(Exception):
    """Network-level failure (timeout, connection refused, TLS error).
    An 'unable to determine' state — never a negative finding."""

    def __init__(self, message, *, redirect_chain=None):
        super().__init__(message)
        self.redirect_chain = redirect_chain or []


class TooManyRedirectsError(FetchError):
    pass


class RedirectLoopError(FetchError):
    """The redirect chain revisited a URL it had already been through — a loop,
    reported distinctly from 'too many redirects' so the result can say which."""


@dataclass
class FetchResult:
    url: str                      # what we were asked to fetch
    final_url: str                # where the chain ended
    status_code: int
    headers: dict
    content: bytes
    truncated: bool               # body hit MAX_BYTES and was cut
    redirect_chain: list          # every hop, schema §3 shape
    hostname: str                 # first-hop hostname (for resolved_ips)
    first_hop_addresses: list = field(default_factory=list)


def _pinned_transport(url: str, ip: str, hostname: str):
    """Open `url` by connecting DIRECTLY to the pre-validated `ip`.

    This is the rebinding defense: no name resolution happens here. For HTTPS,
    `server_hostname` makes urllib3 send the real hostname as SNI and verify
    the certificate against it, even though the TCP connection targets the IP.
    """
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    port = parts.port or (443 if scheme == "https" else 80)

    host_header = f"[{hostname}]" if ":" in hostname else hostname
    if parts.port:
        host_header += f":{parts.port}"
    path = urlunsplit(("", "", parts.path or "/", parts.query, "")) or "/"
    headers = {"Host": host_header, "User-Agent": USER_AGENT, "Accept": "*/*"}
    timeout = urllib3.Timeout(connect=CONNECT_TIMEOUT, read=READ_TIMEOUT)

    if scheme == "https":
        pool = urllib3.HTTPSConnectionPool(
            ip, port=port, timeout=timeout, retries=False, maxsize=1,
            cert_reqs="CERT_REQUIRED", ca_certs=certifi.where(),
            server_hostname=hostname, assert_hostname=hostname,
        )
    else:
        pool = urllib3.HTTPConnectionPool(
            ip, port=port, timeout=timeout, retries=False, maxsize=1,
        )
    return pool.urlopen("GET", path, headers=headers, redirect=False,
                        preload_content=False)


def safe_fetch(
    url: str,
    *,
    transport=None,
    max_redirects: int = MAX_REDIRECTS,
    max_bytes: int = MAX_BYTES,
    rate_limiter=None,
) -> FetchResult:
    """transport(url, ip, hostname) -> response; injectable for tests. The ip
    argument is ALWAYS the guard-validated address for that hop."""
    transport = transport or _pinned_transport
    chain: list[dict] = []
    current = url
    first_verdict = None
    seen_urls: set[str] = set()

    for _hop in range(max_redirects + 1):
        if current in seen_urls:
            raise RedirectLoopError(
                f"Redirect loop detected at {current[:120]}", redirect_chain=chain)
        seen_urls.add(current)
        try:
            verdict = assert_public_target(current)  # fresh, every hop — fix 8
        except SSRFBlockedError as exc:
            chain.append({
                "url": current,
                "http_status": None,
                "ip": exc.addresses[0] if exc.addresses else None,
                "ssrf_verdict": "blocked",
            })
            exc.redirect_chain = chain
            raise
        if first_verdict is None:
            first_verdict = verdict
        connect_ip = verdict.addresses[0]

        if rate_limiter is not None:
            rate_limiter(verdict.hostname)

        try:
            resp = transport(current, connect_ip, verdict.hostname)
        except (urllib3.exceptions.HTTPError, OSError) as exc:
            raise FetchError(f"Fetch failed for {current[:120]}: {exc}",
                             redirect_chain=chain) from exc

        chain.append({
            "url": current,
            "http_status": resp.status,
            "ip": connect_ip,
            "ssrf_verdict": "allowed",
        })

        location = resp.headers.get("Location")
        if resp.status in REDIRECT_STATUSES and location:
            resp.close()
            current = urljoin(current, location)
            continue

        content = b""
        truncated = False
        try:
            for chunk in resp.stream(65536):
                content += chunk
                if len(content) > max_bytes:
                    content = content[:max_bytes]
                    truncated = True
                    break
        except (urllib3.exceptions.HTTPError, OSError) as exc:
            raise FetchError(f"Body read failed for {current[:120]}: {exc}",
                             redirect_chain=chain) from exc
        finally:
            resp.close()

        return FetchResult(
            url=url,
            final_url=current,
            status_code=resp.status,
            headers=dict(resp.headers),
            content=content,
            truncated=truncated,
            redirect_chain=chain,
            hostname=first_verdict.hostname,
            first_hop_addresses=list(first_verdict.addresses),
        )

    raise TooManyRedirectsError(
        f"Exceeded {max_redirects} redirects starting from {url[:120]}",
        redirect_chain=chain,
    )


_rate_lock = threading.Lock()
_last_fetch_at: dict[str, float] = {}
_RATE_TABLE_MAX = 4096  # bound the politeness table so it can never grow unbounded


def polite_rate_limit(hostname: str, min_interval: float = 1.0, max_wait: float = 10.0):
    """Per-domain politeness limiter (in-process): space requests to the same
    hostname at least `min_interval` apart.

    This is politeness, not security — the security property lives in the guard,
    which never degrades. In-process is deliberate: the crawler is a stateless
    library now, and cross-process politeness coordination is not worth a broker
    dependency. If the integrating portal runs many concurrent inspections of the
    SAME domain across processes, pacing is per-process — acceptable for an
    on-demand, one-inspection-per-merchant workload.
    """
    while True:
        with _rate_lock:
            if len(_last_fetch_at) > _RATE_TABLE_MAX:
                _last_fetch_at.clear()
            now = time.monotonic()
            wait = _last_fetch_at.get(hostname, -min_interval) + min_interval - now
            if wait <= 0 or max_wait <= 0:
                _last_fetch_at[hostname] = now
                return
        sleep_for = min(wait, max_wait)
        max_wait -= sleep_for
        time.sleep(sleep_for)


def fetch_robots(normalized_url: str) -> dict:
    """robots.txt per schema §3 — fetched through safe_fetch like everything else.

    Never raises on ordinary failure: returns status not_found / error so the
    report distinguishes 'no robots.txt' from 'could not check'.
    SSRFBlockedError still propagates — a robots.txt fetch is an outbound
    request like any other.
    """
    parts = urlsplit(normalized_url)
    robots_url = f"{parts.scheme}://{parts.netloc}/robots.txt"

    try:
        result = safe_fetch(robots_url, max_bytes=262_144)
    except SSRFBlockedError:
        raise
    except FetchError:
        return {"status": "error", "crawl_delay": None, "disallowed_paths": []}

    if result.status_code == 200:
        crawl_delay, disallowed = _parse_robots(
            result.content.decode("utf-8", errors="replace")
        )
        return {"status": "found", "crawl_delay": crawl_delay,
                "disallowed_paths": disallowed}
    if result.status_code == 404:
        return {"status": "not_found", "crawl_delay": None, "disallowed_paths": []}
    return {"status": "error", "crawl_delay": None, "disallowed_paths": []}


def _parse_robots(text: str) -> tuple[float | None, list[str]]:
    """Minimal robots.txt parse: Disallow + Crawl-delay for User-agent: *
    (or our own UA token). Phase 5's crawler consumes this."""
    crawl_delay = None
    disallowed: list[str] = []
    applies = False
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        key, _, value = line.partition(":")
        key, value = key.strip().lower(), value.strip()
        if key == "user-agent":
            applies = value == "*" or "merchantddcrawler" in value.lower()
        elif applies and key == "disallow" and value:
            disallowed.append(value)
        elif applies and key == "crawl-delay":
            try:
                crawl_delay = float(value)
            except ValueError:
                pass
    return crawl_delay, disallowed
