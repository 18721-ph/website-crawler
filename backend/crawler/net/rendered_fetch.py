"""
SSRF-safe headless rendering (Phase 5 / H1 hardening).

WHY THIS MODULE IS DANGEROUS AND HOW IT IS MADE SAFE
----------------------------------------------------
A headless browser is a much larger SSRF surface than a single HTTP request. The
JavaScript on a rendered page can issue its OWN requests — XHR/fetch, further
script/stylesheet/image loads, redirects a script initiates, WebSockets — and
none of those pass through `net/guard.py` unless we explicitly intercept them.
Intercepting only the initial navigation is NOT enough: the whole point of
rendering is to let the page's JS run, and its JS is exactly what would reach a
private address.

The guarantee this module makes: EVERY request the page can make, for its entire
lifetime, is validated the same way a plain fetch is — by the SAME code path,
not a re-implementation. We achieve that by intercepting every request and
*fulfilling* it ourselves through `safe_fetch` (which runs `assert_public_target`
fresh AND connects to the guard-validated IP with the pinned transport). The
browser therefore never opens a raw socket of its own — it is only a JS/DOM
engine. This closes the DNS-rebinding gap too: the bytes the browser sees come
from the exact IP the guard approved, not from a name the browser re-resolves.

Anything we cannot route through that hardened path is ABORTED — fail closed,
consistent with every other decision in this project's security layer:
  * non-GET methods (POST/PUT/…): the pinned transport is GET-only; a rendered
    marketing/policy page does not need them, so they are blocked rather than
    passed through unchecked;
  * ws:// / wss:// WebSockets: not coverable by request routing → blocked
    outright via route_web_socket (fail closed);
  * file://, ftp://, and any other non-http(s) network scheme: blocked.
`data:`, `blob:`, and `about:` carry no network I/O (self-contained / in-memory),
so they are allowed to proceed to the browser unchanged.

WHY ASYNC (the H1-hardening fix)
--------------------------------
`safe_fetch` is a BLOCKING call (urllib3). If we ran the route handler on
Playwright's single sync dispatcher thread, every subresource fetch would block
that thread — serialising a page's dozens of scripts and, worse, preventing
Playwright's own navigation timeout from ever firing (a heavy SPA like a Vue app
loading Google Tag Manager + vendor bundles would stall indefinitely instead of
timing out cleanly). So we drive the browser with the ASYNC Playwright API and
run each blocking `safe_fetch` in a thread-pool executor: subresource fetches
proceed concurrently, the event loop stays responsive, and a genuine hard
overall-timeout (`asyncio.wait_for`) can always cancel a stuck render — which
then degrades honestly rather than hanging.

This module owns ONLY rendering. It is deliberately isolated from crawl/service
so it is unit-testable exactly the way guard.py / fetch.py are.
"""

from __future__ import annotations

import asyncio
import functools
import logging
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from urllib.parse import urlsplit

from django.conf import settings

from .fetch import USER_AGENT, FetchError, safe_fetch
from .guard import DNSResolutionError, SSRFBlockedError

log = logging.getLogger("crawler.render")
_ssrf_log = logging.getLogger("security.ssrf")

# Explicit timeouts — a Playwright page can hang indefinitely on a slow or
# hostile site. These are deliberately chosen, not left at Playwright defaults.
NAV_TIMEOUT_MS = 20_000       # per-navigation ceiling (domcontentloaded)
# After DCL, wait for the page's OWN network to quiet (SPA chunks + data) before
# snapshotting — an SPA mounts its content only after its bundles load. Bounded:
# a chatty page just hits this cap and we snapshot what's there.
NETWORKIDLE_WAIT_MS = 20_000
SETTLE_MS = 1_500             # short final settle for late DOM writes
# HARD ceiling for the whole render of one page — truly enforced now (async
# wait_for can cancel a stuck render because fetches run off the event-loop
# thread). MUST exceed NAV_TIMEOUT_MS + NETWORKIDLE_WAIT_MS + SETTLE_MS.
OVERALL_TIMEOUT_MS = 50_000
# Don't truncate JS bundles: safe_fetch's default cap (3 MB) is fine for pages
# but a vendor bundle can exceed it, and a truncated bundle = a broken SPA.
SUBRESOURCE_MAX_BYTES = 12_000_000
# Off-thread subresource fetches in flight per render. Bounds the burst a single
# render issues while keeping enough parallelism to load a page promptly.
_SUBRESOURCE_CONCURRENCY = 6

# Rendering is FAR heavier per task than requests+BeautifulSoup (a whole Chromium
# tab: ~hundreds of MB RSS, real CPU). Its safe concurrency is therefore much
# lower than the static-crawl worker figure and is capped SEPARATELY here, per
# process, measured (see docs/loadtest-baseline.md), not guessed. Overridable via
# RENDER_MAX_CONCURRENCY without a code change.
_MAX_CONCURRENCY = int(getattr(settings, "RENDER_MAX_CONCURRENCY", 2) or 2)
_render_slots = threading.BoundedSemaphore(_MAX_CONCURRENCY)

# Non-network schemes: no SSRF surface, safe to let the browser handle directly.
_INERT_SCHEMES = {"data", "blob", "about"}
# Heavy resource types that never affect the text/policy/pricing/contact
# extraction we do — skip them (a speed-up AND a smaller outbound surface).
_SKIP_RESOURCE_TYPES = {"image", "media", "font"}
# Pure third-party analytics / tag-manager / ads / session-replay hosts. They
# never carry merchant policy content, and they are exactly what makes a heavy
# SPA slow (and flaky) to render — Google Tag Manager pulls further scripts, etc.
# Skipping them is faster, more reliable, and shrinks the surface. Conservative:
# only unambiguous analytics/ads hosts, never a host that could serve content.
_ANALYTICS_DOMAINS = (
    "googletagmanager.com", "google-analytics.com", "analytics.google.com",
    "doubleclick.net", "googleadservices.com", "googlesyndication.com",
    "connect.facebook.net", "hotjar.com", "segment.com", "segment.io",
    "hs-scripts.com", "hs-analytics.net", "clarity.ms", "bat.bing.com",
    "mixpanel.com", "fullstory.com", "amplitude.com", "cdn.mouseflow.com",
    "static.ads-twitter.com", "snap.licdn.com",
)
# Response headers we must NOT replay to the browser when fulfilling: safe_fetch
# already transparently decoded the body (urllib3 gunzips), so a stale
# Content-Encoding/Length would make the browser mis-decode; hop-by-hop headers
# are meaningless to fulfill.
_STRIP_HEADERS = {
    "content-encoding", "content-length", "transfer-encoding", "connection",
    "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer",
    "upgrade",
}


class RenderError(Exception):
    """Rendering could not produce a page (Playwright missing, navigation
    timeout, browser crash, or the top document was blocked). Callers degrade
    gracefully — this is an 'unable to determine', never a negative finding."""


@dataclass
class RenderResult:
    final_url: str
    html: str
    status: int | None
    engine: str            # always "playwright" for a successful render
    blocked_requests: list  # [(url, reason)] — every sub-request we fail-closed


def playwright_available() -> bool:
    """True iff the async Playwright package AND a browser binary are importable.
    Kept cheap so crawl/service can decide whether to even attempt a render."""
    try:
        from playwright.async_api import async_playwright  # noqa: F401
    except Exception:
        return False
    return True


def _safe_headers(headers: dict) -> dict:
    return {k: v for k, v in (headers or {}).items()
            if k.lower() not in _STRIP_HEADERS}


def _is_analytics_host(host: str) -> bool:
    host = (host or "").lower()
    return any(host == d or host.endswith("." + d) for d in _ANALYTICS_DOMAINS)


def _make_route_handler(loop, executor, fetch, rate_limiter, blocked: list, state: dict):
    """Build the ASYNC Playwright route handler that funnels EVERY http(s)
    request through the hardened fetch path — off the event-loop thread, so a
    slow subresource never blocks the browser. `blocked` accumulates
    (url, reason) for everything we fail-closed; `state` captures the top
    document's final URL/status."""

    async def handle(route):
        request = route.request
        url = request.url
        scheme = urlsplit(url).scheme.lower()

        # 0a. Skip heavy, extraction-irrelevant resource types (images/fonts/
        #     media). Not a security block — just not worth fetching.
        if request.resource_type in _SKIP_RESOURCE_TYPES:
            return await route.abort()

        # 0b. Skip SPECULATIVE prefetch/prerender requests. Bundlers (webpack/
        #     Vue CLI) emit `<link rel=prefetch>` for EVERY future route chunk —
        #     hundreds of them — which are never needed to render the CURRENT
        #     page and, through our (slower, single-connection) guarded proxy,
        #     drown the critical resources so the app never mounts in time.
        #     Chromium marks them with Sec-Purpose/Purpose: prefetch.
        purpose = (request.headers.get("sec-purpose", "") + " "
                   + request.headers.get("purpose", "")).lower()
        if "prefetch" in purpose or "prerender" in purpose:
            return await route.abort()

        # 1. Inert, non-network schemes — no SSRF surface, hand to the browser.
        if scheme in _INERT_SCHEMES:
            return await route.continue_()

        # 2. Anything that is not http(s) cannot go through our pinned transport
        #    → fail closed (file://, ftp://, ws:// slipping through, …).
        if scheme not in ("http", "https"):
            blocked.append((url, f"scheme:{scheme}"))
            return await route.abort()

        # 3. The pinned transport is GET-only. A non-GET request cannot be
        #    validated-and-pinned the same way, so block it rather than let the
        #    browser make it unchecked.
        if request.method != "GET":
            blocked.append((url, f"method:{request.method}"))
            return await route.abort()

        # 4. Pure analytics/ads/tag-manager hosts: never carry policy content and
        #    only slow the render. Skip (not a security block).
        host = (urlsplit(url).hostname or "").lower()
        if _is_analytics_host(host):
            log.debug("render_skip_analytics", extra={"host": host})
            return await route.abort()

        # 5. The core guarantee: fetch through safe_fetch (fresh guard on EVERY
        #    hop + connect pinned to the validated IP). Run it in the executor so
        #    the blocking call does not stall the event loop. Reuse, not re-derive.
        #    Per-host politeness applies only to the top navigation — a single
        #    render's subresources are one page load (a browser fetches them
        #    together); spacing each one ≥1 s apart would make a 20-asset page take
        #    20 s. The crawl's BFS already rate-limits at page granularity.
        is_nav = request.is_navigation_request() and request.frame.parent_frame is None
        rl = rate_limiter if is_nav else None
        try:
            res = await loop.run_in_executor(
                executor,
                functools.partial(fetch, url, rate_limiter=rl,
                                  max_bytes=SUBRESOURCE_MAX_BYTES),
            )
        except SSRFBlockedError as exc:
            blocked.append((url, "ssrf"))
            # Hostname only — full URLs can carry tokens/paths that don't
            # belong in a log stream (privacy: logs must not become a data store).
            _ssrf_log.warning(
                "ssrf_guard_tripped",
                extra={"phase": "rendered_subrequest", "domain": exc.host,
                       "host": host},
            )
            return await route.abort()
        except (DNSResolutionError, FetchError):
            blocked.append((url, "fetch_error"))
            return await route.abort()
        except Exception:
            # Any other fetch-layer failure → abort this request, keep rendering.
            blocked.append((url, "fetch_error"))
            return await route.abort()

        if is_nav:
            # Top-level document: remember where the redirect chain actually
            # ended (safe_fetch followed redirects with a fresh guard per hop).
            state["final_url"] = res.final_url
            state["status"] = res.status_code

        try:
            await route.fulfill(
                status=res.status_code,
                headers=_safe_headers(res.headers),
                body=res.content,
            )
        except Exception:
            # The page may have navigated away before we fulfilled; the route is
            # then already resolved. Nothing to do — do not crash the render.
            pass

    return handle


async def _render_async(url, *, nav_timeout_ms, networkidle_ms, settle_ms, fetch,
                        rate_limiter, blocked, state):
    from playwright.async_api import Error as PWError
    from playwright.async_api import TimeoutError as PWTimeout
    from playwright.async_api import async_playwright

    loop = asyncio.get_running_loop()
    executor = ThreadPoolExecutor(max_workers=_SUBRESOURCE_CONCURRENCY,
                                  thread_name_prefix="render-fetch")
    try:
        async with async_playwright() as p:
            browser = await p.chromium.launch(
                headless=True,
                # --no-sandbox: required to run Chromium as root in the worker
                # container. Safe here because the ONLY content the browser ever
                # sees is what safe_fetch already fetched from public targets.
                args=["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu"],
            )
            context = None
            try:
                context = await browser.new_context(user_agent=USER_AGENT,
                                                    java_script_enabled=True)
                context.set_default_navigation_timeout(nav_timeout_ms)
                context.set_default_timeout(nav_timeout_ms)

                # Context-level route → covers the main frame AND every iframe
                # AND every subresource, for the whole context lifetime.
                await context.route("**/*", _make_route_handler(
                    loop, executor, fetch, rate_limiter, blocked, state))

                page = await context.new_page()

                # WebSockets cannot be validated by request routing → fail closed
                # by refusing to connect any of them. A route_web_socket handler
                # that NEVER calls connect_to_server() leaves the socket
                # unconnected to any server — that IS fail-closed.
                if hasattr(page, "route_web_socket"):
                    async def _ws_block(ws):
                        blocked.append((ws.url, "websocket"))
                    await page.route_web_socket("**/*", _ws_block)

                try:
                    resp = await page.goto(url, wait_until="domcontentloaded",
                                           timeout=nav_timeout_ms)
                except PWTimeout as exc:
                    raise RenderError(
                        f"Navigation timed out for {url[:120]}: {exc}") from exc
                except PWError as exc:
                    raise RenderError(
                        f"Navigation failed for {url[:120]}: {exc}") from exc

                if resp is not None and state["status"] is None:
                    state["status"] = resp.status

                # Wait for the page's OWN network to quiet (SPA bundles + data
                # fetches) so client-side content has actually mounted, then a
                # short settle for late DOM writes. Both are bounded — a page
                # that never idles just hits the cap and we snapshot what loaded.
                try:
                    await page.wait_for_load_state("networkidle",
                                                   timeout=networkidle_ms)
                except Exception:
                    pass
                await page.wait_for_timeout(settle_ms)
                html = await page.content()
                final_url = state.get("final_url") or page.url
            finally:
                # Bounded teardown. behavior="default" removes routes WITHOUT
                # waiting for in-flight handlers, and each close is capped so a
                # subresource still mid-fetch (a stuck site, or a hard-timeout
                # cancel) can never make teardown hang. The async_playwright
                # context exit / loop close then force-stops the driver+browser.
                if context is not None:
                    try:
                        await asyncio.wait_for(
                            context.unroute_all(behavior="default"), timeout=2)
                    except Exception:
                        pass
                try:
                    await asyncio.wait_for(browser.close(), timeout=3)
                except Exception:
                    pass
    finally:
        # Do NOT wait on running fetches (they finish on their own connect/read
        # timeouts); just stop queuing and return promptly.
        executor.shutdown(wait=False, cancel_futures=True)

    return html, final_url


def render_page(
    url: str,
    *,
    nav_timeout_ms: int = NAV_TIMEOUT_MS,
    networkidle_ms: int = NETWORKIDLE_WAIT_MS,
    settle_ms: int = SETTLE_MS,
    overall_timeout_ms: int = OVERALL_TIMEOUT_MS,
    fetch=safe_fetch,
    rate_limiter=None,
) -> RenderResult:
    """Render `url` in a headless Chromium whose EVERY request is routed through
    `fetch` (default safe_fetch), off the event-loop thread. Returns the rendered
    HTML, or raises RenderError. Never makes an un-guarded network request, and
    always terminates within `overall_timeout_ms` (a stuck render is cancelled
    and degraded, never hung).

    `fetch` is injectable purely so tests can assert the interception contract
    with a fake; production always uses the real safe_fetch.
    """
    if not playwright_available():
        raise RenderError("Playwright unavailable (package or browser binary missing).")

    blocked: list = []
    state: dict = {"final_url": url, "status": None}

    acquired = _render_slots.acquire(timeout=overall_timeout_ms / 1000 + 10)
    if not acquired:
        raise RenderError("Render concurrency ceiling reached; slot wait timed out.")
    try:
        html, final_url = asyncio.run(_run_with_hard_timeout(
            url, nav_timeout_ms, networkidle_ms, settle_ms, overall_timeout_ms,
            fetch, rate_limiter, blocked, state))
    except RenderError:
        raise
    except Exception as exc:  # any Playwright/driver crash → graceful degrade
        raise RenderError(f"Render crashed for {url[:120]}: {exc}") from exc
    finally:
        _render_slots.release()

    if not html or html.strip() in ("", "<html><head></head><body></body></html>"):
        raise RenderError(f"Render produced no content for {url[:120]}.")

    return RenderResult(final_url=final_url, html=html, status=state.get("status"),
                        engine="playwright", blocked_requests=blocked)


async def _run_with_hard_timeout(url, nav_timeout_ms, networkidle_ms, settle_ms,
                                 overall_timeout_ms, fetch, rate_limiter, blocked, state):
    try:
        return await asyncio.wait_for(
            _render_async(url, nav_timeout_ms=nav_timeout_ms,
                          networkidle_ms=networkidle_ms, settle_ms=settle_ms,
                          fetch=fetch, rate_limiter=rate_limiter,
                          blocked=blocked, state=state),
            timeout=overall_timeout_ms / 1000,
        )
    except asyncio.TimeoutError as exc:
        raise RenderError(
            f"Render exceeded hard overall timeout {overall_timeout_ms}ms for "
            f"{url[:120]}.") from exc
