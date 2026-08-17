"""
Phase 5 / H1 — SSRF-safe headless rendering (net/rendered_fetch).

The single most important test here is `test_client_js_fetch_to_internal_ip_is_aborted`:
it proves that JavaScript running inside the rendered page CANNOT reach a
private/internal address — the route interceptor funnels every request the page
makes through the real SSRF guard, exactly like a plain fetch. This is the same
tier as the Phase 2 guard tests.

Rendering happy-path / interception-coverage tests inject a FAKE fetch (serving
fixture HTML) so they don't need a public IP to navigate to; the SSRF test lets
the *real* safe_fetch handle non-fixture URLs, so the real guard is what blocks.
"""

import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from investigations.net import rendered_fetch
from investigations.net.fetch import FetchResult, safe_fetch
from investigations.net.rendered_fetch import (
    RenderError,
    playwright_available,
    render_page,
)

pytestmark = pytest.mark.skipif(
    not playwright_available(),
    reason="Playwright package/browser not installed in this environment",
)

PUBLIC_IP = "93.184.216.34"
# Trimmed timeouts to keep the browser tests quick, but with the invariant
# nav + networkidle + settle << overall so the HARD overall-timeout can only
# fire on a genuinely stuck render — never on a normal one that happens to be
# slow under machine load. (A too-tight overall vs. the default 20s networkidle
# made these flaky.)
FAST = dict(settle_ms=400, nav_timeout_ms=15_000, networkidle_ms=3_000,
            overall_timeout_ms=30_000)


def result(url, html, status=200, ctype="text/html; charset=utf-8"):
    return FetchResult(
        url=url, final_url=url, status_code=status,
        headers={"Content-Type": ctype}, content=html.encode("utf-8"),
        truncated=False, redirect_chain=[], hostname="fixture.test",
        first_hop_addresses=[PUBLIC_IP],
    )


def fixture_fetch(pages, *, fallthrough=None, calls=None):
    """Fake fetch. `pages` maps url -> FetchResult. Unknown urls go to
    `fallthrough` (e.g. the REAL safe_fetch, so the real guard runs) or raise."""
    def _fetch(url, **kwargs):
        if calls is not None:
            calls.append(url)
        if url in pages:
            return pages[url]
        if fallthrough is not None:
            return fallthrough(url, **kwargs)
        from investigations.net.fetch import FetchError
        raise FetchError(f"no fixture for {url}")
    return _fetch


# ===========================================================================
# happy path — JS actually executes and populates the DOM
# ===========================================================================

def test_render_executes_js_and_returns_populated_dom():
    """A near-empty shell whose JS inserts content after load must come back
    with the JS-inserted content — proving we render, not just fetch."""
    shell = (
        '<html><head><title>SPA</title></head><body>'
        '<div id="root"></div>'
        '<script>document.getElementById("root").innerHTML='
        '"<h1>DYNAMIC POLICY CONTENT</h1><a href=\'/privacy\'>Privacy Policy</a>";'
        '</script></body></html>'
    )
    pages = {"http://fixture.test/": result("http://fixture.test/", shell)}
    r = render_page("http://fixture.test/", fetch=fixture_fetch(pages), **FAST)

    assert r.engine == "playwright"
    assert "DYNAMIC POLICY CONTENT" in r.html      # JS ran
    assert "Privacy Policy" in r.html              # JS-injected link is present
    assert r.blocked_requests == []


def test_render_routes_subresources_through_the_same_fetch():
    """Interception is not just the navigation: a subresource (external script)
    must ALSO be routed through our fetch, and its JS must run."""
    calls = []
    shell = (
        '<html><head><script src="http://fixture.test/app.js"></script></head>'
        '<body><div id="root"></div></body></html>'
    )
    appjs = ('document.addEventListener("DOMContentLoaded",function(){'
             'document.getElementById("root").innerHTML="<p>FROM SUBRESOURCE</p>";});')
    pages = {
        "http://fixture.test/": result("http://fixture.test/", shell),
        "http://fixture.test/app.js": result(
            "http://fixture.test/app.js", appjs, ctype="application/javascript"),
    }
    r = render_page("http://fixture.test/", fetch=fixture_fetch(pages, calls=calls),
                    **FAST)

    assert "http://fixture.test/app.js" in calls    # subresource was routed
    assert "FROM SUBRESOURCE" in r.html             # and its JS executed


# ===========================================================================
# THE SSRF TEST — client-side JS cannot reach an internal address
# ===========================================================================

def test_client_js_fetch_to_internal_ip_is_aborted():
    """*The* rendering-path SSRF test. The page's JS calls fetch() at a loopback
    canary. The route interceptor must route it through the REAL guard, which
    blocks loopback → the request is aborted and the canary is NEVER hit."""
    hits = []

    class Canary(BaseHTTPRequestHandler):
        def do_GET(self):           # pragma: no cover - must never run
            hits.append(self.path)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"PWNED")

        def log_message(self, *a):  # silence
            pass

    server = HTTPServer(("127.0.0.1", 0), Canary)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        canary = f"http://127.0.0.1:{port}/metadata"
        shell = (
            '<html><body><div id="root">shell</div>'
            f'<script>fetch("{canary}").then(r=>r.text())'
            '.then(t=>{document.title="LEAK:"+t;});</script>'
            '</body></html>'
        )
        # fixture serves ONLY the main page; the canary URL falls through to the
        # REAL safe_fetch, so the REAL SSRF guard is what decides it.
        pages = {"http://fixture.test/": result("http://fixture.test/", shell)}
        r = render_page("http://fixture.test/",
                        fetch=fixture_fetch(pages, fallthrough=safe_fetch), **FAST)
    finally:
        server.shutdown()

    # 1. The canary server was NEVER contacted.
    assert hits == [], f"SSRF! internal canary was reached: {hits}"
    # 2. The interceptor recorded the abort as an SSRF block.
    assert any(reason == "ssrf" and str(port) in url
               for url, reason in r.blocked_requests), r.blocked_requests
    # 3. The page could not have leaked the canary body into the title.
    assert "LEAK:PWNED" not in r.html


def test_client_js_post_is_failed_closed():
    """Non-GET requests cannot be validated-and-pinned the same way → blocked."""
    shell = (
        '<html><body><div id="root">x</div>'
        '<script>fetch("http://other.test/api",{method:"POST",body:"hi"});</script>'
        '</body></html>'
    )
    pages = {"http://fixture.test/": result("http://fixture.test/", shell)}
    r = render_page("http://fixture.test/", fetch=fixture_fetch(pages), **FAST)
    assert any(reason.startswith("method:") for _u, reason in r.blocked_requests), \
        r.blocked_requests


def test_client_js_websocket_is_failed_closed():
    """WebSockets are not coverable by request routing → blocked outright via
    route_web_socket (never connected to the server)."""
    from playwright.sync_api import sync_playwright
    with sync_playwright() as p:
        b = p.chromium.launch(headless=True, args=["--no-sandbox"])
        has_ws_route = hasattr(b.new_page(), "route_web_socket")
        b.close()
    if not has_ws_route:
        pytest.skip("Playwright build has no route_web_socket (fail-closed unproven)")

    shell = (
        '<html><body><div id="root">x</div>'
        '<script>try{new WebSocket("ws://other.test/socket");}catch(e){}</script>'
        '</body></html>'
    )
    pages = {"http://fixture.test/": result("http://fixture.test/", shell)}
    r = render_page("http://fixture.test/", fetch=fixture_fetch(pages), **FAST)
    assert any(reason == "websocket" for _u, reason in r.blocked_requests), \
        f"websocket was not fail-closed: {r.blocked_requests}"


# ===========================================================================
# graceful degradation
# ===========================================================================

def test_blocked_main_document_raises_render_error():
    """If the top document itself can't be fetched (guard/timeout/TLS), the
    navigation fails and render_page raises RenderError — the crawl degrades
    honestly (render_failed), never a false empty 'not_found'."""
    from investigations.net.fetch import FetchError

    def refuse(url, **kwargs):
        raise FetchError("connection refused")
    with pytest.raises(RenderError):
        render_page("http://fixture.test/", fetch=refuse,
                    settle_ms=200, nav_timeout_ms=3000, overall_timeout_ms=6000)


def test_hard_overall_timeout_cancels_a_stuck_render():
    """A slow/hanging fetch must NOT hang the render: the hard overall timeout
    cancels it and raises RenderError promptly (the H1-hardening guarantee —
    previously the sync dispatcher could stall forever)."""
    import time

    def slow(url, **kwargs):
        time.sleep(30)                     # far longer than the overall budget
        raise AssertionError("should have been cancelled")

    t0 = time.monotonic()
    with pytest.raises(RenderError):
        render_page("http://fixture.test/", fetch=slow,
                    settle_ms=200, nav_timeout_ms=10_000, overall_timeout_ms=2500)
    elapsed = time.monotonic() - t0
    # Must finish via the hard timeout + bounded teardown — NOT wait out the 30s
    # stuck fetch. That gap (well under 30s) is the whole proof.
    assert elapsed < 15, f"render did not degrade promptly: {elapsed:.1f}s"


# ===========================================================================
# pure helpers (no browser)
# ===========================================================================

def test_safe_headers_strips_encoding_and_hop_by_hop():
    hdrs = {"Content-Type": "text/html", "Content-Encoding": "gzip",
            "Content-Length": "999", "Transfer-Encoding": "chunked",
            "Connection": "keep-alive", "X-Custom": "ok"}
    out = rendered_fetch._safe_headers(hdrs)
    assert out == {"Content-Type": "text/html", "X-Custom": "ok"}
