"""
Phase 2 DoD, part 2: a redirect chain that starts at a clean public host and
ends at a private IP is blocked at the hop that turns bad, with the whole
chain captured. Also proves the guard is re-invoked fresh on every hop (fix 8),
the DNS-rebinding defense (sockets target the guard-validated IP, never a
re-resolved hostname), the byte ceiling, and the redirect cap. No real network.
"""

from unittest import mock

import pytest

from crawler.net.fetch import (
    FetchError,
    TooManyRedirectsError,
    fetch_robots,
    safe_fetch,
)
from crawler.net.guard import SSRFBlockedError

PUBLIC_IP = "93.184.216.34"
PUBLIC_IP_2 = "1.1.1.1"
PUBLIC_IP_3 = "9.9.9.9"


class FakeResponse:
    """urllib3-response shaped: .status, .headers, .stream(), .close()."""

    def __init__(self, status, headers=None, body=b""):
        self.status = status
        self.headers = headers or {}
        self._body = body

    def stream(self, chunk_size):
        for i in range(0, len(self._body), chunk_size):
            yield self._body[i : i + chunk_size]

    def close(self):
        pass


class FakeTransport:
    """Returns queued responses in order; records every (url, ip, hostname)
    connection the fetch layer asked for."""

    def __init__(self, responses):
        self._responses = list(responses)
        self.connections = []

    def __call__(self, url, ip, hostname):
        self.connections.append({"url": url, "ip": ip, "hostname": hostname})
        return self._responses.pop(0)


def guard_for(mapping):
    """Patch getaddrinfo: hostname -> IPs. Unknown hosts raise gaierror."""

    def _resolver(host, *args, **kwargs):
        import socket as socket_mod

        if host not in mapping:
            raise socket_mod.gaierror(-2, f"unknown host {host}")
        return [(2, 1, 6, "", (ip, 0)) for ip in mapping[host]]

    return mock.patch("crawler.net.guard.socket.getaddrinfo", _resolver)


def test_clean_redirect_chain_is_followed_and_captured():
    transport = FakeTransport([
        FakeResponse(301, {"Location": "https://www.shop.example/"}),
        FakeResponse(200, {"Content-Type": "text/html"}, b"<html>ok</html>"),
    ])
    with guard_for({"shop.example": [PUBLIC_IP], "www.shop.example": [PUBLIC_IP_2]}):
        result = safe_fetch("https://shop.example/", transport=transport)

    assert result.final_url == "https://www.shop.example/"
    assert result.status_code == 200
    assert result.content == b"<html>ok</html>"
    assert [h["ssrf_verdict"] for h in result.redirect_chain] == ["allowed", "allowed"]
    assert result.redirect_chain[0] == {
        "url": "https://shop.example/", "http_status": 301,
        "ip": PUBLIC_IP, "ssrf_verdict": "allowed",
    }
    # first-hop resolution is what Phase 3 reuses as resolved_ips
    assert result.hostname == "shop.example"
    assert result.first_hop_addresses == [PUBLIC_IP]


def test_connections_are_pinned_to_guard_validated_ips():
    """DNS-rebinding defense: the transport receives the exact IP the guard
    validated for that hop, alongside the hostname for Host/SNI only."""
    transport = FakeTransport([
        FakeResponse(302, {"Location": "https://b.example/"}),
        FakeResponse(200, {}, b"ok"),
    ])
    with guard_for({"a.example": [PUBLIC_IP], "b.example": [PUBLIC_IP_2]}):
        safe_fetch("https://a.example/", transport=transport)

    assert transport.connections == [
        {"url": "https://a.example/", "ip": PUBLIC_IP, "hostname": "a.example"},
        {"url": "https://b.example/", "ip": PUBLIC_IP_2, "hostname": "b.example"},
    ]


def test_no_second_resolution_between_check_and_connect():
    """Rebinding, concretely: resolution happens exactly once per hop (in the
    guard) — the connect step never triggers another lookup an attacker
    could answer differently."""
    calls = []

    def counting_resolver(host, *args, **kwargs):
        calls.append(host)
        return [(2, 1, 6, "", (PUBLIC_IP, 0))]

    transport = FakeTransport([FakeResponse(200, {}, b"ok")])
    with mock.patch("crawler.net.guard.socket.getaddrinfo", counting_resolver):
        safe_fetch("https://merchant.example/", transport=transport)

    assert calls == ["merchant.example"]  # once — by the guard, nowhere else
    assert transport.connections[0]["ip"] == PUBLIC_IP


def test_redirect_chain_ending_at_private_ip_is_blocked():  # THE DoD case
    transport = FakeTransport([
        FakeResponse(302, {"Location": "http://192.168.1.5/admin"}),
        # never reached — the guard must kill hop 2 before any connection
    ])
    with guard_for({"innocent.example": [PUBLIC_IP]}):
        with pytest.raises(SSRFBlockedError) as excinfo:
            safe_fetch("http://innocent.example/", transport=transport)

    chain = excinfo.value.redirect_chain
    assert len(chain) == 2
    assert chain[0]["ssrf_verdict"] == "allowed"
    assert chain[1] == {
        "url": "http://192.168.1.5/admin", "http_status": None,
        "ip": "192.168.1.5", "ssrf_verdict": "blocked",
    }
    # the blocked hop was never actually connected to
    assert [c["url"] for c in transport.connections] == ["http://innocent.example/"]


def test_redirect_to_metadata_endpoint_is_blocked():
    transport = FakeTransport([
        FakeResponse(302, {"Location": "http://169.254.169.254/latest/meta-data/"}),
    ])
    with guard_for({"innocent.example": [PUBLIC_IP]}):
        with pytest.raises(SSRFBlockedError):
            safe_fetch("http://innocent.example/", transport=transport)
    assert len(transport.connections) == 1


def test_redirect_to_hostname_resolving_private_is_blocked():
    """The redirect target looks like a normal domain — only resolution
    reveals it points inside. TOCTOU case from the build prompt."""
    transport = FakeTransport([
        FakeResponse(301, {"Location": "https://internal-panel.example/"}),
    ])
    with guard_for({
        "innocent.example": [PUBLIC_IP],
        "internal-panel.example": ["10.0.0.80"],
    }):
        with pytest.raises(SSRFBlockedError):
            safe_fetch("https://innocent.example/", transport=transport)


def test_redirect_to_file_scheme_is_blocked():
    transport = FakeTransport([
        FakeResponse(302, {"Location": "file:///etc/passwd"}),
    ])
    with guard_for({"innocent.example": [PUBLIC_IP]}):
        with pytest.raises(SSRFBlockedError):
            safe_fetch("https://innocent.example/", transport=transport)


def test_guard_runs_fresh_on_every_hop():  # fix 8, directly
    from crawler.net import guard

    transport = FakeTransport([
        FakeResponse(301, {"Location": "https://b.example/"}),
        FakeResponse(301, {"Location": "https://c.example/"}),
        FakeResponse(200, {}, b"end"),
    ])
    mapping = {
        "a.example": [PUBLIC_IP],
        "b.example": [PUBLIC_IP_2],
        "c.example": [PUBLIC_IP_3],
    }
    with guard_for(mapping):
        with mock.patch(
            "crawler.net.fetch.assert_public_target",
            side_effect=guard.assert_public_target,
        ) as spy:
            safe_fetch("https://a.example/", transport=transport)
    assert spy.call_count == 3  # once per hop, never cached


def test_relative_redirect_is_resolved_against_current_url():
    transport = FakeTransport([
        FakeResponse(302, {"Location": "/en/home"}),
        FakeResponse(200, {}, b"ok"),
    ])
    with guard_for({"shop.example": [PUBLIC_IP]}):
        result = safe_fetch("https://shop.example/", transport=transport)
    assert result.final_url == "https://shop.example/en/home"


def test_body_is_truncated_at_max_bytes():
    transport = FakeTransport([FakeResponse(200, {}, b"x" * 500)])
    with guard_for({"big.example": [PUBLIC_IP]}):
        result = safe_fetch("https://big.example/", transport=transport, max_bytes=100)
    assert result.truncated is True
    assert len(result.content) == 100


def test_too_many_redirects_raises():
    # Every hop is a DISTINCT URL (no loop) — the bounded-depth cap is what trips.
    hops = [FakeResponse(301, {"Location": f"https://deep.example/{i}"})
            for i in range(5)]
    with guard_for({"deep.example": [PUBLIC_IP]}):
        with pytest.raises(TooManyRedirectsError):
            safe_fetch("https://deep.example/", transport=FakeTransport(hops),
                       max_redirects=3)


def test_redirect_loop_is_detected_and_distinguished():
    """A chain that revisits a URL is a LOOP — reported as RedirectLoopError,
    not burned through the depth cap as 'too many redirects'."""
    from crawler.net.fetch import RedirectLoopError

    hops = [
        FakeResponse(301, {"Location": "https://loop.example/b"}),
        FakeResponse(302, {"Location": "https://loop.example/"}),
        # third hop would revisit https://loop.example/ — never fetched
    ]
    with guard_for({"loop.example": [PUBLIC_IP]}):
        with pytest.raises(RedirectLoopError) as excinfo:
            safe_fetch("https://loop.example/", transport=FakeTransport(hops))
    # both traversed hops are in the chain, so the caller can show the loop
    assert [h["url"] for h in excinfo.value.redirect_chain] == [
        "https://loop.example/", "https://loop.example/b"]
    assert not isinstance(excinfo.value, TooManyRedirectsError)


def test_network_failure_is_fetch_error_not_silence():
    import urllib3 as urllib3_lib

    def exploding_transport(url, ip, hostname):
        raise urllib3_lib.exceptions.ConnectTimeoutError(None, "boom")

    with guard_for({"down.example": [PUBLIC_IP]}):
        with pytest.raises(FetchError):
            safe_fetch("https://down.example/", transport=exploding_transport)


# --- robots.txt ------------------------------------------------------------

def robots_result(status_code, body=b""):
    from crawler.net.fetch import FetchResult

    return FetchResult(
        url="https://shop.example/robots.txt",
        final_url="https://shop.example/robots.txt",
        status_code=status_code, headers={}, content=body, truncated=False,
        redirect_chain=[], hostname="shop.example", first_hop_addresses=[PUBLIC_IP],
    )


def test_robots_found_parses_star_group():
    body = (b"User-agent: googlebot\nDisallow: /google-only\n\n"
            b"User-agent: *\nCrawl-delay: 2\nDisallow: /admin\nDisallow: /cart\n")
    with mock.patch("crawler.net.fetch.safe_fetch",
                    return_value=robots_result(200, body)):
        robots = fetch_robots("https://shop.example/")
    assert robots == {"status": "found", "crawl_delay": 2.0,
                      "disallowed_paths": ["/admin", "/cart"]}


def test_robots_404_is_not_found():
    with mock.patch("crawler.net.fetch.safe_fetch",
                    return_value=robots_result(404)):
        assert fetch_robots("https://shop.example/")["status"] == "not_found"


def test_robots_fetch_failure_is_error_state():
    with mock.patch("crawler.net.fetch.safe_fetch",
                    side_effect=FetchError("timeout")):
        assert fetch_robots("https://shop.example/")["status"] == "error"
