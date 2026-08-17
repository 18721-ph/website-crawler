"""
Phase 2 DoD, part 1: the SSRF guard blocks localhost, 127.0.0.1,
169.254.169.254, and every private/reserved range — in isolation, no Django
machinery involved. DNS is mocked so results are deterministic offline.

(The redirect-chain-to-private-IP DoD case lives in test_phase2_fetch.py.)
"""

from unittest import mock

import pytest

from investigations.net.guard import (
    DNSResolutionError,
    SSRFBlockedError,
    URLValidationError,
    assert_public_target,
    normalize_url,
    resolve_public_addresses,
)

PUBLIC_V4 = "93.184.216.34"
PUBLIC_V6 = "2606:2800:220:1:248:1893:25c8:1946"


def fake_getaddrinfo(mapping):
    """getaddrinfo stub: hostname -> list of IP strings."""

    def _resolver(host, *args, **kwargs):
        import socket as socket_mod

        if host not in mapping:
            raise socket_mod.gaierror(-2, f"Name or service not known: {host}")
        return [(2, 1, 6, "", (ip, 0)) for ip in mapping[host]]

    return _resolver


# --- The DoD block list ----------------------------------------------------

@pytest.mark.parametrize(
    "ip_literal",
    [
        "127.0.0.1",            # DoD
        "127.8.8.8",            # whole loopback /8, not just .1
        "169.254.169.254",      # DoD — cloud metadata endpoint
        "169.254.1.1",
        "0.0.0.0",
        "10.0.0.1",
        "172.16.0.1",
        "172.31.255.254",
        "192.168.1.1",
        "100.64.0.1",           # CGNAT
        "192.0.2.1",            # TEST-NET
        "::1",                  # IPv6 loopback
        "fe80::1",              # IPv6 link-local
        "fc00::1",              # IPv6 ULA
        "fd12:3456::1",
        "::",                   # IPv6 unspecified
        "::ffff:127.0.0.1",     # IPv4-mapped loopback
        "::ffff:10.0.0.1",      # IPv4-mapped private
        "::ffff:169.254.169.254",
        "224.0.0.1",            # multicast
    ],
)
def test_private_and_reserved_literals_are_blocked(ip_literal):
    with pytest.raises(SSRFBlockedError):
        resolve_public_addresses(ip_literal)


def test_localhost_hostname_is_blocked():  # DoD
    with mock.patch(
        "investigations.net.guard.socket.getaddrinfo",
        fake_getaddrinfo({"localhost": ["127.0.0.1", "::1"]}),
    ):
        with pytest.raises(SSRFBlockedError):
            resolve_public_addresses("localhost")


@pytest.mark.parametrize("ip_literal", [PUBLIC_V4, PUBLIC_V6, "8.8.8.8"])
def test_public_literals_are_allowed(ip_literal):
    assert resolve_public_addresses(ip_literal) == [ip_literal]


def test_hostname_resolving_to_private_ip_is_blocked():
    with mock.patch(
        "investigations.net.guard.socket.getaddrinfo",
        fake_getaddrinfo({"internal.corp": ["10.20.30.40"]}),
    ):
        with pytest.raises(SSRFBlockedError):
            resolve_public_addresses("internal.corp")


def test_mixed_public_and_private_answer_is_blocked():
    """One private address among public ones fails the host — a mixed answer
    is what rebinding / split-horizon abuse looks like."""
    with mock.patch(
        "investigations.net.guard.socket.getaddrinfo",
        fake_getaddrinfo({"evil.example": [PUBLIC_V4, "192.168.0.10"]}),
    ):
        with pytest.raises(SSRFBlockedError):
            resolve_public_addresses("evil.example")


def test_hostname_resolving_public_is_allowed():
    with mock.patch(
        "investigations.net.guard.socket.getaddrinfo",
        fake_getaddrinfo({"merchant.example": [PUBLIC_V4]}),
    ):
        assert resolve_public_addresses("merchant.example") == [PUBLIC_V4]


def test_unresolvable_host_is_dns_error_not_ssrf_block():
    """'Could not check' must stay distinguishable from 'policy rejection'."""
    with mock.patch("investigations.net.guard.socket.getaddrinfo", fake_getaddrinfo({})):
        with pytest.raises(DNSResolutionError):
            resolve_public_addresses("no-such-host.invalid")


# --- assert_public_target: the per-fetch entry point -----------------------

@pytest.mark.parametrize(
    "url",
    [
        "file:///etc/passwd",
        "gopher://10.0.0.1:70/x",
        "ftp://example.com/file",
        "javascript:alert(1)",
    ],
)
def test_disallowed_schemes_blocked_at_fetch_time(url):
    """Redirect targets bypass normalize_url, so the guard itself must also
    reject schemes — a Location: file:///... header must die here."""
    with pytest.raises(SSRFBlockedError):
        assert_public_target(url)


def test_verdict_carries_hostname_and_addresses():
    with mock.patch(
        "investigations.net.guard.socket.getaddrinfo",
        fake_getaddrinfo({"merchant.example": [PUBLIC_V4]}),
    ):
        verdict = assert_public_target("https://merchant.example/shop")
        assert verdict.hostname == "merchant.example"
        assert verdict.addresses == [PUBLIC_V4]


# --- normalize_url ---------------------------------------------------------

def test_bare_domain_gets_https():
    assert normalize_url("example.com") == "https://example.com/"


def test_scheme_and_host_are_lowercased_fragment_dropped():
    assert (
        normalize_url("HTTPS://ShOp.ExAmPlE.com/Path?a=1#frag")
        == "https://shop.example.com/Path?a=1"
    )


def test_tracking_params_stripped_real_params_kept():
    assert (
        normalize_url("https://example.com/p?utm_source=x&id=7&fbclid=abc&gclid=1")
        == "https://example.com/p?id=7"
    )


def test_port_preserved():
    assert normalize_url("example.com:8443/shop") == "https://example.com:8443/shop"


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "   ",
        "file:///etc/passwd",
        "gopher://example.com",
        "ftp://example.com",
        "https://user:pass@example.com/",
        "https://",
        "https://example.com:99999/",
    ],
)
def test_invalid_inputs_rejected(bad):
    with pytest.raises(URLValidationError):
        normalize_url(bad)
