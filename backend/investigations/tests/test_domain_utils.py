"""
Shared registrable-domain helper — the single source of truth used by WHOIS,
subdomain discovery, and (Phase 5) the crawler. PSL-based, offline.
"""

import pytest

from investigations.domain_utils import is_subdomain_of, registrable_domain


@pytest.mark.parametrize(
    ("hostname", "expected"),
    [
        ("example.com", "example.com"),
        ("www.example.com", "example.com"),
        ("shop.example.com", "example.com"),
        ("a.b.c.example.com", "example.com"),
        ("EXAMPLE.COM", "example.com"),          # case-folded
        ("example.com.", "example.com"),         # trailing dot stripped
        # multi-label TLDs — the cases the old heuristics got wrong
        ("example.co.uk", "example.co.uk"),
        ("shop.example.co.uk", "example.co.uk"),
        ("www.shop.example.co.uk", "example.co.uk"),
    ],
)
def test_registrable_domain(hostname, expected):
    assert registrable_domain(hostname) == expected


@pytest.mark.parametrize(
    "hostname",
    ["merchant.example", "127.0.0.1", "localhost", "some-internal-host"],
)
def test_unknown_suffix_falls_back_to_cleaned_host_never_empty(hostname):
    # No recognized public suffix: return the cleaned host, never "".
    result = registrable_domain(hostname)
    assert result == hostname.lower()
    assert result != ""


def test_empty_input_returns_empty_not_crash():
    assert registrable_domain("") == ""
    assert registrable_domain("   ") == ""


@pytest.mark.parametrize(
    ("name", "base", "expected"),
    [
        ("example.com", "example.com", True),        # apex itself
        ("shop.example.com", "example.com", True),
        ("a.b.example.com", "example.com", True),
        ("notexample.com", "example.com", False),    # suffix-substring trap
        ("example.com.evil.com", "example.com", False),
        ("shop.example.co.uk", "example.co.uk", True),
    ],
)
def test_is_subdomain_of(name, base, expected):
    assert is_subdomain_of(name, base) is expected
