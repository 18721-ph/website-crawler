"""
Security remediation — gateway.E002 production guard for CRAWLER_ORIGINS.

A production deployment (DEBUG=False) must not silently inherit the localhost
CRAWLER_ORIGINS development default (or run with it empty). Development (DEBUG=True)
is deliberately untouched, so the local workflow with localhost origins keeps
working. This mirrors the gateway.E001 boot-time enforcement.
"""

import pytest

from gateway.checks import crawler_origins_production_check

# --- development: never blocked --------------------------------------------

def test_debug_true_with_localhost_default_is_valid(settings):
    settings.DEBUG = True
    settings.CRAWLER_ORIGINS = ["http://localhost:8000"]
    assert crawler_origins_production_check(None) == []


def test_debug_true_with_empty_is_valid(settings):
    settings.DEBUG = True
    settings.CRAWLER_ORIGINS = []
    assert crawler_origins_production_check(None) == []


# --- production: legitimate origin passes -----------------------------------

def test_debug_false_with_real_origin_passes(settings):
    settings.DEBUG = False
    settings.CRAWLER_ORIGINS = ["https://crawler.internalportal.com"]
    assert crawler_origins_production_check(None) == []


def test_debug_false_with_multiple_real_origins_passes(settings):
    settings.DEBUG = False
    settings.CRAWLER_ORIGINS = ["https://crawler.internalportal.com",
                                "https://crawler-alt.internalportal.com"]
    assert crawler_origins_production_check(None) == []


# --- production: localhost / empty fails clearly ----------------------------

@pytest.mark.parametrize("origins", [
    ["http://localhost:8000"],
    ["http://127.0.0.1:8080"],
    ["http://0.0.0.0:8000"],
    ["http://[::1]:8000"],
    # a real origin mixed WITH a localhost one still fails — the localhost entry
    # is the misconfiguration regardless of what else is present.
    ["https://crawler.internalportal.com", "http://localhost:8000"],
])
def test_debug_false_with_localhost_origin_fails(settings, origins):
    settings.DEBUG = False
    settings.CRAWLER_ORIGINS = origins
    errors = crawler_origins_production_check(None)
    assert [e.id for e in errors] == ["gateway.E002"]
    # the message names the offending variable so the deployer knows what to fix
    assert "CRAWLER_ORIGINS" in errors[0].msg


def test_debug_false_with_empty_origins_fails(settings):
    settings.DEBUG = False
    settings.CRAWLER_ORIGINS = []
    errors = crawler_origins_production_check(None)
    assert [e.id for e in errors] == ["gateway.E002"]
    assert "empty" in errors[0].msg
