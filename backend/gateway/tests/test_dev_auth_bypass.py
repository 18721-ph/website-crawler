"""
Dev-only session bypass — hard-gated by DEBUG, isolated from production.

The bypass lets local testing skip the officer session gate WITHOUT racing the
120s token window. The guarantee is threefold:
  * it defaults OFF (opt-in, never ambient);
  * it CANNOT run with DEBUG=False — the app fails to boot (gateway.E001);
  * it touches ONLY the session/identity check — /start verification and the
    Origin lockdown are unaffected.
"""

import logging
from contextlib import contextmanager

import pytest

from gateway.checks import dev_auth_bypass_check

pytestmark = pytest.mark.django_db

CRAWLER = "http://localhost:8000"


@contextmanager
def capture(caplog, name):
    logger = logging.getLogger(name)
    logger.addHandler(caplog.handler)
    prev = logger.level
    logger.setLevel(logging.WARNING)
    try:
        yield
    finally:
        logger.removeHandler(caplog.handler)
        logger.setLevel(prev)


# --- gateway.E001: the boot-time enforcement --------------------------------

def test_e001_fires_when_bypass_enabled_and_debug_false(settings):
    settings.DEBUG = False
    settings.DEV_AUTH_BYPASS_ENABLED = True
    errors = dev_auth_bypass_check(None)
    assert [e.id for e in errors] == ["gateway.E001"]


def test_e001_silent_when_bypass_and_debug_both_true(settings):
    settings.DEBUG = True
    settings.DEV_AUTH_BYPASS_ENABLED = True
    assert dev_auth_bypass_check(None) == []


def test_e001_silent_when_bypass_disabled(settings):
    settings.DEBUG = False
    settings.DEV_AUTH_BYPASS_ENABLED = False
    assert dev_auth_bypass_check(None) == []


# --- the bypass grants access with the placeholder identity -----------------

@pytest.mark.no_auth
def test_bypass_grants_api_access_with_placeholder_officer(client, settings):
    settings.DEBUG = True
    settings.DEV_AUTH_BYPASS_ENABLED = True
    resp = client.post("/api/v1/investigate/", {"url": "merchant.example"},
                       content_type="application/json", HTTP_ORIGIN=CRAWLER)
    assert resp.status_code == 202
    from investigations.models import Investigation
    inv = Investigation.objects.get(id=resp.json()["investigation_id"])
    assert inv.officer_id == "dev-officer-unauthenticated"   # placeholder shape


@pytest.mark.no_auth
def test_bypass_lets_the_spa_page_load_without_a_token(client, settings):
    settings.DEBUG = True
    settings.DEV_AUTH_BYPASS_ENABLED = True
    resp = client.get("/")
    assert resp.status_code == 200      # served, not bounced to handoff-required


@pytest.mark.no_auth
def test_bypass_logs_loudly_every_activation(client, settings, caplog):
    settings.DEBUG = True
    settings.DEV_AUTH_BYPASS_ENABLED = True
    with capture(caplog, "security.dev_bypass"):
        client.post("/api/v1/investigate/", {"url": "merchant.example"},
                    content_type="application/json", HTTP_ORIGIN=CRAWLER)
    events = [r for r in caplog.records if r.name == "security.dev_bypass"]
    assert len(events) >= 1
    assert events[0].getMessage() == "dev_auth_bypass"
    assert events[0].levelname == "WARNING"


# --- disabled ⇒ behaviour identical to today --------------------------------

@pytest.mark.no_auth
def test_bypass_off_still_401_regardless_of_debug(client, settings):
    settings.DEV_AUTH_BYPASS_ENABLED = False   # the default
    for debug in (True, False):
        settings.DEBUG = debug
        resp = client.post("/api/v1/investigate/", {"url": "x.example"},
                           content_type="application/json")
        assert resp.status_code == 401         # unchanged from pre-bypass behaviour


# --- the bypass does NOT weaken the Origin lockdown -------------------------

@pytest.mark.no_auth
def test_origin_check_still_enforced_even_with_bypass_on(client, settings):
    settings.DEBUG = True
    settings.DEV_AUTH_BYPASS_ENABLED = True
    resp = client.post("/api/v1/investigate/", {"url": "x.example"},
                       content_type="application/json",
                       HTTP_ORIGIN="https://evil.attacker.example")
    assert resp.status_code == 403             # Origin rejected BEFORE identity
    assert resp.json()["error"]["code"] == "origin_rejected"
