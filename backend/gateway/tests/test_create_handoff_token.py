"""
Tests for the dev-only handoff-token minting command. The command must:
  * refuse to run in production (DEBUG off, flag unset);
  * produce a token the REAL gateway.auth verification accepts;
  * have no HTTP surface (command-line only).
It must NOT alter the verification logic — the existing rejection tests in
test_handoff_and_lockdown.py must still pass unchanged.
"""

import pathlib
import re
from io import StringIO

import pytest
from django.core.management import call_command
from django.core.management.base import CommandError

pytestmark = pytest.mark.django_db


def _mint(**overrides) -> str:
    """Run the command and return the token it printed."""
    out = StringIO()
    args = {"officer_id": "off-99", "officer_email": "o@portal.test",
            "merchant_id": "m-99", "merchant_url": "shop.example", **overrides}
    call_command("create_handoff_token", stdout=out, **args)
    text = out.getvalue()
    m = re.search(r"Raw token:\s*\n(\S+)", text)
    assert m, f"no token in output:\n{text}"
    return m.group(1)


# --- production refusal ------------------------------------------------------

@pytest.mark.no_auth
def test_refuses_to_run_when_debug_false_and_flag_unset(settings):
    settings.DEBUG = False
    settings.ALLOW_DEV_TOKEN_MINTING = False
    with pytest.raises(CommandError, match="refuses to run"):
        call_command("create_handoff_token", officer_id="x", officer_email="x@y.z",
                     merchant_id="m")


def test_runs_when_debug_true(settings):
    settings.DEBUG = True
    token = _mint()
    assert token.count(".") == 2  # a JWT


def test_runs_in_staging_when_flag_set_even_with_debug_off(settings):
    settings.DEBUG = False
    settings.ALLOW_DEV_TOKEN_MINTING = True
    assert _mint().count(".") == 2


# --- printed URL: dev-proxy-correct under DEBUG, unchanged otherwise ---------

def test_printed_url_uses_vite_origin_under_debug(settings):
    settings.DEBUG = True
    settings.VITE_DEV_ORIGIN = "http://localhost:5173"
    out = StringIO()
    call_command("create_handoff_token", stdout=out, officer_id="o",
                 officer_email="o@x.z", merchant_id="m")
    assert "http://localhost:5173/start?token=" in out.getvalue()


def test_printed_url_uses_crawler_origin_outside_debug(settings):
    settings.DEBUG = False
    settings.ALLOW_DEV_TOKEN_MINTING = True
    settings.CRAWLER_ORIGIN = "https://crawler.internalportal.com"
    out = StringIO()
    call_command("create_handoff_token", stdout=out, officer_id="o",
                 officer_email="o@x.z", merchant_id="m")
    text = out.getvalue()
    assert "https://crawler.internalportal.com/start?token=" in text
    assert "localhost:5173" not in text          # dev origin never leaks to prod


# --- the minted token is accepted by the REAL verification path --------------

# These two exercise the REAL verify_handoff_token logic (acceptance + single-use
# jti replay). They pin the jti store to an in-memory cache so they assert the
# AUTH logic deterministically rather than redis connectivity — the real
# redis-backed path is proven separately by the live handoff smoke test.
_LOCMEM = {"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache",
                       "LOCATION": "handoff-jti-test"}}


@pytest.mark.no_auth
def test_minted_token_is_accepted_by_real_gateway_auth(client, settings):
    settings.DEBUG = True
    settings.CACHES = _LOCMEM
    token = _mint(officer_id="off-live", merchant_id="m-live", merchant_url="pre.example")
    # Hit the real /start (real gateway.auth.verify_handoff_token) — no test shortcut.
    resp = client.get(f"/start?token={token}")
    assert resp.status_code == 302
    assert resp.url == "/"
    assert client.session["officer_id"] == "off-live"       # claims flowed through
    assert client.session["merchant_id"] == "m-live"
    assert client.session["merchant_url"] == "pre.example"   # pre-fills the form


@pytest.mark.no_auth
def test_minted_token_is_single_use(client, settings):
    settings.DEBUG = True
    settings.CACHES = _LOCMEM
    token = _mint()
    assert client.get(f"/start?token={token}").status_code == 302   # first use ok
    from django.test import Client
    assert Client().get(f"/start?token={token}").status_code == 401  # replay rejected


# --- no HTTP surface ---------------------------------------------------------

def test_no_url_or_view_references_the_command():
    """command-line only: nothing in any urls.py/views.py wires it up."""
    backend = pathlib.Path(__file__).resolve().parents[2]
    offenders = []
    for name in ("urls.py", "views.py"):
        for p in backend.rglob(name):
            if "venv" in p.parts:
                continue
            if "create_handoff_token" in p.read_text(encoding="utf-8", errors="ignore"):
                offenders.append(str(p))
    assert offenders == [], f"token minting is referenced by HTTP routing: {offenders}"
