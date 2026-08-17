"""
Phase 9 — JWT handoff verification + origin lockdown (Part C).

The security bar: the handoff is the ONLY way to a session (no bypass), every
documented check (sig/iss/aud/exp/jti) is enforced, failures never leak which
check failed, and state-changing API calls with a mismatched Origin are rejected.
"""

import time
import uuid

import jwt
import pytest
from django.conf import settings

from gateway.testing import mint_handoff_token

pytestmark = pytest.mark.django_db

PORTAL = "https://portal.internalportal.com"


def start(client, token):
    return client.get(f"/start?token={token}")


# --- handoff success --------------------------------------------------------

def test_valid_token_establishes_session_and_redirects(client):
    resp = start(client, mint_handoff_token(officer_id="off-1", merchant_id="m-9"))
    assert resp.status_code == 302
    assert resp.url == "/"
    assert client.session["officer_id"] == "off-1"
    assert client.session["merchant_id"] == "m-9"


def test_session_enables_api_and_stamps_officer(client):
    start(client, mint_handoff_token(officer_id="off-42"))
    resp = client.post("/api/v1/investigate/", {"url": "merchant.example"},
                       content_type="application/json")
    assert resp.status_code == 202
    from investigations.models import Investigation
    inv = Investigation.objects.get(id=resp.json()["investigation_id"])
    assert inv.officer_id == "off-42"          # identity from the token, not a placeholder


# --- handoff rejection (each documented check) — all generic 401 ------------

@pytest.mark.no_auth
@pytest.mark.parametrize("mutate", [
    pytest.param(lambda t: t[:-4] + "aaaa", id="tampered_signature"),
    pytest.param(lambda t: mint_handoff_token(ttl=-200), id="expired"),  # beyond 30s leeway
    pytest.param(lambda t: mint_handoff_token(iss="evil-portal"), id="wrong_issuer"),
    pytest.param(lambda t: mint_handoff_token(aud="some-other-service"), id="wrong_audience"),
    pytest.param(lambda t: mint_handoff_token(secret="attacker-secret-not-the-shared-one"),
                 id="wrong_secret"),
    pytest.param(lambda t: "", id="missing_token"),
    pytest.param(lambda t: "not.a.jwt", id="malformed"),
])
def test_bad_tokens_are_rejected_without_session(client, mutate):
    resp = start(client, mutate(mint_handoff_token()))
    assert resp.status_code == 401
    assert "officer_id" not in client.session       # NO session created
    # generic page — never names the failing check
    assert b"expired or invalid" in resp.content
    assert b"signature" not in resp.content and b"audience" not in resp.content


@pytest.mark.no_auth
def test_missing_required_claim_is_rejected(client):
    now = int(time.time())
    # a well-signed token that omits merchant_id
    token = jwt.encode(
        {"iss": settings.JWT_HANDOFF_ISSUER, "aud": settings.JWT_HANDOFF_AUDIENCE,
         "iat": now, "exp": now + 120, "jti": str(uuid.uuid4()), "officer_id": "x"},
        settings.JWT_HANDOFF_SECRET, algorithm="HS256")
    resp = start(client, token)
    assert resp.status_code == 401
    assert "officer_id" not in client.session


@pytest.mark.no_auth
def test_token_is_single_use_replay_rejected(client):
    token = mint_handoff_token()
    first = start(client, token)
    assert first.status_code == 302
    # a fresh client presenting the SAME token must be refused (jti replay)
    from django.test import Client
    replayed = start(Client(), token)
    assert replayed.status_code == 401
    assert "officer_id" not in replayed.client.session


@pytest.mark.no_auth
def test_handoff_fails_closed_when_jti_store_unavailable(client):
    """H4: if the jti replay store is unreachable, the handoff must FAIL CLOSED —
    a clean 401 and NO session — never a 500, and never let the officer in."""
    from unittest import mock
    with mock.patch("gateway.auth.cache.add",
                    side_effect=ConnectionError("replay store down")):
        resp = start(client, mint_handoff_token())
    assert resp.status_code == 401              # clean rejection, not a 500
    assert "officer_id" not in client.session   # no session established


# --- no bypass: API and pages require a session -----------------------------

@pytest.mark.no_auth
def test_api_refuses_without_session(client):
    resp = client.post("/api/v1/investigate/", {"url": "x.example"},
                       content_type="application/json")
    assert resp.status_code == 401


@pytest.mark.no_auth
def test_pages_redirect_to_handoff_required_without_session(client):
    for path in ("/", "/history"):
        resp = client.get(path)
        assert resp.status_code == 302
        assert resp.url.endswith("/handoff-required")


@pytest.mark.no_auth
def test_no_dev_quickstart_route_exists(client):
    # There must be no route that mints a session without a token.
    for path in ("/dev-login", "/quickstart", "/login", "/dev"):
        assert client.get(path).status_code in (404, 301, 302)
        assert "officer_id" not in client.session


# --- origin lockdown --------------------------------------------------------

@pytest.mark.no_auth
def test_api_post_with_foreign_origin_is_rejected(client):
    start(client, mint_handoff_token())   # authenticated…
    resp = client.post("/api/v1/investigate/", {"url": "x.example"},
                       content_type="application/json",
                       HTTP_ORIGIN="https://evil.attacker.example")
    assert resp.status_code == 403        # …but the Origin is foreign
    assert resp.json()["error"]["code"] == "origin_rejected"


def test_api_post_with_portal_origin_is_allowed(client, settings):
    # authenticated by the autouse handoff fixture
    resp = client.post("/api/v1/investigate/", {"url": "ok.example"},
                       content_type="application/json",
                       HTTP_ORIGIN=settings.PORTAL_ORIGIN)
    assert resp.status_code == 202


def test_api_post_with_own_origin_is_allowed(client, settings):
    resp = client.post("/api/v1/investigate/", {"url": "ok2.example"},
                       content_type="application/json",
                       HTTP_ORIGIN=settings.CRAWLER_ORIGIN)
    assert resp.status_code == 202


def test_cors_allowlist_is_exactly_the_portal_origin(settings):
    assert settings.CORS_ALLOWED_ORIGINS == [settings.PORTAL_ORIGIN]
    assert "*" not in settings.CORS_ALLOWED_ORIGINS


def test_csrf_trusted_is_crawler_own_origin_not_portal(settings):
    assert settings.CRAWLER_ORIGIN in settings.CSRF_TRUSTED_ORIGINS
    assert settings.PORTAL_ORIGIN not in settings.CSRF_TRUSTED_ORIGINS
