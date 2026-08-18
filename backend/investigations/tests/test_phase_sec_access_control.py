"""
Security remediation — investigation retrieval access control.

Model: investigations are a SHARED compliance-team resource (the domain cache and
in-flight dedup hand one officer another officer's investigation by design, and the
list is not officer-scoped). So ANY verified officer may read ANY investigation —
but an UNAUTHENTICATED caller may read NONE.

The finding: `InvestigationDetailView.get` and `InvestigationListView.get` had no
auth gate, so an unauthenticated request could retrieve them (UUID unguessability
is not an authorization mechanism). These tests pin the fix WITHOUT introducing
per-officer ownership (which would break the intended shared model).

Auth is checked BEFORE the DB lookup, so a missing session returns 401 whether or
not the id exists — no existence oracle.
"""

import uuid

import pytest
from django.test import Client

from gateway.testing import mint_handoff_token
from investigations.models import Investigation

pytestmark = pytest.mark.django_db


def _authed_client(officer_id="off-owner"):
    """A fresh client carrying a real verified handoff session for `officer_id`."""
    c = Client()
    resp = c.get(f"/start?token={mint_handoff_token(officer_id=officer_id)}")
    assert resp.status_code == 302
    return c


def _make_investigation(officer_id="off-owner", domain="owned.example"):
    return Investigation.objects.create(
        officer_id=officer_id, input_url=f"https://{domain}/",
        normalized_url=f"https://{domain}/", domain=domain,
        status=Investigation.Status.DONE)


# --- detail: shared read for any verified officer ---------------------------

def test_owner_officer_can_retrieve_own_investigation():
    inv = _make_investigation(officer_id="off-A")
    resp = _authed_client("off-A").get(f"/api/v1/investigate/{inv.id}/")
    assert resp.status_code == 200
    assert resp.json()["id"] == str(inv.id)


def test_other_authenticated_officer_can_also_retrieve_it_shared_model():
    """Shared compliance visibility is intentional and must be PRESERVED — a
    different verified officer reads the same investigation successfully."""
    inv = _make_investigation(officer_id="off-A")
    resp = _authed_client("off-B").get(f"/api/v1/investigate/{inv.id}/")
    assert resp.status_code == 200
    assert resp.json()["id"] == str(inv.id)


# --- detail: unauthenticated is refused -------------------------------------

@pytest.mark.no_auth
def test_unauthenticated_detail_is_401():
    inv = _make_investigation()
    resp = Client().get(f"/api/v1/investigate/{inv.id}/")
    assert resp.status_code == 401
    assert resp.json()["error"]["code"] == "authentication_required"


@pytest.mark.no_auth
def test_unauthenticated_detail_for_unknown_uuid_is_also_401_no_existence_leak():
    """Auth is enforced BEFORE the lookup: a real id and a random (nonexistent) id
    return the SAME 401, so the endpoint is not an existence oracle."""
    real = _make_investigation()
    unknown = uuid.uuid4()
    r_real = Client().get(f"/api/v1/investigate/{real.id}/")
    r_unknown = Client().get(f"/api/v1/investigate/{unknown}/")
    assert r_real.status_code == r_unknown.status_code == 401
    assert r_real.json() == r_unknown.json()   # byte-identical: no 404-vs-401 leak


# --- list: same gate --------------------------------------------------------

def test_authenticated_officer_can_list():
    _make_investigation(officer_id="off-A", domain="a.example")
    resp = _authed_client("off-A").get("/api/v1/investigations/")
    assert resp.status_code == 200
    assert "results" in resp.json()


def test_list_is_not_officer_scoped_shared_model_preserved():
    """The list stays shared — an officer sees investigations created by others."""
    _make_investigation(officer_id="off-A", domain="a.example")
    _make_investigation(officer_id="off-B", domain="b.example")
    body = _authed_client("off-C").get("/api/v1/investigations/").json()
    domains = {r["domain"] for r in body["results"]}
    assert {"a.example", "b.example"} <= domains


@pytest.mark.no_auth
def test_unauthenticated_list_is_401():
    _make_investigation()
    resp = Client().get("/api/v1/investigations/")
    assert resp.status_code == 401
    assert resp.json()["error"]["code"] == "authentication_required"
