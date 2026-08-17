"""
Phase 2 at the API boundary: the contract's amended order of operations.
400s never create a record; 422s always carry an investigation_id.
"""

from unittest import mock

import pytest
from django.test import Client

from investigations.models import Investigation
from investigations.net.guard import SSRFBlockedError

pytestmark = pytest.mark.django_db


def post(client, url):
    return client.post(
        "/api/v1/investigate/", {"url": url}, content_type="application/json"
    )


# --- 400: syntactic rejection, no record -----------------------------------

@pytest.mark.parametrize("bad", ["file:///etc/passwd", "gopher://x", "https://u:p@h/", ""])
def test_invalid_url_is_400_with_no_record(client: Client, bad):
    resp = post(client, bad)
    assert resp.status_code == 400
    assert resp.json()["error"]["code"] in ("invalid_url", "invalid_request")
    assert "investigation_id" not in resp.json()
    assert Investigation.objects.count() == 0


# --- 422: SSRF trip, record exists and is auditable ------------------------

@pytest.mark.parametrize(
    "target",
    ["localhost", "127.0.0.1", "http://127.0.0.1:8080/x",
     "169.254.169.254", "http://169.254.169.254/latest/meta-data/",
     "10.0.0.1", "192.168.1.1:9200", "[::1]"],
)
def test_internal_targets_are_422_with_failed_record(client: Client, target):
    resp = post(client, target)
    assert resp.status_code == 422, resp.json()
    body = resp.json()
    assert body["error"]["code"] == "ssrf_blocked"

    inv = Investigation.objects.get(id=body["investigation_id"])
    assert inv.status == Investigation.Status.FAILED
    assert inv.ssrf_blocked is True
    assert inv.failure_reason == "ssrf_blocked"
    assert inv.finished_at is not None


def test_unresolvable_host_is_422_distinct_from_ssrf(client: Client):
    import socket as socket_mod

    def nxdomain(host, *args, **kwargs):
        raise socket_mod.gaierror(-2, "NXDOMAIN")

    with mock.patch("investigations.net.guard.socket.getaddrinfo", nxdomain):
        resp = post(client, "definitely-not-real.example")
    assert resp.status_code == 422
    body = resp.json()
    assert body["error"]["code"] == "unresolvable_host"

    inv = Investigation.objects.get(id=body["investigation_id"])
    assert inv.status == Investigation.Status.FAILED
    assert inv.failure_reason == "dns_resolution_failed"
    assert inv.ssrf_blocked is False  # could-not-check ≠ policy block


# --- happy path now carries Phase 2 evidence -------------------------------

def test_success_populates_phase2_fields(client: Client):
    resp = post(client, "shop.example.com/store?utm_source=x&page=2")
    assert resp.status_code == 202
    inv = Investigation.objects.get(id=resp.json()["investigation_id"])

    assert inv.normalized_url == "https://shop.example.com/store?page=2"
    assert inv.status == Investigation.Status.DONE  # eager celery ran the task
    assert inv.final_url == inv.normalized_url
    assert inv.redirect_chain[0]["ssrf_verdict"] == "allowed"
    assert inv.resolved_ips["hostname"] == "shop.example.com"
    assert inv.resolved_ips["addresses"]
    assert inv.robots_txt["status"] in ("found", "not_found", "error")


def test_mid_chain_ssrf_trip_fails_record_with_chain(client: Client):
    """View pre-check passes (public host), then a redirect hop turns inward
    during the pipeline — the record must show blocked, with the chain."""
    trip = SSRFBlockedError(
        "Refusing non-public target 192.168.1.5", host="192.168.1.5",
        addresses=["192.168.1.5"],
        redirect_chain=[
            {"url": "https://innocent.example/", "http_status": 302,
             "ip": "93.184.216.34", "ssrf_verdict": "allowed"},
            {"url": "http://192.168.1.5/admin", "http_status": None,
             "ip": "192.168.1.5", "ssrf_verdict": "blocked"},
        ],
    )
    with mock.patch("investigations.tasks.safe_fetch", side_effect=trip):
        resp = post(client, "innocent.example")

    assert resp.status_code == 202  # pre-check passed; failure happened async
    inv = Investigation.objects.get(id=resp.json()["investigation_id"])
    assert inv.status == Investigation.Status.FAILED
    assert inv.ssrf_blocked is True
    assert inv.redirect_chain[-1]["ssrf_verdict"] == "blocked"
