"""
Phase 1 Definition of Done: POST /api/v1/investigate/ creates a DB record and
queues a Celery task that flips status to done. Nothing else.

Celery runs eager in tests (see conftest) so the full pending → running → done
transition happens inline.
"""

import pytest
from django.test import Client

from investigations.models import Investigation

pytestmark = pytest.mark.django_db


def test_post_creates_record_and_task_flips_to_done(client: Client):
    resp = client.post(
        "/api/v1/investigate/",
        {"url": "example.com", "merchant_id": "m-123"},
        content_type="application/json",
    )
    assert resp.status_code == 202
    body = resp.json()
    assert body["cache_hit"] is False

    inv = Investigation.objects.get(id=body["investigation_id"])
    # Task ran eagerly, so the walking skeleton already completed.
    assert inv.status == Investigation.Status.DONE
    assert inv.started_at is not None
    assert inv.finished_at is not None
    assert inv.input_url == "example.com"
    assert inv.merchant_id == "m-123"
    assert inv.source == Investigation.Source.PORTAL
    assert inv.officer_id  # never empty — schema requires attribution


def test_post_without_url_is_rejected_with_contract_error_shape(client: Client):
    resp = client.post("/api/v1/investigate/", {}, content_type="application/json")
    assert resp.status_code == 400
    assert resp.json()["error"]["code"] == "invalid_request"
    assert Investigation.objects.count() == 0


def test_get_returns_full_schema_shaped_record(client: Client):
    resp = client.post(
        "/api/v1/investigate/", {"url": "example.com"}, content_type="application/json"
    )
    inv_id = resp.json()["investigation_id"]

    detail = client.get(f"/api/v1/investigate/{inv_id}/")
    assert detail.status_code == 200
    data = detail.json()
    assert data["status"] == "done"
    assert data["schema_version"] == "1.5"
    # Phase 3-6 modules are populated (stubbed in tests).
    for module in ("whois", "dns", "ssl", "subdomains", "crawl", "tech_stack"):
        assert data[module]["status"] == "found"
    # Phase 7 — risk engine ran for real against the seeded ruleset.
    assert data["risk"]["ruleset_version"] == 1
    assert "recommendation" in data["risk"]
    assert isinstance(data["risk"]["score"], int)
    # Phase 2 fields ARE populated now.
    assert data["normalized_url"] == "https://example.com/"
    assert data["final_url"]
    assert data["redirect_chain"]
    assert data["resolved_ips"]["addresses"]
    assert data["robots_txt"]["status"]
    assert data["ssrf_blocked"] is False


@pytest.mark.no_auth
def test_post_without_officer_session_is_401(client: Client):
    """No verified handoff session ⇒ the API refuses, and creates nothing.
    There is no placeholder or DEBUG bypass (Phase 9)."""
    resp = client.post(
        "/api/v1/investigate/", {"url": "example.com"}, content_type="application/json"
    )
    assert resp.status_code == 401
    assert resp.json()["error"]["code"] == "authentication_required"
    assert Investigation.objects.count() == 0


def test_get_unknown_id_is_404(client: Client):
    resp = client.get("/api/v1/investigate/00000000-0000-0000-0000-000000000000/")
    assert resp.status_code == 404
    assert resp.json()["error"]["code"] == "not_found"


def test_healthz_reports_component_status(client: Client):
    resp = client.get("/healthz")
    data = resp.json()
    # core liveness keys are always present; additive fields (e.g. crawler_version)
    # are allowed by api-contract §4 and must not break the shape contract.
    assert {"db", "redis", "celery"} <= set(data.keys())
    assert data["db"] == "ok"
    # v1.6 stale-worker safeguard: the API's crawler code-version is surfaced here
    assert data["crawler_version"].startswith("1.6")
    # Redis may or may not be running locally; the endpoint must degrade, not crash.
    assert resp.status_code in (200, 503)
