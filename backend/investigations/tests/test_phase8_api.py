"""
Phase 8 — REST API, 24h cache, append-only audit log.

DoD: create → poll → fetch green; audit entries immutable. Special care on the
two flagged items: the cache-hit path (fix-5 — original id, no duplicate record,
report_viewed audit) and DATABASE-level append-only enforcement (a trigger, not
ORM discipline).
"""

from datetime import timedelta

import pytest
from django.db import Error as DBError
from django.db import transaction
from django.utils import timezone

from investigations.models import AuditLog, Investigation

pytestmark = pytest.mark.django_db


def post(client, url, **extra):
    return client.post("/api/v1/investigate/", {"url": url, **extra},
                       content_type="application/json")


# --- create → poll → fetch --------------------------------------------------

def test_full_create_poll_fetch_flow(client):
    resp = post(client, "acme-merchant.example")
    assert resp.status_code == 202
    body = resp.json()
    assert body["cache_hit"] is False
    inv_id = body["investigation_id"]

    detail = client.get(f"/api/v1/investigate/{inv_id}/")
    assert detail.status_code == 200
    data = detail.json()
    assert data["status"] == "done"           # eager celery completed it
    assert data["domain"] == "acme-merchant.example"
    assert data["risk"]["ruleset_version"] == 1


# --- cache (fix-5) ----------------------------------------------------------

def test_cache_hit_returns_original_id_no_duplicate_record(client):
    first = post(client, "cached.example").json()
    assert first["cache_hit"] is False
    count_after_first = Investigation.objects.count()

    second = post(client, "https://cached.example/other-path")  # same registrable domain
    assert second.status_code == 200
    body = second.json()
    assert body["cache_hit"] is True
    assert body["investigation_id"] == first["investigation_id"]   # ORIGINAL id
    # NO new record created (fix-5)
    assert Investigation.objects.count() == count_after_first


def test_cache_hit_fires_report_viewed_audit(client):
    first = post(client, "audited-cache.example").json()
    inv_id = first["investigation_id"]
    post(client, "audited-cache.example")   # cache hit

    events = AuditLog.objects.filter(investigation_id=inv_id,
                                     action=AuditLog.Action.REPORT_VIEWED)
    assert events.count() == 1
    assert events.first().detail == {"cache_hit": True}


def test_force_bypasses_cache_and_creates_new_record(client):
    first = post(client, "forced.example").json()
    count_after_first = Investigation.objects.count()

    second = post(client, "forced.example", force=True)
    assert second.status_code == 202
    assert second.json()["cache_hit"] is False
    assert second.json()["investigation_id"] != first["investigation_id"]
    assert Investigation.objects.count() == count_after_first + 1


def test_stale_investigation_is_not_a_cache_hit(client):
    first = post(client, "stale.example").json()
    # age the finished_at past the 24h window
    Investigation.objects.filter(id=first["investigation_id"]).update(
        finished_at=timezone.now() - timedelta(hours=25))

    second = post(client, "stale.example")
    assert second.status_code == 202                       # fresh investigation
    assert second.json()["investigation_id"] != first["investigation_id"]


def test_different_domain_is_not_a_cache_hit(client):
    post(client, "one.example")
    resp = post(client, "two.example")
    assert resp.status_code == 202
    assert resp.json()["cache_hit"] is False


# --- concurrent-submission dedup (Phase 10 load-test finding) ----------------

def test_inflight_investigation_is_deduped_not_duplicated(client):
    """A submission for a domain already being investigated returns the in-flight
    id — no duplicate record, no duplicate crawl of the target site."""
    inflight = Investigation.objects.create(
        officer_id="off-x", input_url="acme.example",
        normalized_url="https://acme.example/", domain="acme.example",
        status=Investigation.Status.RUNNING)
    before = Investigation.objects.filter(domain="acme.example").count()

    resp = post(client, "acme.example")
    assert resp.status_code == 200
    body = resp.json()
    assert body["deduplicated"] is True
    assert body["investigation_id"] == str(inflight.id)
    assert body["cache_hit"] is False
    # no new row created
    assert Investigation.objects.filter(domain="acme.example").count() == before


def test_inflight_dedup_applies_even_with_force(client):
    """force bypasses the DONE cache, not concurrent de-duplication."""
    inflight = Investigation.objects.create(
        officer_id="off-x", input_url="busy.example",
        normalized_url="https://busy.example/", domain="busy.example",
        status=Investigation.Status.PENDING)
    resp = post(client, "busy.example", force=True)
    assert resp.status_code == 200
    assert resp.json()["deduplicated"] is True
    assert resp.json()["investigation_id"] == str(inflight.id)


def test_db_constraint_blocks_two_active_investigations_per_domain(client):
    """The DB-level guarantee behind the dedup — the airtight close on the race
    even if two requests both pass the in-flight check simultaneously."""
    from django.db import IntegrityError

    Investigation.objects.create(
        officer_id="o", input_url="x.example", normalized_url="https://x.example/",
        domain="x.example", status=Investigation.Status.RUNNING)
    with pytest.raises(IntegrityError), transaction.atomic():
        Investigation.objects.create(
            officer_id="o", input_url="x.example", normalized_url="https://x.example/",
            domain="x.example", status=Investigation.Status.PENDING)


def test_two_done_investigations_per_domain_are_allowed(client):
    """The constraint only bounds ACTIVE investigations — history accumulates."""
    for _ in range(2):
        Investigation.objects.create(
            officer_id="o", input_url="d.example", normalized_url="https://d.example/",
            domain="d.example", status=Investigation.Status.DONE)
    assert Investigation.objects.filter(domain="d.example").count() == 2


# --- audit log: content + DATABASE-level immutability -----------------------

def test_investigation_lifecycle_is_audited(client):
    inv_id = post(client, "trail.example").json()["investigation_id"]
    actions = list(AuditLog.objects.filter(investigation_id=inv_id)
                   .values_list("action", flat=True))
    assert "created" in actions
    assert "started" in actions
    assert "completed" in actions


# --- H3: the audit trail is exposed on the detail response ------------------

def test_detail_response_exposes_audit_trail(client):
    """H3: the detail payload carries the FULL append-only trail, oldest-first,
    each event with action/officer/source/detail/timestamp — the frontend renders
    this real feed instead of deriving one from lifecycle timestamps."""
    inv_id = post(client, "audit-feed.example").json()["investigation_id"]
    data = client.get(f"/api/v1/investigate/{inv_id}/").json()

    assert "audit_events" in data
    events = data["audit_events"]
    assert [e["action"] for e in events][:1] == ["created"]      # oldest-first
    assert {"started", "completed"} <= {e["action"] for e in events}
    assert [e["id"] for e in events] == sorted(e["id"] for e in events)  # chronological

    created = events[0]
    assert set(created) == {"id", "action", "officer_id", "source", "detail", "created_at"}
    assert created["detail"]["domain"] == "audit-feed.example"
    assert created["officer_id"] and created["created_at"]


def test_decision_appears_in_the_audit_trail(client):
    """Recording a decision adds a decision_recorded event, visible both in the
    decision response and on a subsequent detail fetch."""
    inv_id = post(client, "decide-trail.example").json()["investigation_id"]
    rec = client.get(f"/api/v1/investigate/{inv_id}/").json()["risk"]["recommendation"]
    agreeing = {"approve": "approved", "review": "escalated", "reject": "rejected"}[rec]

    resp = client.post(f"/api/v1/investigate/{inv_id}/decision/",
                       {"decision": agreeing}, content_type="application/json")
    assert "decision_recorded" in {e["action"] for e in resp.json()["audit_events"]}

    data = client.get(f"/api/v1/investigate/{inv_id}/").json()
    assert "decision_recorded" in {e["action"] for e in data["audit_events"]}


def test_summary_list_does_not_carry_the_full_trail(client):
    """The list endpoint stays lean — the full per-event trail is a detail-only
    concern, never fanned out across a history page."""
    post(client, "lean-list.example")
    row = client.get("/api/v1/investigations/").json()["results"][0]
    assert "audit_events" not in row


def test_audit_log_rejects_update_at_db_level(client):
    inv_id = post(client, "immutable.example").json()["investigation_id"]
    event = AuditLog.objects.filter(investigation_id=inv_id).first()

    # A direct .update() bypasses the ORM's save() — the DB trigger must still
    # refuse it. This is the test that proves immutability isn't just discipline.
    with pytest.raises(DBError):
        with transaction.atomic():
            AuditLog.objects.filter(id=event.id).update(action="tampered")

    event.refresh_from_db()
    assert event.action != "tampered"


def test_audit_log_rejects_delete_at_db_level(client):
    inv_id = post(client, "no-delete.example").json()["investigation_id"]
    event = AuditLog.objects.filter(investigation_id=inv_id).first()
    before = AuditLog.objects.count()

    with pytest.raises(DBError):
        with transaction.atomic():
            AuditLog.objects.filter(id=event.id).delete()

    assert AuditLog.objects.count() == before   # nothing removed


# --- decision endpoint (deferred from Phase 7) ------------------------------

def test_decision_agreeing_records_without_note(client):
    inv_id = post(client, "decide.example").json()["investigation_id"]
    rec = client.get(f"/api/v1/investigate/{inv_id}/").json()["risk"]["recommendation"]
    agreeing = {"approve": "approved", "review": "escalated", "reject": "rejected"}[rec]

    resp = client.post(f"/api/v1/investigate/{inv_id}/decision/",
                       {"decision": agreeing}, content_type="application/json")
    assert resp.status_code == 200
    od = resp.json()["risk"]["officer_decision"]
    assert od["decision"] == agreeing
    assert od["overrides_recommendation"] is False


def test_decision_override_requires_note(client):
    inv_id = post(client, "override.example").json()["investigation_id"]
    rec = client.get(f"/api/v1/investigate/{inv_id}/").json()["risk"]["recommendation"]
    contradicting = "approved" if rec != "approve" else "rejected"

    no_note = client.post(f"/api/v1/investigate/{inv_id}/decision/",
                          {"decision": contradicting}, content_type="application/json")
    assert no_note.status_code == 422
    assert no_note.json()["error"]["code"] == "note_required"

    with_note = client.post(
        f"/api/v1/investigate/{inv_id}/decision/",
        {"decision": contradicting, "note": "Overriding: prior manual review cleared it."},
        content_type="application/json")
    assert with_note.status_code == 200
    od = with_note.json()["risk"]["officer_decision"]
    assert od["overrides_recommendation"] is True
    assert od["note"]


def test_decision_preserves_original_automated_score(client):
    inv_id = post(client, "immutable-score.example").json()["investigation_id"]
    before = client.get(f"/api/v1/investigate/{inv_id}/").json()["risk"]
    client.post(f"/api/v1/investigate/{inv_id}/decision/",
                {"decision": "rejected", "note": "manual override"},
                content_type="application/json")
    after = client.get(f"/api/v1/investigate/{inv_id}/").json()["risk"]
    assert after["score"] == before["score"]                 # automated score untouched
    assert after["recommendation"] == before["recommendation"]


def test_decision_is_audited(client):
    inv_id = post(client, "decision-audit.example").json()["investigation_id"]
    client.post(f"/api/v1/investigate/{inv_id}/decision/",
                {"decision": "escalated", "note": "needs a closer look"},
                content_type="application/json")
    assert AuditLog.objects.filter(investigation_id=inv_id,
                                   action=AuditLog.Action.DECISION_RECORDED).exists()


# --- list & ruleset ---------------------------------------------------------

def test_list_filters_by_domain(client):
    post(client, "listed.example")
    post(client, "other-listed.example")
    resp = client.get("/api/v1/investigations/?domain=listed.example")
    assert resp.status_code == 200
    body = resp.json()
    assert body["count"] == 1
    assert body["results"][0]["domain"] == "listed.example"
    assert "score" in body["results"][0]


def test_ruleset_endpoint_returns_active_version(client):
    resp = client.get("/api/v1/ruleset/")
    assert resp.status_code == 200
    assert resp.json()["version"] == 1
    assert resp.json()["rules"]
