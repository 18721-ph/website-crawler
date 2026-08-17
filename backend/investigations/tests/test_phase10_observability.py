"""
Phase 10 — structured logging + the SSRF-trip alert.

The SSRF guard trip is a potential abuse signal: it must emit a distinct,
alertable log event (logger `security.ssrf`) in addition to the audit-log row,
so ops can alert on "any security.* event" without scraping. Also covers the
JSON formatter and the handoff-rejection abuse signal.
"""

import json
import logging
from contextlib import contextmanager

import pytest

from config.log import JsonFormatter

pytestmark = pytest.mark.django_db


def _post(client, url, **body):
    return client.post("/api/v1/investigate/", {"url": url, **body},
                       content_type="application/json")


@contextmanager
def capture(caplog, logger_name):
    """Capture from a specific logger even though production config sets
    propagate=False on the `security` loggers (so events aren't double-logged).
    caplog's handler lives on root, so we attach it to the target directly."""
    logger = logging.getLogger(logger_name)
    logger.addHandler(caplog.handler)
    previous = logger.level
    logger.setLevel(logging.WARNING)
    try:
        yield
    finally:
        logger.removeHandler(caplog.handler)
        logger.setLevel(previous)


# --- SSRF trip is an alertable event ----------------------------------------

def test_ssrf_pre_check_trip_emits_security_alert_event(client, caplog):
    with capture(caplog, "security.ssrf"):
        resp = _post(client, "http://169.254.169.254/latest/")
    assert resp.status_code == 422
    events = [r for r in caplog.records if r.name == "security.ssrf"]
    assert len(events) == 1
    rec = events[0]
    assert rec.getMessage() == "ssrf_guard_tripped"
    assert rec.phase == "pre_check"          # structured field
    assert rec.domain                        # the targeted host is captured
    assert rec.levelname == "WARNING"


def test_mid_chain_ssrf_trip_emits_security_alert_event(client, caplog):
    """The TOCTOU case (a redirect hop turns inward) also alerts."""
    from unittest import mock

    from investigations.net.guard import SSRFBlockedError
    trip = SSRFBlockedError("inward", host="10.0.0.1", addresses=["10.0.0.1"],
                            redirect_chain=[
                                {"url": "https://ok.example/", "http_status": 302,
                                 "ip": "93.184.216.34", "ssrf_verdict": "allowed"},
                                {"url": "http://10.0.0.1/", "http_status": None,
                                 "ip": "10.0.0.1", "ssrf_verdict": "blocked"}])
    with capture(caplog, "security.ssrf"), \
         mock.patch("investigations.tasks.safe_fetch", side_effect=trip):
        _post(client, "innocent.example")
    events = [r for r in caplog.records
              if r.name == "security.ssrf" and r.getMessage() == "ssrf_guard_tripped"]
    assert any(r.phase == "redirect_hop" for r in events)


def test_clean_investigation_emits_no_ssrf_alert(client, caplog):
    with capture(caplog, "security.ssrf"):
        _post(client, "merchant.example")
    assert [r for r in caplog.records if r.name == "security.ssrf"] == []


# --- handoff rejection abuse signal -----------------------------------------

@pytest.mark.no_auth
def test_rejected_handoff_emits_abuse_signal(client, caplog):
    with capture(caplog, "security.handoff"):
        resp = client.get("/start?token=tampered.garbage.token")
    assert resp.status_code == 401
    handoff = [r for r in caplog.records if r.name == "security.handoff"]
    assert len(handoff) == 1
    assert handoff[0].getMessage() == "handoff_rejected"
    assert "reason" in handoff[0].__dict__      # generic reason, never the token


# --- JSON formatter ---------------------------------------------------------

def test_json_formatter_emits_one_object_with_extra_fields():
    formatter = JsonFormatter()
    rec = logging.LogRecord("security.ssrf", logging.WARNING, __file__, 1,
                            "ssrf_guard_tripped", (), None)
    rec.domain = "evil.example"
    rec.officer_id = "off-1"
    out = json.loads(formatter.format(rec))   # must be valid JSON
    assert out["event"] == "ssrf_guard_tripped"
    assert out["logger"] == "security.ssrf"
    assert out["level"] == "WARNING"
    assert out["domain"] == "evil.example"    # extra surfaced as a top-level field
    assert out["officer_id"] == "off-1"
