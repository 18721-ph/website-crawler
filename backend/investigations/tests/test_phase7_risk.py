"""
Phase 7 — risk engine.

Two structural guarantees get dedicated coverage:
  * determinism — same investigation + same ruleset ⇒ byte-identical output;
  * the three-way max() recommendation resolution — every 3×3 combination.
Plus per-rule firing, unverifiable handling, the guard_blocked hard-flag
decision, and officer-override immutability.
"""

import json

import pytest

from investigations.risk.default_ruleset import RULESET_V1
from investigations.risk.engine import (
    compute_derived,
    max_severity,
    record_decision,
    score,
)

RULESET = RULESET_V1


# --- investigation builders -------------------------------------------------

def clean_investigation():
    """An established, fully-verified merchant: should score 0 → approve."""
    inv = {
        "normalized_url": "https://shop.example.com/",
        "final_url": "https://shop.example.com/",
        "whois": {"status": "found", "domain_age_days": 4000, "expiry_date": None},
        "dns": {"status": "found", "records": {"MX": ["10 mail.example.com"]}},
        "ssl": {"status": "found", "problems": []},
        "crawl": {
            "status": "found",
            "policies": {p: {"status": "verified", "unverified_reason": None}
                         for p in ("privacy", "terms", "refund_return", "shipping", "cookie")},
            "contacts": {"status": "found"},
            "pricing": {"status": "found"},
            "age_gate": {"status": "not_found"},
        },
        "tech_stack": {"status": "found", "technologies": []},
    }
    inv["derived"] = {"days_to_domain_expiry": 500, "redirect_offsite": False}
    return inv


def scored(inv):
    return score(inv, RULESET)


def indicator_keys(risk):
    return {i["rule_key"] for i in risk["indicators"]}


# --- determinism ------------------------------------------------------------

def test_scoring_is_byte_identical_on_repeated_runs():
    """The determinism guarantee: nothing reads wall-clock, randomness, or
    unordered-set iteration. Same inputs twice ⇒ identical serialized output."""
    inv = clean_investigation()
    # make it fire a spread of rules (confirmed, group, half, hard_flag, aggregate)
    inv["whois"]["domain_age_days"] = 40
    inv["ssl"]["problems"] = ["expired"]
    inv["crawl"]["policies"]["privacy"] = {"status": "link_found_unverified",
                                           "unverified_reason": "fetch_error"}
    inv["crawl"]["policies"]["terms"] = {"status": "link_dead", "unverified_reason": None}
    inv["derived"]["redirect_offsite"] = True

    a = json.dumps(scored(inv), sort_keys=True)
    b = json.dumps(scored(inv), sort_keys=True)
    assert a == b


def test_determinism_independent_of_policy_dict_order():
    """Reordering the policies dict must not change the output (no reliance on
    incidental dict/set ordering)."""
    inv1 = clean_investigation()
    inv1["crawl"]["policies"]["privacy"]["status"] = "link_dead"
    inv2 = clean_investigation()
    # rebuild policies in a different insertion order
    pols = inv2["crawl"]["policies"]
    inv2["crawl"]["policies"] = {k: pols[k] for k in reversed(list(pols))}
    inv2["crawl"]["policies"]["privacy"]["status"] = "link_dead"
    assert json.dumps(scored(inv1), sort_keys=True) == json.dumps(scored(inv2), sort_keys=True)


# --- 3×3 recommendation resolution -----------------------------------------

@pytest.mark.parametrize(
    ("band", "hard", "unver", "expected"),
    [
        ("approve", "approve", "approve", "approve"),   # nothing triggered
        ("approve", "review", "approve", "review"),     # hard flag alone floors
        ("approve", "approve", "review", "review"),     # unverified alone floors
        ("review", "approve", "approve", "review"),     # band alone
        ("reject", "approve", "approve", "reject"),      # high band alone
        ("reject", "review", "approve", "reject"),       # reject dominates review
        ("reject", "approve", "review", "reject"),
        ("approve", "review", "review", "review"),       # two floors, same level
        ("review", "review", "review", "review"),
        ("reject", "review", "review", "reject"),        # most severe wins
    ],
)
def test_max_severity_matrix(band, hard, unver, expected):
    assert max_severity(band, hard, unver) == expected


def test_clean_site_approves():
    risk = scored(clean_investigation())
    assert risk["score"] == 0
    assert risk["band"] == "low"
    assert risk["recommendation"] == "approve"
    assert risk["unverified_checks"] == []
    assert risk["indicators"] == []


def test_hard_flag_floors_low_score_to_review():
    """ssl_expired alone (weight 10, band still low) forces review — the
    hard_flag floor, independent of band."""
    inv = clean_investigation()
    inv["ssl"]["problems"] = ["expired"]
    risk = scored(inv)
    assert risk["band"] == "low"                         # 10 points
    assert risk["band_recommendation"] == "approve"
    assert risk["hard_flag_recommendation"] == "review"
    assert risk["recommendation"] == "review"
    assert "ssl_expired" in indicator_keys(risk)


def test_unverified_floors_low_score_to_review_without_hard_flag():
    """A fetch_error policy (unverifiable, no hard flag) at a low score still
    can't auto-approve — the no-false-all-clear guarantee."""
    inv = clean_investigation()
    inv["crawl"]["policies"]["privacy"] = {"status": "link_found_unverified",
                                           "unverified_reason": "fetch_error"}
    risk = scored(inv)
    assert risk["hard_flag_recommendation"] == "approve"  # NOT a hard flag
    assert risk["unverified_recommendation"] == "review"
    assert risk["recommendation"] == "review"
    assert "privacy_policy" in risk["unverified_checks"]


def test_high_score_alone_rejects():
    inv = clean_investigation()
    # pile on confirmed findings to clear 60
    inv["whois"]["domain_age_days"] = 10        # 15
    inv["ssl"]["status"] = "not_found"          # 12
    inv["ssl"]["problems"] = []
    inv["dns"]["records"]["MX"] = []            # 4
    for p in ("privacy", "terms", "refund_return"):
        inv["crawl"]["policies"][p] = {"status": "not_found", "unverified_reason": None}  # 10+8+8
    inv["crawl"]["contacts"]["status"] = "not_found"   # 8
    risk = scored(inv)
    assert risk["score"] >= 60
    assert risk["band"] == "high"
    assert risk["recommendation"] == "reject"


# --- the guard_blocked decision --------------------------------------------

def test_guard_blocked_policy_link_is_hard_flag():
    """A policy link resolving inward fires policy_link_guard_blocked (hard
    flag) — distinct from an ordinary fetch_error, which does NOT."""
    inv = clean_investigation()
    inv["crawl"]["policies"]["privacy"] = {"status": "link_found_unverified",
                                           "unverified_reason": "guard_blocked"}
    risk = scored(inv)
    assert "policy_link_guard_blocked" in indicator_keys(risk)
    assert risk["hard_flag_recommendation"] == "review"
    assert risk["recommendation"] == "review"


def test_fetch_error_policy_link_is_not_hard_flag():
    inv = clean_investigation()
    inv["crawl"]["policies"]["privacy"] = {"status": "link_found_unverified",
                                           "unverified_reason": "fetch_error"}
    risk = scored(inv)
    assert "policy_link_guard_blocked" not in indicator_keys(risk)
    assert risk["hard_flag_recommendation"] == "approve"


# --- per-rule / unverifiable behaviour -------------------------------------

def test_domain_age_group_is_non_cumulative():
    """A 40-day-old domain matches both age rules; only the max weight counts."""
    inv = clean_investigation()
    inv["whois"]["domain_age_days"] = 40
    risk = scored(inv)
    keys = indicator_keys(risk)
    assert "domain_age_lt_90d" in keys        # the higher-weight one
    assert "domain_age_lt_365d" not in keys   # suppressed by the group
    age_weight = next(i["weight"] for i in risk["indicators"]
                      if i["rule_key"] == "domain_age_lt_90d")
    assert age_weight == 15


def test_module_error_makes_dependent_rules_unverifiable_not_confirmed():
    """If WHOIS errored, the age rule must not fire as a confirmed finding —
    it's unverifiable (a gap), and flagged, never counted as 'young domain'."""
    inv = clean_investigation()
    inv["whois"] = {"status": "error", "domain_age_days": None, "expiry_date": None}
    risk = scored(inv)
    assert "domain_age_lt_90d" not in indicator_keys(risk)
    assert "whois" in risk["unverified_checks"]


def test_crawl_blocked_makes_policies_unverifiable_and_hard_flags():
    inv = clean_investigation()
    inv["crawl"]["status"] = "blocked"
    inv["crawl"]["policies"] = {p: {"status": "blocked", "unverified_reason": None}
                                for p in inv["crawl"]["policies"]}
    inv["crawl"]["contacts"]["status"] = "blocked"
    inv["crawl"]["pricing"]["status"] = "blocked"
    risk = scored(inv)
    assert "crawler_blocked" in indicator_keys(risk)       # confirmed hard flag
    assert risk["hard_flag_recommendation"] == "review"
    assert "privacy_policy" in risk["unverified_checks"]   # not confirmed-absent
    assert risk["recommendation"] == "review"


def test_confirmed_not_verified_policy_scores_full_weight():
    inv = clean_investigation()
    inv["crawl"]["policies"]["privacy"]["status"] = "not_found"   # confirmed absence
    risk = scored(inv)
    w = next(i["weight"] for i in risk["indicators"]
             if i["rule_key"] == "privacy_policy_not_verified")
    assert w == 10                                    # full, not halved
    assert "privacy_policy" not in risk["unverified_checks"]  # confirmed, not a gap


def test_dead_policy_link_stacks_extra_weight():
    inv = clean_investigation()
    inv["crawl"]["policies"]["privacy"]["status"] = "link_dead"
    risk = scored(inv)
    keys = indicator_keys(risk)
    assert "privacy_policy_not_verified" in keys       # full weight (confirmed)
    assert "policy_link_dead_or_fake" in keys          # +6 stacked


def test_score_is_capped_at_100():
    inv = clean_investigation()
    inv["whois"]["domain_age_days"] = 5
    inv["ssl"]["status"] = "not_found"
    inv["ssl"]["problems"] = ["expired", "self_signed"]
    inv["dns"]["records"]["MX"] = []
    for p in inv["crawl"]["policies"]:
        inv["crawl"]["policies"][p] = {"status": "link_dead", "unverified_reason": None}
    inv["crawl"]["contacts"]["status"] = "not_found"
    inv["crawl"]["pricing"]["status"] = "not_found"
    inv["crawl"]["age_gate"]["status"] = "found"
    inv["derived"]["redirect_offsite"] = True
    risk = scored(inv)
    assert risk["score"] == 100                        # capped, not overflowed


# --- derived inputs ---------------------------------------------------------

def test_compute_derived_offsite_redirect():
    inv = {"normalized_url": "https://shop.example.com/",
           "final_url": "https://evil.other.com/landing", "whois": {}}
    from datetime import datetime, timezone
    d = compute_derived(inv, datetime(2026, 8, 15, tzinfo=timezone.utc))
    assert d["redirect_offsite"] is True


def test_compute_derived_same_registrable_domain_is_not_offsite():
    inv = {"normalized_url": "https://example.com/",
           "final_url": "https://www.example.com/home", "whois": {}}
    from datetime import datetime, timezone
    d = compute_derived(inv, datetime(2026, 8, 15, tzinfo=timezone.utc))
    assert d["redirect_offsite"] is False   # www.example.com and example.com share eTLD+1


# --- officer override -------------------------------------------------------

def test_decision_agreeing_with_recommendation_needs_no_note():
    risk = scored(clean_investigation())          # recommendation approve
    updated = record_decision(risk, decision="approved", decided_by="officer-1",
                              note=None, decided_at="2026-08-15T00:00:00+00:00")
    assert updated["officer_decision"]["decision"] == "approved"
    assert updated["officer_decision"]["overrides_recommendation"] is False


def test_override_requires_note():
    risk = scored(clean_investigation())          # recommendation approve
    with pytest.raises(ValueError, match="note is required"):
        record_decision(risk, decision="rejected", decided_by="officer-1",
                        note=None, decided_at="2026-08-15T00:00:00+00:00")


def test_override_with_note_records_and_preserves_original():
    risk = scored(clean_investigation())
    original_score, original_rec = risk["score"], risk["recommendation"]
    updated = record_decision(risk, decision="rejected", decided_by="officer-1",
                              note="Known bad actor from prior case.",
                              decided_at="2026-08-15T00:00:00+00:00")
    assert updated["officer_decision"]["overrides_recommendation"] is True
    assert updated["officer_decision"]["note"]
    # original automated verdict is immutable
    assert updated["score"] == original_score
    assert updated["recommendation"] == original_rec
    assert risk["officer_decision"]["decision"] is None   # source dict untouched


# --- pipeline wiring --------------------------------------------------------

@pytest.mark.django_db
def test_pipeline_populates_risk_against_seeded_ruleset(client):
    resp = client.post("/api/v1/investigate/", {"url": "merchant.example"},
                       content_type="application/json")
    from investigations.models import Investigation

    inv = Investigation.objects.get(id=resp.json()["investigation_id"])
    assert inv.status == Investigation.Status.DONE
    assert inv.risk["ruleset_version"] == 1
    assert inv.risk["recommendation"] in ("approve", "review", "reject")


@pytest.mark.django_db
def test_seeded_ruleset_is_active_and_unique(client):
    from investigations.models import ScoringRuleset

    assert ScoringRuleset.objects.filter(is_active=True).count() == 1
    assert ScoringRuleset.active().version == 1
