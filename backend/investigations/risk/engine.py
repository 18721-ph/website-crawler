"""
Risk engine — PURE and DETERMINISTIC (risk-scoring-config.md §2-4, schema §7).

score(investigation, ruleset) -> risk dict. Same inputs + same ruleset always
produce byte-identical output: no wall-clock reads, no randomness, no iteration
over unordered sets. All date-relative inputs (domain expiry) are precomputed
into investigation["derived"] by compute_derived() BEFORE scoring, so the engine
itself never touches the clock.

Recommendation resolution is the three-way max severity (fix 2): band,
hard_flag, and unverified floors computed independently, final = most severe.
"""

import math
from datetime import datetime, timezone

from ..domain_utils import registrable_domain

SEVERITY = {"approve": 0, "review": 1, "reject": 2}
MODULE_UNVERIFIABLE = ("error", "blocked", "skipped")


def max_severity(*recs: str) -> str:
    """Most severe of approve < review < reject."""
    return max(recs, key=lambda r: SEVERITY[r])


# --- derived inputs (computed with the clock, OUTSIDE the pure engine) -------

def compute_derived(investigation: dict, now: datetime) -> dict:
    """Precompute date-relative / cross-field inputs so the engine stays pure.
    `now` is injected (never read inside) — the pipeline passes the scoring time;
    tests pass a fixed instant."""
    whois = investigation.get("whois") or {}
    expiry = whois.get("expiry_date")
    days_to_expiry = None
    if expiry:
        try:
            exp = datetime.fromisoformat(expiry)
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=timezone.utc)
            days_to_expiry = (exp - now).days
        except (ValueError, TypeError):
            days_to_expiry = None

    normalized = investigation.get("normalized_url") or ""
    final = investigation.get("final_url") or ""
    redirect_offsite = False
    if normalized and final:
        redirect_offsite = (
            _host_registrable(final) != _host_registrable(normalized)
        )

    return {
        "days_to_domain_expiry": days_to_expiry,
        "redirect_offsite": redirect_offsite,
    }


def _host_registrable(url: str) -> str:
    from urllib.parse import urlsplit
    return registrable_domain(urlsplit(url).hostname or "")


# --- path resolution --------------------------------------------------------

def _get(obj, path: str):
    """Resolve a dotted path. A single `*` segment collects the values of the
    dict at that level and returns a LIST (aggregate rules). Plain paths return
    the scalar (or None)."""
    parts = path.split(".")
    for i, seg in enumerate(parts):
        if seg == "*":
            if not isinstance(obj, dict):
                return []
            rest = ".".join(parts[i + 1:])
            return [(_get(v, rest) if rest else v) for v in obj.values()]
        if isinstance(obj, dict):
            obj = obj.get(seg)
        else:
            return None
    return obj


def _scalar_cond(op: str, actual, value) -> bool:
    if op == "eq":
        return actual == value
    if op == "ne":
        return actual is not None and actual != value
    if op == "lt":
        return actual is not None and actual < value
    if op == "lte":
        return actual is not None and actual <= value
    if op == "gt":
        return actual is not None and actual > value
    if op == "gte":
        return actual is not None and actual >= value
    if op == "in":
        return actual in value
    if op == "contains":
        return isinstance(actual, (list, str)) and value in actual
    if op == "contains_any":
        return isinstance(actual, (list, str)) and any(v in actual for v in value)
    if op == "is_empty":
        return not actual
    if op == "exists":
        return actual is not None
    raise ValueError(f"unknown operator: {op}")


def _condition_matches(rule: dict, investigation: dict) -> bool:
    actual = _get(investigation, rule["input"])
    if "*" in rule["input"]:
        # aggregate: fire if ANY collected element satisfies the scalar condition
        return any(_scalar_cond(rule["operator"], el, rule["value"]) for el in actual)
    return _scalar_cond(rule["operator"], actual, rule["value"])


def _is_unverifiable(rule: dict, investigation: dict) -> bool:
    module_path = rule.get("module_status_input")
    if module_path and _get(investigation, module_path) in MODULE_UNVERIFIABLE:
        return True
    status_path = rule.get("status_input")
    if status_path:
        status = _get(investigation, status_path)
        if status in (rule.get("unverifiable_statuses") or []):
            return True
    return False


# --- the engine -------------------------------------------------------------

def score(investigation: dict, ruleset: dict) -> dict:
    """Pure scoring. investigation must already carry a `derived` dict
    (compute_derived); ruleset is a full config with bands/recommendations/rules."""
    confirmed = {}          # group -> best {key, weight, explanation, hard_flag}
    half_indicators = []    # score_half firings (already halved)
    unverified_checks = []  # ordered, deduped
    half_points = 0

    for rule in ruleset["rules"]:
        # Unverifiability is checked BEFORE the value condition: when the module
        # or field couldn't be checked, the input value is null and the value
        # condition can't be evaluated — the rule is a gap to flag, not a
        # confirmed finding. (For policy-status rules where input == status this
        # ordering is equivalent to condition-first; for numeric inputs like
        # domain_age it is the correct — and only safe — order.)
        if _is_unverifiable(rule, investigation):
            mode = rule.get("when_unverifiable", "flag")
            if mode == "ignore":
                continue
            label = rule.get("check_label") or rule["key"]
            if label not in unverified_checks:
                unverified_checks.append(label)
            if mode == "score_half":
                half = math.ceil(rule["weight"] / 2)
                half_points += half
                half_indicators.append({
                    "rule_key": rule["key"], "weight": half,
                    "explanation": f"{rule['explanation']} (could not verify — "
                                   f"scored at half weight)",
                })
            # "flag": 0 points, just recorded in unverified_checks
            continue

        if not _condition_matches(rule, investigation):
            continue

        # Confirmed finding — full weight. Non-cumulative within a group.
        group = rule.get("group") or rule["key"]
        candidate = {"rule_key": rule["key"], "weight": rule["weight"],
                     "explanation": rule["explanation"],
                     "hard_flag": bool(rule.get("hard_flag"))}
        if group not in confirmed or rule["weight"] > confirmed[group]["weight"]:
            confirmed[group] = candidate

    # Assemble deterministically: confirmed firings in rule-declaration order.
    rule_order = {r["key"]: i for i, r in enumerate(ruleset["rules"])}
    confirmed_list = sorted(confirmed.values(), key=lambda c: rule_order[c["rule_key"]])

    raw_score = sum(c["weight"] for c in confirmed_list) + half_points
    total = min(raw_score, 100)

    indicators = [{"rule_key": c["rule_key"], "weight": c["weight"],
                   "explanation": c["explanation"]} for c in confirmed_list]
    indicators += half_indicators
    hard_flag_triggered = any(c["hard_flag"] for c in confirmed_list)

    band = _band(total, ruleset["bands"])
    band_rec = ruleset["recommendations"][band]
    hard_flag_rec = "review" if hard_flag_triggered else "approve"
    unverified_rec = "review" if unverified_checks else "approve"
    recommendation = max_severity(band_rec, hard_flag_rec, unverified_rec)

    return {
        "ruleset_version": ruleset["version"],
        "score": total,
        "band": band,
        "indicators": indicators,
        "unverified_checks": unverified_checks,
        "band_recommendation": band_rec,
        "hard_flag_recommendation": hard_flag_rec,
        "unverified_recommendation": unverified_rec,
        "recommendation": recommendation,
        "officer_decision": {
            "decision": None, "decided_by": None, "decided_at": None,
            "overrides_recommendation": False, "note": None,
        },
    }


def _band(total: int, bands: dict) -> str:
    for name, (lo, hi) in bands.items():
        if lo <= total <= hi:
            return name
    return "high"  # cap fallback


# --- officer override -------------------------------------------------------

_DECISION_TO_REC = {"approved": "approve", "rejected": "reject", "escalated": "review"}


def record_decision(risk: dict, *, decision: str, decided_by: str, note: str | None,
                    decided_at: str) -> dict:
    """Return a NEW risk dict with officer_decision set. The automated score,
    band, indicators, and recommendation are never mutated (schema §7 / §6).
    A note is REQUIRED when the decision contradicts the recommendation."""
    if decision not in _DECISION_TO_REC:
        raise ValueError(f"invalid decision: {decision}")
    overrides = _DECISION_TO_REC[decision] != risk["recommendation"]
    if overrides and not (note and note.strip()):
        raise ValueError("a note is required when overriding the recommendation")

    updated = dict(risk)
    updated["officer_decision"] = {
        "decision": decision,
        "decided_by": decided_by,
        "decided_at": decided_at,
        "overrides_recommendation": overrides,
        "note": note,
    }
    return updated
