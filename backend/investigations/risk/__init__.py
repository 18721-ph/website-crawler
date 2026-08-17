"""
Phase 7 — Risk engine.

  default_ruleset.py  The v1 scoring config (weights, bands, rules) as a pure
                      Python literal — the single source of truth seeded into
                      the ScoringRuleset table and imported by tests.
  engine.py           score(investigation, ruleset) -> risk dict. A PURE,
                      DETERMINISTIC function: same inputs + same ruleset version
                      always produce byte-identical output. Also record_decision()
                      for officer overrides (original score/recommendation never
                      mutated).

Weights live in the DB (ScoringRuleset), never hardcoded, so compliance tunes
them without a deploy; every investigation records which ruleset version scored it.
"""
