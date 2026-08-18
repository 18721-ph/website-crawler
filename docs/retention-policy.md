# Data retention — failed-investigation cleanup (DEFERRED)

**Status:** Deliberately deferred · **Decided:** security remediation Phase 6A ·
**Owner decision required before any implementation.**

## The finding

Failed `Investigation` rows (e.g. SSRF-blocked or DNS-unresolvable submissions)
accumulate indefinitely; there is no automatic cleanup.

## Decision: do NOT implement automatic deletion at this time

Deleting an investigation conflicts with the current audit/compliance model, on two
independent, deliberate constraints:

1. **`AuditLog.investigation` is `on_delete=PROTECT`**
   ([models.py](../backend/investigations/models.py)). Every investigation — failed
   ones included — has at least one audit event (`created`, and for SSRF trips
   `ssrf_guard_tripped`). Deleting the investigation raises `ProtectedError`.

2. **The audit log is append-only at the DATABASE level**
   ([migration 0008](../backend/investigations/migrations/0008_auditlog_append_only.py)):
   a `BEFORE UPDATE OR DELETE` trigger (Postgres and SQLite) raises on any attempt to
   mutate or remove an audit row, and on Postgres `UPDATE`/`DELETE` are additionally
   revoked from `PUBLIC`. So the audit events cannot be deleted first to "unblock" the
   investigation delete.

Together these mean a failed investigation **cannot** be deleted without either
violating the `PROTECT` relationship or defeating audit immutability — both of which
are intentional compliance controls that must not be weakened. Introducing automatic
deletion merely because the row count grows would trade a genuine compliance
guarantee for a low-severity housekeeping concern. That trade is not acceptable
without an explicit retention-policy decision.

## What a future retention policy would need to settle first

- Whether failed/SSRF-blocked investigations are themselves audit-relevant evidence
  that must be retained (the SSRF guard trip is logged precisely because it is a
  potential abuse signal).
- A legal/compliance retention period for investigations **and** their audit trail.
- A deletion mechanism that preserves audit history — e.g. anonymising or archiving
  rather than hard-deleting, or a policy that only prunes investigations whose entire
  audit trail is also past its retention window under a separate, explicitly-approved
  process. Any such mechanism must keep `PROTECT`, the append-only trigger, and the
  `PUBLIC` revoke intact.

Until those are decided, the deliberate behaviour is: **failed investigations are
retained.** No code change is made for this finding.
