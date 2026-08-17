# Incident runbooks (Phase 10)

Three failures **will** happen in production; the response is decided here, not
during the incident. Each runbook opens with its real trigger — the
[observability.md](observability.md) event or query that fires the alert — so
it's actionable from a page, not just readable.

Conventions: `<id>` = investigation UUID. API calls need an officer session
(the on-call person opens the tool via the portal handoff, or uses Django admin
for read-only inspection). Logs are JSON in prod — filter examples use the
event name and logger.

---

## Runbook 1 — Investigation stuck in "running"

**Trigger.** Either: a `celery_task_failed` event (`logger=investigations.celery`)
whose `task_id` maps to an investigation that never left `running`; **or** the
stuck-state query — an investigation with `status=running` and `started_at`
older than ~3 minutes (the pipeline normally finishes in <60s; the hard ceiling
is `CELERY_TASK_TIME_LIMIT` = 30m).

Find them:
```
# stuck investigations (Django shell / admin)
Investigation.objects.filter(status="running",
    started_at__lt=now()-timedelta(minutes=3)).values_list("id","started_at")
```

**Diagnose — work down this order:**
1. **Is a worker alive and consuming?** `docker compose ps worker` /
   `celery -A config inspect active`. No worker → the task was queued but never
   ran. Most common cause.
2. **Broker (Redis) reachable?** `docker compose exec redis redis-cli ping`.
   A dead broker means nothing dispatches.
3. **Did the task crash?** Grep `celery_task_failed` for the window. If present,
   the investigation is orphaned in `running` because the crash bypassed the
   task's own `finally`-style status flip.
4. **Is it a genuinely slow crawl** (a huge site hitting `pages_limit`)? Check
   the worker log for the task id still processing — if so, it's not stuck, it's
   working; wait for the 30m ceiling.

**Resolve.**
- No worker / dead broker → restart the service (`docker compose up -d worker`
  / `redis`); the queued task runs. If the task was lost (broker restarted),
  re-drive it: `run_investigation.delay(str(<id>))`.
- Crashed task → fix the root cause from the traceback, then re-drive as above.
- To clear the stuck record without re-running: set it `failed` with
  `failure_reason="stuck_reclaimed"` (an officer can re-submit). Never leave it
  in `running` — it blocks the 24h cache from re-investigating that domain.

**Escalate** if the same task crashes on re-drive (deterministic bug, not
transient) → engineering, with the `celery_task_failed` traceback.

---

## Runbook 2 — SSRF guard blocked a legitimate merchant

**Trigger.** `ssrf_guard_tripped` (`logger=security.ssrf`) for an
`officer_id`+`domain` the officer reports as a real, legitimate merchant —
typically after the officer sees *"this address points at an internal network
and cannot be investigated."* Repeated trips for the same pair is the paging
signal.

```
# find the trip and which path it was
{logger="security.ssrf"} | json | domain="<merchant-domain>"
#   phase=pre_check     → the merchant's hostname itself resolved to a blocked IP
#   phase=redirect_hop  → a redirect during the crawl pointed at a blocked IP
```

**Diagnose — the guard is almost never wrong; confirm which is true:**
1. **`phase=pre_check`** → resolve the domain yourself:
   `dig +short <domain>` / `nslookup`. If it genuinely resolves to a
   private/reserved/loopback/link-local/CGNAT/TEST-NET address, **the guard is
   correct** — the merchant's DNS is misconfigured or the URL is wrong; that is
   itself a due-diligence finding, not a tool bug. Real edge cases: split-horizon
   DNS (resolves public externally, private from our network) or a
   provider-specific reserved range.
2. **`phase=redirect_hop`** → inspect `redirect_chain` on the record
   (`GET /api/v1/investigate/<id>/`): the `blocked` hop's `url`/`ip` shows where
   it pointed. A legitimate site rarely redirects to an internal IP — if it does,
   that's a genuine red flag worth surfacing, not suppressing.

**Resolve.**
- Guard correct (blocked IP is real) → **do not bypass.** Record the finding;
  ask the merchant to fix their DNS/redirect and re-investigate. The SSRF guard
  is the single most important control in this tool (Phase 2) — there is no
  per-investigation override, by design.
- Confirmed false positive (e.g. a range the classifier over-blocks) → this is a
  **guard-logic bug**, fix it in `net/guard.py` with a test, deploy. Never a
  one-off allowlist. Cross-check against the Phase 2 test suite before changing
  any range classification.

**Escalate** any *spike* of `ssrf_guard_tripped` across many officers/domains at
once → security on-call: it may be an abuse attempt (someone feeding the tool
internal targets), which is exactly what this alert exists to catch.

---

## Runbook 3 — Risk engine scored a known-good merchant as high risk

**Trigger.** An officer reports a merchant they know to be legitimate scored
`high` / `recommendation: reject`. Pull the record's `risk` block first —
`GET /api/v1/investigate/<id>/` → `risk.indicators` (what fired, with weights and
plain-language explanations) and `risk.unverified_checks`. Cross-check for
`module_error` events (`logger=investigations.pipeline`) for that investigation.

**Diagnose — separate the three causes, in order:**
1. **Did an unverifiable check inflate the score?** If `risk.unverified_checks`
   is non-empty, a module couldn't run (bot-block, timeout, service outage) and
   scored conservatively — the merchant may be fine, we just couldn't confirm.
   Grep `module_error` / `crawler_blocked` for that id. This is the engine working
   as designed ("never a false all-clear"), not a mis-score. Re-investigate when
   the transient clears.
2. **Are the fired indicators actually true?** Read `risk.indicators`. If e.g.
   `domain_age_lt_90d` fired, the domain *is* young — the score is correct even
   if the merchant is trustworthy for other reasons. The engine reports evidence,
   not verdicts; the officer's override exists for exactly this.
3. **Is the weighting genuinely miscalibrated** (a legit pattern scoring too
   high across *many* good merchants)? That's a **ruleset tuning** issue, not a
   bug and not a code deploy.

**Resolve.**
- Cause 1 (unverified) → re-run once the outage clears; if it persists, it's
  Runbook 2 or a module incident.
- Cause 2 (true findings) → the officer records a decision with a **note**
  (approve over a `review`/`reject` recommendation). The automated score and the
  override are both preserved (immutable) — that's the audit trail working.
- Cause 3 (miscalibration) → compliance creates **ruleset v2** in the DB
  (`ScoringRuleset`, weights/hard_flags adjusted) and activates it. **No deploy** —
  that's the whole point of the versioned config (Phase 7). Historical
  investigations keep their `ruleset_version`, so past scores stay explainable.

**Escalate** to compliance (not engineering) for cause 3 — weight changes are a
policy decision. Engineering only if the engine's output is non-deterministic
for the same inputs+ruleset (that would be a real bug — see the determinism test).

---

## After any incident

If the runbook was missing a step or the trigger didn't actually fire the alert
you expected, fix *that* here and in [observability.md](observability.md) — the
runbooks and the event catalog are meant to stay in sync with what production
actually does.
