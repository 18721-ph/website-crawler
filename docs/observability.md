# Observability — structured logging & alerting (Phase 10)

Logs are one JSON object per line in deployment (`LOG_FORMAT=json`; plain and
human-readable locally). The log **message is the event name**; everything
passed via `extra=` becomes a top-level field, so a log platform (CloudWatch
Logs Insights, Loki, ELK, …) can filter and alert on fields without regex.

## Alertable events

| Logger | Event | Level | When | Alert |
|---|---|---|---|---|
| `security.ssrf` | `ssrf_guard_tripped` | WARNING | The SSRF guard blocked a target — pre-check (`phase: pre_check`), a redirect hop that turned inward (`phase: redirect_hop`), or a request a **rendered** page's own JavaScript tried to make (`phase: rendered_subrequest`) | **Alert on ANY event.** A guard trip is a potential abuse signal in its own right (fields: `officer_id`, `domain`, `investigation_id`). A `rendered_subrequest` trip specifically means client-side JS on a merchant page tried to reach a non-public address and was aborted by the render route interceptor (net/rendered_fetch) — the browser never opened the socket. A spike, or repeated trips from one `officer_id`, is the thing to page on. |
| `security.handoff` | `handoff_rejected` | WARNING | A handoff token failed verification (bad signature, expired, replay, wrong aud/iss) | Alert on an elevated **rate** — steady low volume is normal (expired links); a burst suggests token tampering or replay attempts. |
| `security.dev_bypass` | `dev_auth_bypass` | WARNING | The DEV-ONLY session bypass granted access without a token (`DEV_AUTH_BYPASS_ENABLED`, DEBUG-gated) | **Alert on ANY occurrence in production — this must NEVER appear there.** It is only reachable with `DEBUG=True`, and the app refuses to boot with the bypass on and `DEBUG=False` (gateway.E001). Its presence in a prod log stream means either DEBUG is on in production or the boot check was bypassed — a security incident, investigate immediately. Expected only in local dev logs. |
| `gateway.auth` | (store-unavailable) | ERROR | The jti replay store (Redis) was unreachable during a handoff → the handoff **failed closed** (H4) | Alert immediately — the auth path is degraded (denying legitimate officers) and the replay store needs attention. |
| `investigations.pipeline` | `module_error` | WARNING | A pipeline module (whois/dns/ssl/crawl/tech/risk) raised and was isolated to an `error` status | Alert on an **elevated per-module rate** (`module_name` field) — one module failing across many investigations means an upstream/service problem, not a bad merchant. |
| `investigations.celery` | `celery_task_failed` | ERROR | A Celery task raised uncaught (distinct from the module-isolated errors above) | Alert on ANY — an uncaught task failure means an investigation is stuck/failed unexpectedly. |

### Why `handoff_rejected` logs a generic reason — do NOT "improve" this

`handoff_rejected` deliberately records only that verification failed, **never
which check failed** (expired vs. replayed vs. tampered vs. wrong aud/iss). This
is the same principle the handoff's HTTP responses already follow (contract
§1.3): an attacker probing the endpoint must not be able to read log-visible
detail to narrow down what to try next — "expired" tells them to refresh their
timing, "bad signature" tells them the secret is wrong, "replay" tells them the
jti store is live. A future change that adds the specific reason back "for easier
debugging" is a real regression of the auth boundary, not an improvement. If you
need to debug a specific failing token in dev, mint a fresh one with
`create_handoff_token` and reproduce — don't widen the production log.

## Wiring alerts (ops, per environment)

These are log-based alerts — no code change needed, configured in the log
platform:

- **Any `security` event** → the abuse channel. e.g. Loki:
  `{logger=~"security..*"} | json | level="WARNING"`.
- **`gateway.auth` ERROR** and **`celery_task_failed`** → the on-call channel.
- **`module_error` rate by `module_name`** → a threshold alert (e.g. >20% of
  investigations in 10m for one module).

Set `LOG_FORMAT=json` and an appropriate `LOG_LEVEL` (default INFO) in every
non-local environment.

## Not yet built (Phase 10 remainder)

The three incident runbooks ("investigation stuck in running", "SSRF guard
blocked a legitimate merchant", "risk engine scored a known-good merchant
high") should be written informed by what these signals actually show in
staging, not purely speculatively. The `ssrf_guard_tripped` and `module_error`
feeds are what a "legitimate merchant blocked" runbook will triage from.
