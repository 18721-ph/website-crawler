# Phase 0 — API Contract: Merchant Portal ↔ Crawler Service

**Status:** Agreed (revised per review) · **Version:** 1.2 · **Date:** 2026-08-15

> v1.2 (2026-08-15, Phases 2-3): amended §2.1 order of operations (400s create no
> record); added error codes `invalid_request`, `authentication_required` (401 gate),
> `unresolvable_host`. v1.1: post-review amendments.

Two interfaces are defined here:
1. The **handoff** — how the portal's "Web Crawler" button lands an officer in the crawler tool.
2. The **crawler REST API** — how the tool (and later, the portal backend) talks to the engine.

---

## 1. Handoff token (portal → crawler)

> **v1 supports the portal handoff only.** The tool has no anonymous or direct-login
> mode. If a direct-access path is added later, it needs its own auth design and its
> own `source` value — do not default to one until that exists.

### 1.1 Flow

```
Officer clicks "Web Crawler" on a merchant KYC record
  → Portal backend mints a signed JWT (short-lived, single-use)
  → 302 redirect: https://crawler.internalportal.com/start?token=<jwt>
  → Crawler verifies signature + expiry + audience + single-use
  → Crawler creates ITS OWN session cookie (the JWT is never reused as a session)
  → Officer lands on the tool with merchant URL pre-filled
```

### 1.2 Token format

- **Type:** JWT, **HS256** with a shared secret on day one (rotate via two-key overlap:
  crawler accepts `kid: current` and `kid: previous`). Upgrade path to RS256 if a third
  service ever needs to verify.
- **TTL:** 120 seconds (`exp - iat = 120`). Clock skew tolerance: ±30 s.
- **Single-use:** `jti` is stored in Redis with TTL = token TTL + skew; a second
  presentation of the same `jti` is rejected (replay protection).

**Claims (all required unless noted):**

```jsonc
{
  "iss": "merchant-portal",
  "aud": "crawler-service",          // crawler MUST verify this exact value
  "iat": 1765000000,
  "exp": 1765000120,
  "jti": "uuid",                     // single-use nonce
  "officer_id": "string",
  "officer_email": "string",         // display only, not authorization
  "merchant_id": "string",
  "merchant_url": "string|null"      // optional pre-fill; crawler still runs Phase 2 on it
}
```

### 1.3 Rejection behaviour (must be tested per Phase 9 DoD)

| Condition | Crawler response |
|---|---|
| Bad signature / tampered payload | 401, generic "link expired or invalid" page, audit-logged |
| Expired (`exp` past, beyond skew) | 401, same page, offers "return to portal" link |
| Replayed `jti` | 401, same page, audit-logged as potential replay |
| Wrong `aud` / `iss` | 401 |
| Missing token entirely | 401 — the tool has **no** anonymous mode |

Error pages never reveal *which* check failed.

### 1.4 Session after handoff

On success the crawler issues its own cookie: `Secure; HttpOnly; SameSite=Lax`,
server-side session (Django default), 8 h idle timeout. `officer_id` / `merchant_id`
from the token are bound to the session and stamped onto every investigation created in it.

---

## 2. Crawler REST API (v1)

Base path: `/api/v1/`. Auth: session cookie (from §1.4) for browser calls;
`Authorization: Bearer <service-token>` for portal-backend server-to-server calls.
All responses `application/json`. Errors follow:

```jsonc
{ "error": { "code": "string", "message": "human-readable", "detail": {} } }
```

### 2.1 `POST /api/v1/investigate/`

Request:
```jsonc
{
  "url": "example.com",              // raw officer input; Phase 2 normalizes
  "merchant_id": "string|null",
  "force": false                     // true bypasses the 24h cache window
}
```

**Order of operations (binding, amended by decision 2026-08-15):** syntactic
validation happens *before* record creation; the record is created *before* the
SSRF resolution check, so every SSRF rejection has a real `investigation_id` for
its audit row while invalid input creates nothing:

```
1. POST /investigate/ → validate request shape + URL normalization
   (cheap, deterministic, no network). Failure → 400, NO record created.
2. Create Investigation row (status=pending).
3. Resolve + SSRF check (network I/O — the audit-worthy step).
   If blocked: status → "failed", failure_reason="ssrf_blocked", ssrf_blocked=true,
   write audit_log(action="ssrf_guard_tripped", investigation_id=<this row's id>)
4. Otherwise: queue the Celery chain, return 202
```

Rationale: a typo is not audit-worthy evidence (and rows for garbage input would let
junk flood the table), while an SSRF trip is exactly the abuse signal we track —
"how many times has officer X tripped the guard" stays a queryable question.
Consequence: **400 responses never carry an `investigation_id`; 422 responses always do.**

Responses (every 4xx code the endpoint can emit is listed here — code and contract
must never drift):
- **202** `{ "investigation_id": "uuid", "status": "pending", "cache_hit": false }`
- **200** on cache hit (fresh investigation for same normalized domain within window,
  `force=false`): `{ "investigation_id": "<original uuid>", "status": "done", "cache_hit": true }`
  — no new record is created; the access is audit-logged as `report_viewed` with
  `detail={"cache_hit": true}`
- **400** `invalid_request` — malformed request body (missing/invalid fields).
  No record created
- **400** `invalid_url` — failed normalization/scheme validation. No record is created
  (see order of operations above)
- **401** `authentication_required` — pre-Phase-9 safety gate: until the portal
  handoff exists, the endpoint refuses all requests when `DJANGO_DEBUG` is off,
  so the dev officer placeholder can never serve real traffic. Removed by Phase 9
- **422** `ssrf_blocked` — host resolves to private/reserved range; message is officer-friendly
  ("this address points at an internal network and cannot be investigated").
  Body includes the id: `{ "error": {...}, "investigation_id": "uuid" }`
- **422** `unresolvable_host` — hostname did not resolve (NXDOMAIN/timeout). Record
  created and marked `failed` with `failure_reason="dns_resolution_failed"`,
  `ssrf_blocked=false` — a could-not-check state, distinct from a policy block.
  Body includes `investigation_id`. *(Added during Phase 2 implementation.)*
- **429** `rate_limited` — per-domain or per-officer limiter tripped (checked before
  record creation; the only rejection without an investigation_id)

### 2.2 `GET /api/v1/investigate/{id}/`

- **200** — full Investigation record per `investigation-schema.md`. While `status` is
  `pending|running`, module fields are `null` and a `progress` object is included:
  `{ "current_module": "whois", "modules_done": 2, "modules_total": 6 }`
- **404** — unknown id, or id belongs to a different officer

> Role-based access (e.g. supervisors viewing all officers' investigations) is out of
> scope for v1. If needed later, it requires a role claim in the handoff JWT and its own
> design — don't half-implement it here.

Polling contract for the UI: poll every 2 s while `pending|running`; terminal states are
`done|failed` and never transition again.

### 2.3 `GET /api/v1/investigate/?merchant_id=&domain=&limit=&offset=`

Paginated history list (summary rows: id, domain, status, score, band, created_at, officer).

### 2.4 `POST /api/v1/investigate/{id}/decision/`

```jsonc
{ "decision": "approved | rejected | escalated", "note": "string|null" }
```
- **200** on record; **422** `note_required` when the decision contradicts the automated
  `recommendation` and `note` is empty. Decision is written once; changing it creates a new
  audit entry, never rewrites the old one.

### 2.5 Health & meta

- `GET /healthz` — liveness: `{ "db": "ok", "redis": "ok", "celery": "ok" }`, 200/503.
  Additive (v1.6, informational — never affect the 200/503 verdict): `crawler_version`
  (API build), and when Celery is not eager, `worker_crawler_version` +
  `crawler_version_match` (`ok` | `mismatch` | `unknown`) to catch a stale worker.
- `GET /api/v1/ruleset/` — active risk ruleset version + rules (read-only for officers).

---

## 3. Result push-back (crawler → portal) — optional, Phase 9

When an investigation finishes, crawler POSTs a summary to the portal:

`POST https://portal.internal/api/internal/crawler-results/`
Auth: `Authorization: Bearer <service-token>` (separate secret from the handoff JWT).

```jsonc
{
  "investigation_id": "uuid",
  "merchant_id": "string",
  "domain": "string",
  "score": 62, "band": "medium",
  "recommendation": "review",
  "unverified_checks": ["privacy_policy"],
  "report_url": "https://crawler.internalportal.com/report/<uuid>",
  "finished_at": "ISO-8601"
}
```

Portal responds 200/202; crawler retries with backoff (3 attempts) then logs and gives up —
the report always remains available on the crawler subdomain regardless.

---

## 4. Versioning rules

- Breaking changes to request/response shapes ⇒ new path version (`/api/v2/`).
- Additive optional fields ⇒ allowed within v1; consumers must ignore unknown fields.
- `schema_version` inside the Investigation record tracks the *report* shape independently
  of the API path version.
