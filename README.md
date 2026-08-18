# Merchant Website Due-Diligence Crawler

An internal KYC tool that investigates a merchant website and produces a
risk-scored report for a compliance officer: SSRF-guarded crawl, policy-page
detection, WHOIS/DNS/SSL/subdomain intelligence, tech fingerprinting, and a
versioned risk score with an officer decision trail.

- **Backend** — Django + Django REST Framework, Celery (Redis broker), PostgreSQL
  (SQLite fallback for local/CI), in `backend/`.
- **Frontend** — React + Vite SPA in `frontend/`, built to `frontend/dist/`.
- **Serving** — nginx front door serves `/static/` and proxies everything else to
  gunicorn (`nginx/nginx.conf`).
- **Rendering** — optional headless-Chromium (Playwright) rendering for JS-heavy
  pages, run by a dedicated worker image; every rendered sub-request is re-checked
  by the SSRF guard.

Access to the tool is via a signed portal→crawler JWT handoff (`/start?token=…`);
there is no anonymous mode.

---

## 1. Prerequisites

| Path | Needs |
|---|---|
| Docker development | Docker + Docker Compose |
| No-Docker development | Python 3.13, Node 22 (for the frontend) |

The repository root holds `docker-compose.yml`; `backend/` and `frontend/` are
independent build contexts.

---

## 2. Quick start — Docker (recommended)

The frontend is built **outside** the stack and mounted in, so it must be built
**first** (see §4 for why).

```bash
# 1. Build the SPA — REQUIRED before starting the stack.
cd frontend
npm ci
npm run build          # produces frontend/dist/
cd ..

# 2. Start the full stack.
docker compose up --build
```

Then open **http://localhost:8080** (the nginx front door).

What Compose starts (`docker-compose.yml`):

| Service | Role | Notes |
|---|---|---|
| `postgres` | database | `postgres:16-alpine`, healthchecked |
| `redis` | Celery broker + cache/replay store | `redis:7-alpine`, healthchecked |
| `web` | gunicorn API + serving | runs `migrate` → `collectstatic` → gunicorn on `:8000` |
| `nginx` | front door | published on **`:8080`**; serves `/static/`, proxies the rest to `web` |
| `worker` | Celery worker | render-capable image (Playwright + Chromium) — runs the crawl pipeline |
| `beat` | Celery beat | periodic scheduler |

Notes verified against the compose file:

- **Migrations run automatically** on `web` startup (`python manage.py migrate` in
  its command) — you do not run them by hand for the Docker path.
- **Ports:** the app is reached through nginx at **`:8080`**; `web`'s `:8000` is also
  published for direct/`curl` access and the Vite dev proxy.
- **The `worker` image is heavy:** it builds `backend/Dockerfile.render`, which runs
  `playwright install --with-deps chromium` (browser binary + OS libraries). The
  first build is slow. The `web`/`beat` services use the lean base image and never
  render.
- `DJANGO_DEBUG` is `1` in the compose environment — this is a **development** stack.

### Lean/fast stack (no Chromium worker)

To skip the heavy render worker and run the pipeline inline in `web` (static crawl
only, no JS rendering — this is what CI uses for its routing check):

```bash
CELERY_TASK_ALWAYS_EAGER=1 docker compose up --build postgres redis web nginx
```

### Useful checks

```bash
curl http://localhost:8080/healthz          # db / redis / celery + crawler_version
docker compose logs -f web worker           # follow logs
docker compose down            # stop (add -v to also drop the db + static volumes)
```

---

## 3. Quick start — no Docker (SQLite)

When `POSTGRES_HOST` is unset, the backend uses a local SQLite file — no database
server required. Rendering is off by default (`RENDER_ENABLED=0`), so no Chromium
is needed for a basic run.

```bash
cd backend
python -m venv venv && source venv/bin/activate    # Windows: venv\Scripts\activate
pip install -r requirements-dev.txt                # includes runtime + test deps

python manage.py migrate                           # creates backend/db.sqlite3
CELERY_TASK_ALWAYS_EAGER=1 python manage.py runserver   # API on http://localhost:8000
```

`CELERY_TASK_ALWAYS_EAGER=1` runs the investigation pipeline **inline** (no separate
Celery worker/Redis broker needed for local development).

Frontend dev server (separate terminal), which proxies API calls to `:8000`:

```bash
cd frontend
npm ci
npm run dev            # Vite dev server on http://localhost:5173
```

Open **http://localhost:5173** and enter through a dev handoff URL (see §6).

> Redis: not required for the SQLite + eager path. Without `REDIS_URL` the app uses
> an in-process cache for the handoff replay store. A real deployment uses Redis.

---

## 4. Frontend build (ordering matters)

```bash
cd frontend
npm ci
npm run build          # tsc -b && vite build → frontend/dist/
```

`frontend/dist/` **must exist before the backend collects static assets or serves
the SPA shell**:

- `settings.STATICFILES_DIRS` points at `frontend/dist` (via `FRONTEND_DIST_DIR`),
  and `web`'s `collectstatic` gathers that bundle into the nginx-served volume.
- `gateway.spa_index` reads `frontend/dist/index.html` to serve the app shell; if it
  is missing it returns **503 "Frontend not built. Run `npm run build` in
  frontend/."**

In Docker, `./frontend/dist` is mounted read-only into `web` as the collectstatic
source, so a missing/stale build shows up as an unstyled or 503 app. After changing
the frontend, rebuild and refresh the static volume:

```bash
cd frontend && npm run build && cd ..
docker compose exec web python manage.py collectstatic --noinput
```

---

## 5. Running the tests

All commands run in `backend/` (mirrors `.github/workflows/ci.yml`).

```bash
cd backend
pip install -r requirements-dev.txt

# Full suite on SQLite (fast, no DB server). Live-network tests are excluded by default.
CELERY_TASK_ALWAYS_EAGER=1 pytest

# Full suite on PostgreSQL (the deployed engine) — needs a reachable Postgres:
CELERY_TASK_ALWAYS_EAGER=1 POSTGRES_HOST=localhost POSTGRES_DB=crawler \
  POSTGRES_USER=crawler POSTGRES_PASSWORD=crawler pytest

# A single file or test:
pytest investigations/tests/test_phase_sec_throttle.py
pytest investigations/tests/test_phase8_api.py::test_full_create_poll_fetch_flow

# Lint, Django system checks, migration drift:
ruff check .
python manage.py check
python manage.py makemigrations --check --dry-run
```

Notes:

- The default config excludes live-network tests (`addopts = -m 'not live'`); run
  them explicitly with `pytest -m live`.
- To run the Postgres suite without a local Postgres, use a one-off Compose
  container (does not disturb a running stack):
  ```bash
  docker compose run --rm --no-deps web \
    sh -c "pip install -q -r requirements-dev.txt && pytest"
  ```
- CI runs the SQLite suite, the PostgreSQL suite, the frontend build, and an
  end-to-end nginx routing check on every push.

---

## 6. Development authentication

The only way to a session in any environment is the signed portal handoff. For
local work there are two **development-only** aids.

### Dev handoff token (`create_handoff_token`)

Mint a real, correctly-signed handoff JWT and get a ready-to-open `/start` URL:

```bash
cd backend
python manage.py create_handoff_token \
  --officer-id off-1 --officer-email dev@example.test --merchant-id m-1 \
  --merchant-url https://merchant.example
```

It prints a URL like `http://localhost:5173/start?token=…` (under `DEBUG` it targets
the Vite dev origin so the session cookie applies). The token is single-use and
expires in 120 seconds — open it promptly. This is a management command with no HTTP
surface and it **refuses to run** unless `DJANGO_DEBUG=1` (or, for a staging box,
`ALLOW_DEV_TOKEN_MINTING=1`). It signs with the same secret/claims the real
verification enforces — a faithful portal simulation, not a bypass.

### Dev session bypass (`DEV_AUTH_BYPASS_ENABLED`)

```bash
DEV_AUTH_BYPASS_ENABLED=1 CELERY_TASK_ALWAYS_EAGER=1 python manage.py runserver
```

When set, a request without a verified session resolves to a placeholder dev
identity, so local testing does not race the 120s token window. Every activation
logs loudly (`security.dev_bypass`).

> **These are development/staging aids only — never a production authentication
> mechanism.** The bypass defaults **off**, and enabling it with `DEBUG=False` is a
> **boot failure** (`gateway.E001`). It touches only the session/identity check — it
> never weakens the handoff verification or the Origin lockdown.

---

## 7. Configuration (environment variables)

Copy `backend/.env.example` to `backend/.env` for local non-Docker runs; Compose
sets its own values. Key variables (see `backend/config/settings.py` for the full
set and defaults):

| Variable | Purpose | Dev default |
|---|---|---|
| `DJANGO_DEBUG` | debug mode | `1` |
| `DJANGO_SECRET_KEY` | Django signing key | insecure dev default |
| `DJANGO_ALLOWED_HOSTS` | allowed Host headers | `localhost,127.0.0.1` |
| `POSTGRES_HOST` | use Postgres when set; else SQLite | unset → SQLite |
| `REDIS_URL` | Celery broker + cache/replay store | `redis://localhost:6379/0` |
| `CELERY_TASK_ALWAYS_EAGER` | run the pipeline inline (no worker) | `0` |
| `RENDER_ENABLED` / `RENDER_MAX_CONCURRENCY` | JS rendering + its cap | `0` / `2` |
| `INVESTIGATE_THROTTLE_RATE` | per-officer admission rate on `POST /investigate/` | `30/min` |
| `PORTAL_ORIGIN` | the portal's origin (CORS allowlist) | portal URL |
| `CRAWLER_ORIGIN` / `CRAWLER_ORIGINS` | the crawler's own origin(s) — Origin lockdown + CSRF trust | localhost (dev) |
| `JWT_HANDOFF_SECRET` | shared handoff-signing secret | insecure dev default |
| `DEV_AUTH_BYPASS_ENABLED` | dev-only session bypass (§6) | `0` |
| `ALLOW_DEV_TOKEN_MINTING` | allow `create_handoff_token` on a staging box | `0` |

---

## 8. Production security configuration

Production runs with `DJANGO_DEBUG=0`, and two settings are **enforced at
startup** by Django system checks — the app refuses to boot if they are unsafe, so
a misconfiguration can never silently reach production:

### `CRAWLER_ORIGINS` — `gateway.E002`

Set it to the crawler's real public origin(s), comma-separated
(e.g. `https://crawler.internalportal.com`). With `DEBUG=False`, a **localhost**
origin (`localhost`, `127.0.0.1`, `0.0.0.0`, `::1`) or an **empty** value is a boot
failure — a localhost own-origin in production points the Origin lockdown / CSRF
trust at an address no real browser sends.

### `JWT_HANDOFF_SECRET` — `gateway.E003`

Set it to a real secret shared only with the portal. With `DEBUG=False`, the known
insecure development default (or an empty value) is a boot failure — a guessable
handoff secret would let anyone forge an officer session. (The check compares
against the default without ever printing the secret.)

Also set for production, per `settings.py`: `DJANGO_SECRET_KEY`,
`DJANGO_ALLOWED_HOSTS`, `PORTAL_ORIGIN`, and `SESSION_COOKIE_SECURE=1`. Leave
`DEV_AUTH_BYPASS_ENABLED` and `ALLOW_DEV_TOKEN_MINTING` unset.

---

## 9. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| App loads unstyled, or 503 "Frontend not built" | `frontend/dist` missing/stale — run `npm run build` (§4), then `collectstatic`. |
| `/static/...` 404 through nginx | `collectstatic` hasn't run or the static volume is empty — `docker compose exec web python manage.py collectstatic --noinput`. |
| Submitted investigation never leaves "pending" | No worker running and not eager — start the `worker` service, or run with `CELERY_TASK_ALWAYS_EAGER=1`. |
| `/start` link says "expired or invalid" | Handoff token is single-use and lasts 120s — mint a fresh one (§6). |
| Boot fails with `gateway.E001/E002/E003` | A dev-only flag or unsafe default reached `DEBUG=False` — see §6 and §8. The error message names the variable to fix. |
| `pytest` hangs locally | It's trying to reach Postgres — unset `POSTGRES_HOST` to use SQLite, or run the one-off Compose container (§5). |
