"""
Django settings for the Merchant Website Crawler — the KYC merchant-vetting service.

Phase 1 skeleton: env-driven config, PostgreSQL + Redis + Celery.
Falls back to SQLite when POSTGRES_HOST is unset so tests/CI can run
without a database server.
"""

import os
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")

SECRET_KEY = os.environ.get(
    "DJANGO_SECRET_KEY",
    "dev-only-insecure-key-replace-in-any-deployed-environment",
)

DEBUG = os.environ.get("DJANGO_DEBUG", "1") == "1"

# Only the crawler's OWN subdomain — the app must not answer arbitrary Host
# headers even if another domain is pointed at the same server (Part C).
ALLOWED_HOSTS = os.environ.get("DJANGO_ALLOWED_HOSTS", "localhost,127.0.0.1").split(",")

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "corsheaders",
    "rest_framework",
    "investigations",
    "gateway",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "corsheaders.middleware.CorsMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
    # Defense-in-depth Origin/Referer check on state-changing endpoints (Part C).
    "gateway.middleware.OriginCheckMiddleware",
]

ROOT_URLCONF = "config.urls"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
            ],
        },
    },
]

WSGI_APPLICATION = "config.wsgi.application"

# Database: PostgreSQL when POSTGRES_HOST is set (docker-compose), SQLite otherwise
# (local quick-start, CI unit tests).
if os.environ.get("POSTGRES_HOST"):
    DATABASES = {
        "default": {
            "ENGINE": "django.db.backends.postgresql",
            "NAME": os.environ.get("POSTGRES_DB", "crawler"),
            "USER": os.environ.get("POSTGRES_USER", "crawler"),
            "PASSWORD": os.environ.get("POSTGRES_PASSWORD", "crawler"),
            "HOST": os.environ["POSTGRES_HOST"],
            "PORT": os.environ.get("POSTGRES_PORT", "5432"),
        }
    }
else:
    DATABASES = {
        "default": {
            "ENGINE": "django.db.backends.sqlite3",
            "NAME": BASE_DIR / "db.sqlite3",
        }
    }

AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator"},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
]

LANGUAGE_CODE = "en-us"
TIME_ZONE = "UTC"
USE_I18N = True
USE_TZ = True

STATIC_URL = "static/"
# The built React SPA lives at repo-root/frontend/dist — a SIBLING of backend/,
# so it is BASE_DIR.parent (not BASE_DIR) after the backend/frontend split.
# In the container only ./backend is mounted as /app, so FRONTEND_DIST_DIR
# overrides to the separately-mounted dist path (see docker-compose). Present
# only after `npm run build`. gateway.views.spa_index serves its index.html.
FRONTEND_DIST = Path(os.environ.get("FRONTEND_DIST_DIR", BASE_DIR.parent / "frontend" / "dist"))
STATICFILES_DIRS = [FRONTEND_DIST] if FRONTEND_DIST.exists() else []
# H1 — production serving shape. `collectstatic` gathers the SPA bundle (from
# STATICFILES_DIRS) PLUS Django admin/DRF assets into STATIC_ROOT, which nginx
# serves directly (see nginx/nginx.conf). runserver auto-serves /static/ in dev;
# gunicorn does NOT, so this is what makes /static/ work in the deployed shape.
STATIC_ROOT = os.environ.get("STATIC_ROOT_DIR", str(BASE_DIR / "staticfiles"))

DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

# Request admission throttle (security remediation Phase 2). Per-officer rate on
# the EXPENSIVE investigation entry point (POST /api/v1/investigate/) — applied
# ONLY to InvestigateView, never globally, and entirely separate from the outbound
# per-domain politeness limiter (net/fetch.redis_rate_limit). DRF rate format
# "<n>/<period>"; env-overridable. 30/min is a conservative operational starting
# point, not a fixed security invariant.
INVESTIGATE_THROTTLE_RATE = os.environ.get("INVESTIGATE_THROTTLE_RATE", "30/min")

REST_FRAMEWORK = {
    "DEFAULT_RENDERER_CLASSES": ["rest_framework.renderers.JSONRenderer"],
    "DEFAULT_PARSER_CLASSES": ["rest_framework.parsers.JSONParser"],
    # The officer identity gate is the session-key check in each view (Phase 9),
    # backed by SameSite=Lax cookies, the Origin-check middleware, and the CORS
    # allowlist. No DRF auth/permission layer on top — keep the gate explicit and
    # in one place rather than split across DRF's implicit CSRF behavior.
    "DEFAULT_AUTHENTICATION_CLASSES": [],
    "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.AllowAny"],
    # No global throttle class — InvestigateView opts in via throttle_classes.
    # Only the rate table is declared (SimpleRateThrottle reads it by scope).
    "DEFAULT_THROTTLE_RATES": {"investigate": INVESTIGATE_THROTTLE_RATE},
}

# --- Celery ---------------------------------------------------------------
REDIS_URL = os.environ.get("REDIS_URL", "redis://localhost:6379/0")
CELERY_BROKER_URL = REDIS_URL
CELERY_RESULT_BACKEND = REDIS_URL
CELERY_TASK_ALWAYS_EAGER = os.environ.get("CELERY_TASK_ALWAYS_EAGER", "0") == "1"
CELERY_TASK_EAGER_PROPAGATES = True
CELERY_TASK_TIME_LIMIT = 60 * 30  # hard ceiling; real per-module budgets come in Phase 2+

# --- Investigation cache (Phase 8) ---------------------------------------
# Skip re-investigating the same registrable domain within this window unless
# the request sets force=true. Contract §2.1 / fix-5: a cache hit returns the
# ORIGINAL investigation_id and creates no new record.
INVESTIGATION_CACHE_HOURS = int(os.environ.get("INVESTIGATION_CACHE_HOURS", "24"))

# --- Cache framework (Phase 9: JWT jti single-use / replay store) --------
# Redis in deployment, in-process locmem in tests/local. Used for the handoff
# token's jti replay guard, so it degrades to per-process without a broker.
if os.environ.get("REDIS_URL"):
    CACHES = {
        "default": {
            "BACKEND": "django.core.cache.backends.redis.RedisCache",
            "LOCATION": os.environ["REDIS_URL"],
        }
    }
else:
    CACHES = {"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}}

# --- Origin lockdown (Phase 9 Part C) ------------------------------------
# The portal's real origin — a CONFIG value, never hardcoded. The crawler's own
# origin(s) for its own forms/session.
PORTAL_ORIGIN = os.environ.get("PORTAL_ORIGIN", "https://portal.internalportal.com")
CRAWLER_ORIGIN = os.environ.get("CRAWLER_ORIGIN", "http://localhost:8000")
# The crawler's accepted own-origins (Origin lockdown + CSRF trust). Multi-valued
# so a deployment can front the app with nginx (a new entry origin) WITHOUT
# dropping a still-valid direct/dev origin during the transition — the exact kind
# of silent origin/routing breakage H1 must avoid. Comma-separated; defaults to
# the single CRAWLER_ORIGIN, so existing single-origin behaviour is unchanged.
CRAWLER_ORIGINS = [o.strip() for o in
                   os.environ.get("CRAWLER_ORIGINS", CRAWLER_ORIGIN).split(",")
                   if o.strip()]
# Dev-only display value: the Vite dev-server origin the browser actually uses
# (the proxy makes the session cookie apply there). Used ONLY by the
# create_handoff_token command to print a directly-clickable URL under DEBUG.
# Not part of CORS/session/origin enforcement — purely cosmetic for the dev tool.
VITE_DEV_ORIGIN = os.environ.get("VITE_DEV_ORIGIN", "http://localhost:5173")

# CORS: allow ONLY the portal origin to call our API via fetch/XHR. No wildcard,
# no speculative subdomain regex.
CORS_ALLOWED_ORIGINS = [PORTAL_ORIGIN]
CORS_ALLOW_CREDENTIALS = True

# CSRF trust: the crawler's OWN origin(s) only (its own forms). The portal's
# origin is NOT added — the JWT handoff covers the redirect and needs no CSRF trust.
CSRF_TRUSTED_ORIGINS = CRAWLER_ORIGINS

# Session cookie hardening (api-contract §1.4).
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
SESSION_COOKIE_SECURE = os.environ.get("SESSION_COOKIE_SECURE", "0") == "1"
SESSION_COOKIE_AGE = 8 * 60 * 60  # 8h idle, per contract

# --- JWT handoff (Phase 9 Part C / api-contract §1.2) --------------------
# The insecure DEVELOPMENT fallback for the handoff secret. Named so the
# gateway.E003 production check can compare against the EXACT effective value
# without drift. NEVER valid in any deployed (DEBUG=False) environment.
INSECURE_DEFAULT_JWT_HANDOFF_SECRET = "dev-shared-secret-change-me-in-any-deployed-environment"
JWT_HANDOFF_SECRET = os.environ.get(
    "JWT_HANDOFF_SECRET", INSECURE_DEFAULT_JWT_HANDOFF_SECRET)
JWT_HANDOFF_ISSUER = os.environ.get("JWT_HANDOFF_ISSUER", "merchant-portal")
JWT_HANDOFF_AUDIENCE = os.environ.get("JWT_HANDOFF_AUDIENCE", "crawler-service")
JWT_HANDOFF_LEEWAY = 30  # ±30s clock skew (contract §1.2)

# Dev/staging-only: allows the `create_handoff_token` management command to mint
# a valid handoff JWT for testing the /start flow. Defaults OFF. Production
# leaves this unset AND runs with DEBUG=False, so the command refuses to run.
# Set to "1" only in a staging env that needs to exercise the handoff without
# the real portal. NEVER set in a production settings/environment.
ALLOW_DEV_TOKEN_MINTING = os.environ.get("ALLOW_DEV_TOKEN_MINTING", "0") == "1"

# Dev-only session bypass: when set, a request without a verified officer session
# is granted a placeholder dev identity (so local testing doesn't race the 120s
# token window). Default OFF everywhere — opt-in only, never ambient. It is
# fully subordinate to DEBUG: enabling it with DEBUG=False is a BOOT FAILURE
# (gateway.E001 system check). It does NOT touch the handoff/token system or the
# Origin lockdown — only the session/identity check.
DEV_AUTH_BYPASS_ENABLED = os.environ.get("DEV_AUTH_BYPASS_ENABLED", "0") == "1"

# --- JS rendering (Phase 5 / H1) -----------------------------------------
# Opt-in headless-Chromium rendering for JS-heavy (near-empty-static) pages.
# OFF by default — a whole browser tab is far heavier (CPU/RAM) than a plain
# fetch, and it needs the Playwright browser binary installed in the image. When
# on, EVERY request the page makes is routed back through the SSRF guard +
# pinned transport (net/rendered_fetch). RENDER_MAX_CONCURRENCY caps concurrent
# renders PER PROCESS — deliberately much lower than the static-crawl worker
# figure (see docs/loadtest-baseline.md); set the render Celery queue's
# --concurrency to match it.
RENDER_ENABLED = os.environ.get("RENDER_ENABLED", "0") == "1"
RENDER_MAX_CONCURRENCY = int(os.environ.get("RENDER_MAX_CONCURRENCY", "2"))

# --- Structured logging + alerting (Phase 10) ----------------------------
# JSON logs in deployment (LOG_FORMAT=json), human-readable plain logs locally.
# `security.ssrf` is a DEDICATED logger for guard trips — a potential abuse
# signal worth alerting on by itself (docs/observability.md).
LOG_FORMAT = os.environ.get("LOG_FORMAT", "plain" if DEBUG else "json")
LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO")

LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {
        "json": {"()": "config.log.JsonFormatter"},
        "plain": {"format": "%(levelname)s %(name)s | %(message)s"},
    },
    "handlers": {
        "console": {"class": "logging.StreamHandler", "formatter": LOG_FORMAT},
    },
    "root": {"handlers": ["console"], "level": LOG_LEVEL},
    "loggers": {
        # Security events — SSRF guard trips (security.ssrf) and failed/abusive
        # handoffs (security.handoff). Alert on ANY event under `security`.
        "security": {"level": "WARNING", "handlers": ["console"], "propagate": False},
        "gateway.auth": {"level": "INFO", "handlers": ["console"], "propagate": False},
        "investigations": {"level": "INFO", "handlers": ["console"], "propagate": False},
    },
}

LOGIN_URL = "/handoff-required"
