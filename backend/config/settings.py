"""
Development/test harness settings for the crawler app.

The crawler is a reusable Django APP (`crawler`), not a deployable service.
In production the Merchant Onboarding Portal adds "crawler" to its own
INSTALLED_APPS and supplies its own settings; this module exists only so the
test suite and local development have a Django context to run in.

The crawler reads exactly these settings (all optional, with safe defaults):

    RENDER_ENABLED                  bool  opt-in Playwright rendering (default off)
    RENDER_MAX_CONCURRENCY          int   concurrent renders per process (default 2)
    CRAWLER_API_PERMISSION_CLASSES  list  dotted DRF permission paths — REQUIRED
                                          only if you mount crawler.urls

It needs no database, no cache backend, no sessions, and no auth backend: the
crawler has no models and persists nothing.
"""

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

SECRET_KEY = os.environ.get(
    "DJANGO_SECRET_KEY",
    "dev-only-insecure-key-the-crawler-app-does-not-use-sessions-or-signing",
)

DEBUG = os.environ.get("DJANGO_DEBUG", "1") == "1"

ALLOWED_HOSTS = ["*"] if DEBUG else []

INSTALLED_APPS = [
    "rest_framework",
    "crawler",
]

MIDDLEWARE = [
    "django.middleware.common.CommonMiddleware",
]

ROOT_URLCONF = "config.urls"

# No models anywhere in this project; SQLite in-memory satisfies Django's
# requirement that a default database be configured without ever creating one.
DATABASES = {"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": ":memory:"}}

USE_TZ = True

DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

REST_FRAMEWORK = {
    "DEFAULT_RENDERER_CLASSES": ["rest_framework.renderers.JSONRenderer"],
    "DEFAULT_PARSER_CLASSES": ["rest_framework.parsers.JSONParser"],
    "DEFAULT_AUTHENTICATION_CLASSES": [],
    "UNAUTHENTICATED_USER": None,
}

# Test harness only: an AllowAny permission so the API tests can exercise the
# view. A real deployment must point this at the portal's own permission
# classes (see crawler/views.py) — never ship AllowAny.
CRAWLER_API_PERMISSION_CLASSES = ["rest_framework.permissions.AllowAny"]

# --- JS rendering (opt-in) -------------------------------------------------
# Headless-Chromium rendering for JS-heavy pages. OFF by default: a browser tab
# is far heavier than a plain fetch and needs the Playwright binary installed.
# When on, EVERY request the page makes is routed back through the SSRF guard +
# pinned transport (crawler/net/rendered_fetch.py).
RENDER_ENABLED = os.environ.get("RENDER_ENABLED", "0") == "1"
RENDER_MAX_CONCURRENCY = int(os.environ.get("RENDER_MAX_CONCURRENCY", "2"))

# --- Logging ----------------------------------------------------------------
# The crawler emits events on these loggers; the integrating deployment owns
# handlers/formatting/shipping. `security.ssrf` is the abuse signal worth
# alerting on. URLs are never logged in full by crawler code — hostnames only —
# and page content is never logged.
LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO")

LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {"plain": {"format": "%(levelname)s %(name)s | %(message)s"}},
    "handlers": {"console": {"class": "logging.StreamHandler", "formatter": "plain"}},
    "root": {"handlers": ["console"], "level": LOG_LEVEL},
    "loggers": {
        "security": {"level": "WARNING", "handlers": ["console"], "propagate": False},
        "crawler": {"level": LOG_LEVEL, "handlers": ["console"], "propagate": False},
    },
}
