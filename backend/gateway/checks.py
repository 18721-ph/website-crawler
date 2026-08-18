"""
Startup system checks for the gateway (registered in apps.ready()).

gateway.E001 makes the invalid "dev auth bypass on, DEBUG off" combination a
BOOT FAILURE — the app refuses to start at all (manage.py / runserver run system
checks before serving). This is the real enforcement: the decorator's runtime
condition is a second layer, but the guarantee is that this combination can
never be running in the first place.

gateway.E002 makes a production deployment (DEBUG=False) refuse to boot if it
would silently inherit the localhost CRAWLER_ORIGINS development default — a
localhost own-origin in production means the Origin lockdown / CSRF trust is
pointed at an address no real browser will send, i.e. effectively misconfigured.

gateway.E003 makes a production deployment refuse to boot if JWT_HANDOFF_SECRET
is still the known insecure development default (or empty) — a guessable shared
secret would let anyone forge a handoff token and obtain an officer session.
This is configuration validation only: it never touches minting, verification,
claims, replay, or the JTI store.
"""

from urllib.parse import urlsplit

from django.conf import settings
from django.core.checks import Error, register

# Hosts that are only ever valid as a DEVELOPMENT own-origin. A production
# CRAWLER_ORIGINS must be the crawler's real public origin(s), never these.
_LOCAL_ONLY_HOSTS = {"localhost", "127.0.0.1", "0.0.0.0", "::1"}


@register()
def dev_auth_bypass_check(app_configs, **kwargs):
    if getattr(settings, "DEV_AUTH_BYPASS_ENABLED", False) and not settings.DEBUG:
        return [
            Error(
                "DEV_AUTH_BYPASS_ENABLED is set while DEBUG=False. "
                "This combination is never valid.",
                hint="Unset DEV_AUTH_BYPASS_ENABLED, or this deployment "
                     "is misconfigured as a production environment with "
                     "debug flags — investigate immediately.",
                id="gateway.E001",
            )
        ]
    return []


@register()
def crawler_origins_production_check(app_configs, **kwargs):
    """Under DEBUG=False, CRAWLER_ORIGINS must be real public origin(s) — not the
    localhost development default and not empty. DEBUG=True is untouched, so the
    local/dev workflow (localhost origins) keeps working. Only CRAWLER_ORIGINS is
    inspected; CORS/CSRF wiring is not changed."""
    if settings.DEBUG:
        return []
    origins = list(getattr(settings, "CRAWLER_ORIGINS", []) or [])
    localhost_origins = [o for o in origins
                         if (urlsplit(o).hostname or "").lower() in _LOCAL_ONLY_HOSTS]
    if not origins or localhost_origins:
        detail = ("is empty" if not origins
                  else f"contains localhost/development origin(s) {localhost_origins}")
        return [
            Error(
                f"CRAWLER_ORIGINS {detail} while DEBUG=False.",
                hint="Set the CRAWLER_ORIGINS environment variable to the crawler's "
                     "real public origin(s), comma-separated, e.g. "
                     "'https://crawler.internalportal.com'. The localhost default is "
                     "for development only and must never be inherited in production.",
                id="gateway.E002",
            )
        ]
    return []


@register()
def jwt_handoff_secret_production_check(app_configs, **kwargs):
    """Under DEBUG=False, JWT_HANDOFF_SECRET must be a real configured secret — not
    the insecure development default and not empty. DEBUG=True keeps the dev
    fallback valid. Compares the EFFECTIVE setting against the named default
    constant (no drift); the secret value itself is NEVER read into the message."""
    if settings.DEBUG:
        return []
    secret = getattr(settings, "JWT_HANDOFF_SECRET", "") or ""
    insecure_default = getattr(settings, "INSECURE_DEFAULT_JWT_HANDOFF_SECRET", None)
    if not secret:
        detail = "is empty"
    elif secret == insecure_default:
        detail = "is set to the insecure development default"
    else:
        return []
    return [
        Error(
            f"JWT_HANDOFF_SECRET {detail} while DEBUG=False.",
            hint="Set the JWT_HANDOFF_SECRET environment variable to a real, secret "
                 "value shared only with the portal. The development default is "
                 "publicly known and must never be used in a deployed environment.",
            id="gateway.E003",
        )
    ]
