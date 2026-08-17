"""
Startup system checks for the gateway (registered in apps.ready()).

gateway.E001 makes the invalid "dev auth bypass on, DEBUG off" combination a
BOOT FAILURE — the app refuses to start at all (manage.py / runserver run system
checks before serving). This is the real enforcement: the decorator's runtime
condition is a second layer, but the guarantee is that this combination can
never be running in the first place.
"""

from django.conf import settings
from django.core.checks import Error, register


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
