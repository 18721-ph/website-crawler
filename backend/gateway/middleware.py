"""
Origin/Referer defense-in-depth (Part C).

A cheap SECOND layer on state-changing endpoints — never a replacement for the
JWT handoff or Django's CSRF. If an Origin (or, failing that, Referer) header is
present on a POST/PUT/PATCH/DELETE and does NOT match the portal or the crawler's
own origin, reject it. A missing header is not rejected here (native redirects
and some clients omit it); the JWT + CSRF layers still apply.
"""

from urllib.parse import urlsplit

from django.conf import settings
from django.http import JsonResponse

UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


class OriginCheckMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response
        # The portal plus EVERY configured crawler own-origin (nginx front door
        # and/or a direct/dev origin) — H1 may add an entry origin without
        # dropping a still-valid one.
        self.allowed = {_origin(settings.PORTAL_ORIGIN)} | {
            _origin(o) for o in settings.CRAWLER_ORIGINS
        }

    def __call__(self, request):
        if request.method in UNSAFE_METHODS and request.path.startswith("/api/"):
            stated = _stated_origin(request)
            if stated is not None and stated not in self.allowed:
                return JsonResponse(
                    {"error": {"code": "origin_rejected",
                               "message": "Request origin is not permitted."}},
                    status=403,
                )
        return self.get_response(request)


def _origin(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}".lower()


def _stated_origin(request):
    origin = request.headers.get("Origin")
    if origin:
        return origin.lower()
    referer = request.headers.get("Referer")
    if referer:
        return _origin(referer)
    return None
