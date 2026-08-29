"""
Optional HTTP boundary for the crawler.

The real integration surface is `crawler.service.inspect_website` — call it
directly from portal code (a view, a Celery task, a management command). This
view exists so a portal that just wants an endpoint can mount `crawler.urls`
and get one.

AUTHORIZATION IS DELIBERATELY NOT IMPLEMENTED HERE. The crawler has no user
model and no sessions; the Merchant Onboarding Portal owns identity. The view
enforces that the integrator made an explicit choice: it refuses to serve
unless the deployment provides permission classes via the
CRAWLER_API_PERMISSION_CLASSES setting (dotted paths to DRF permission
classes) — there is no anonymous default.

The inspection runs synchronously in the request (20s-3min). If your gateway
timeout is shorter, call inspect_website from your own background worker
instead of mounting this view.
"""

from django.conf import settings
from django.utils.module_loading import import_string
from rest_framework import status
from rest_framework.response import Response
from rest_framework.views import APIView

from .net.guard import URLValidationError
from .service import inspect_website


def _configured_permissions():
    paths = getattr(settings, "CRAWLER_API_PERMISSION_CLASSES", None)
    if not paths:
        raise RuntimeError(
            "crawler.views.InspectView requires CRAWLER_API_PERMISSION_CLASSES "
            "(a list of dotted DRF permission-class paths) in settings. The "
            "crawler does not ship authorization — the integrating portal must "
            "supply it, or call crawler.service.inspect_website directly."
        )
    return [import_string(p) for p in paths]


class InspectView(APIView):
    """POST {"url": "<merchant website>"} -> the transient inspection result."""

    def get_permissions(self):
        return [cls() for cls in _configured_permissions()]

    def post(self, request):
        url = (request.data or {}).get("url")
        if not url or not isinstance(url, str):
            return Response(
                {"error": {"code": "invalid_request",
                           "message": "Body must include a 'url' string."}},
                status=status.HTTP_400_BAD_REQUEST,
            )
        try:
            result = inspect_website(url)
        except URLValidationError as exc:
            return Response(
                {"error": {"code": "invalid_url", "message": str(exc)}},
                status=status.HTTP_400_BAD_REQUEST,
            )
        return Response(result, status=status.HTTP_200_OK)
