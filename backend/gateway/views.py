"""
Gateway views — the JWT handoff endpoint, the handoff-failure/instruction pages,
and the SPA shell that serves the React frontend (frontend/dist). Page rendering
is entirely React; these views only handle auth handoff and serving the shell.
"""

import logging

from django.conf import settings
from django.http import HttpResponse
from django.shortcuts import redirect, render
from django.utils.html import escape

from .auth import (
    SESSION_MERCHANT_URL,
    SESSION_OFFICER_EMAIL,
    SESSION_OFFICER_ID,
    HandoffError,
    dev_bypass_officer,
    establish_session,
    verify_handoff_token,
)

_DIST_INDEX = settings.FRONTEND_DIST / "index.html"
_handoff_log = logging.getLogger("security.handoff")


def start(request):
    """The handoff landing (api-contract §1). Verify the token, exchange it for
    our own session, then redirect to the tool. On ANY failure: a generic 401
    page that never reveals which check failed (§1.3)."""
    try:
        claims = verify_handoff_token(request.GET.get("token", ""))
    except HandoffError as exc:
        # Log the reason (generic, never the token) — repeated replay/tamper/
        # expiry failures are an abuse signal worth alerting on. The user still
        # sees only the generic page.
        _handoff_log.warning("handoff_rejected", extra={"reason": str(exc)})
        return render(request, "gateway/handoff_error.html", status=401)
    establish_session(request, claims)
    return redirect("/")  # the React SPA, served by spa_index


def handoff_required(request):
    """Shown when a protected page is opened without a session — the tool has no
    anonymous mode; the officer must come through the portal button."""
    return render(request, "gateway/handoff_required.html",
                  {"portal_origin": settings.PORTAL_ORIGIN}, status=401)


def spa_index(request):
    """Serve the built React SPA (frontend/dist/index.html) for all non-API
    routes, gated by the handoff session. Officer/merchant context is injected
    as meta tags for display only — identity is the session, not the tags."""
    if not request.session.get(SESSION_OFFICER_ID) and not dev_bypass_officer(request):
        return redirect("gateway:handoff_required")
    try:
        html = _DIST_INDEX.read_text(encoding="utf-8")
    except FileNotFoundError:
        return HttpResponse(
            "Frontend not built. Run `npm run build` in frontend/.", status=503)
    email = escape(request.session.get(SESSION_OFFICER_EMAIL, ""))
    murl = escape(request.session.get(SESSION_MERCHANT_URL, ""))
    meta = (f'<meta name="officer-email" content="{email}">'
            f'<meta name="merchant-url" content="{murl}">')
    return HttpResponse(html.replace("</head>", meta + "</head>", 1))
