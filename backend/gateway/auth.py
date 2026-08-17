"""
Portal → crawler handoff authentication (api-contract §1.2).

The signed JWT is the ONLY way to obtain an authenticated officer session.
There is no anonymous mode and no dev bypass: if verification fails for any
reason, no session is created. Verification enforces, exactly as documented:

  * HS256 signature against the shared secret
  * iss == JWT_HANDOFF_ISSUER, aud == JWT_HANDOFF_AUDIENCE  (both required)
  * exp / iat with ±30s leeway (120s TTL is the portal's concern)
  * jti single-use — a second presentation of the same token is rejected
    (replay protection), tracked in the cache with a TTL past the token's.

Error messages never reveal WHICH check failed (contract §1.3).
"""

import logging

import jwt
from django.conf import settings
from django.core.cache import cache

logger = logging.getLogger("gateway.auth")
# Its appearance in any production log stream is an incident (docs/observability.md).
_bypass_log = logging.getLogger("security.dev_bypass")

# Placeholder identity used by the dev-only session bypass — the same shape the
# pre-Phase-9 code used, so audit logging / attribution behave consistently.
DEV_OFFICER_ID = "dev-officer-unauthenticated"

SESSION_OFFICER_ID = "officer_id"
SESSION_OFFICER_EMAIL = "officer_email"
SESSION_MERCHANT_ID = "merchant_id"
SESSION_MERCHANT_URL = "merchant_url"

REQUIRED_CLAIMS = ("iss", "aud", "iat", "exp", "jti", "officer_id", "merchant_id")
_JTI_TTL = 120 + settings.JWT_HANDOFF_LEEWAY + 5  # token TTL + skew + margin


class HandoffError(Exception):
    """Any handoff verification failure. The caller shows a single generic
    'link expired or invalid' page — never the specific reason."""


def verify_handoff_token(token: str) -> dict:
    """Return the validated claims, or raise HandoffError. Enforces signature,
    iss, aud, exp/iat, required claims, and single-use jti."""
    if not token:
        raise HandoffError("missing token")
    try:
        claims = jwt.decode(
            token,
            settings.JWT_HANDOFF_SECRET,
            algorithms=["HS256"],
            audience=settings.JWT_HANDOFF_AUDIENCE,
            issuer=settings.JWT_HANDOFF_ISSUER,
            leeway=settings.JWT_HANDOFF_LEEWAY,
            options={"require": ["exp", "iat", "iss", "aud"]},
        )
    except jwt.InvalidTokenError as exc:  # signature, exp, aud, iss, malformed
        raise HandoffError(f"invalid token: {type(exc).__name__}") from exc

    missing = [c for c in REQUIRED_CLAIMS if c not in claims]
    if missing:
        raise HandoffError("missing required claims")

    # Single-use: cache.add is atomic set-if-absent; a second use fails it.
    jti_key = f"handoff_jti:{claims['jti']}"
    try:
        first_use = cache.add(jti_key, 1, timeout=_JTI_TTL)
    except Exception as exc:
        # The replay store is unreachable. A single-use guard that cannot CONFIRM
        # single-use must FAIL CLOSED — deny the handoff rather than risk a replay
        # slipping through. Broad catch is intentional: the failure surface is
        # backend-dependent (redis/memcache/…), and for a security control any
        # store error means "cannot verify → reject." Logged so Phase-10 alerting
        # can treat a jti-store outage as the operational signal it is.
        logger.error("handoff jti store unavailable; failing closed (denying "
                     "handoff): %s: %s", type(exc).__name__, exc)
        raise HandoffError("replay store unavailable") from exc
    if not first_use:
        raise HandoffError("token replay")

    return claims


def establish_session(request, claims: dict) -> None:
    """Bind the verified officer/merchant context to a fresh server-side session.
    The JWT is never reused as a session — this is the crawler's own cookie."""
    request.session.cycle_key()  # new session id on privilege grant
    request.session[SESSION_OFFICER_ID] = claims["officer_id"]
    request.session[SESSION_OFFICER_EMAIL] = claims.get("officer_email", "")
    request.session[SESSION_MERCHANT_ID] = claims["merchant_id"]
    request.session[SESSION_MERCHANT_URL] = claims.get("merchant_url") or ""


def dev_bypass_officer(request):
    """DEV-ONLY session bypass. When DEV_AUTH_BYPASS_ENABLED is set — only valid
    with DEBUG=True, enforced at boot by gateway.E001 — a request WITHOUT a
    verified officer session resolves to the placeholder dev identity. Returns
    the placeholder officer id, or None when the bypass is off or a real session
    already exists.

    Logs loudly on EVERY activation (`security.dev_bypass` → `dev_auth_bypass`).
    This touches ONLY the session/identity check — never /start's token
    verification and never the Origin lockdown (both still fully enforced)."""
    if request.session.get(SESSION_OFFICER_ID):
        return None  # a real handoff session — not a bypass
    if not getattr(settings, "DEV_AUTH_BYPASS_ENABLED", False):
        return None
    _bypass_log.warning("dev_auth_bypass", extra={"path": request.path})
    return DEV_OFFICER_ID


def current_officer(request):
    """(officer_id, merchant_id) from the verified session. With the dev bypass
    enabled (DEBUG-only), a session-less request resolves to the placeholder dev
    officer instead of (None, None) — see dev_bypass_officer."""
    officer_id = request.session.get(SESSION_OFFICER_ID)
    if officer_id is None:
        officer_id = dev_bypass_officer(request)
    return officer_id, request.session.get(SESSION_MERCHANT_ID)
