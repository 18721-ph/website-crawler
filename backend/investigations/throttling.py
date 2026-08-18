"""
Request-level admission throttle for the expensive investigation entry point.

This is DISTINCT from the outbound per-domain politeness limiter
(investigations/net/fetch.py :: redis_rate_limit): that one paces the crawler's
requests TO a target site; THIS one bounds how fast an authenticated officer may
ASK us to start investigations. The two are independent controls and neither
depends on the other. This throttle is applied ONLY to InvestigateView (POST
/api/v1/investigate/) via its `throttle_classes` — it is never global.

Keying: on the VERIFIED officer identity carried in the session, so each officer
gets an independent bucket — two officers behind the same NAT/IP are never merged
onto one bucket. The throttle deliberately does NOT authenticate: an
unauthenticated request has no session identity, so `get_cache_key` returns None
(SimpleRateThrottle then skips throttling for it) and the request falls through to
InvestigateView's existing `current_officer` gate, which returns the normal 401.
IP is intentionally NOT used as a fallback here — the expensive path is already
auth-gated, so unauthenticated requests are cheaply rejected without a throttle,
and IP-bucketing would violate the per-officer requirement.

Rate: read from settings.REST_FRAMEWORK['DEFAULT_THROTTLE_RATES']['investigate']
(env INVESTIGATE_THROTTLE_RATE) — never hard-coded here.

Redis-failure behavior is documented where this class is used and in the Phase 2
report: SimpleRateThrottle reads/writes the default cache with no try/except, so a
cache outage raises and the request is NOT admitted (fail-closed for admission).
The SSRF guard is separate and unaffected either way.
"""

from rest_framework.throttling import SimpleRateThrottle

from gateway.auth import SESSION_OFFICER_ID


class InvestigateOfficerThrottle(SimpleRateThrottle):
    scope = "investigate"

    def get_cache_key(self, request, view):
        session = getattr(request, "session", None)
        officer_id = session.get(SESSION_OFFICER_ID) if session is not None else None
        if not officer_id:
            # No verified officer identity → do not throttle here; the view's
            # current_officer gate returns the normal 401. The throttle must never
            # become an authentication mechanism or key unrelated callers onto a
            # shared IP bucket.
            return None
        return self.cache_format % {"scope": self.scope, "ident": officer_id}
