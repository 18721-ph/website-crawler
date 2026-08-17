"""Test helper: mint a real, valid handoff JWT. Using the actual signing path
(not a bypass) so tests exercise the same verification production does."""

import time
import uuid

import jwt
from django.conf import settings


def mint_handoff_token(*, officer_id="officer-7", officer_email="officer@portal.test",
                       merchant_id="m-100", merchant_url="", ttl=120, secret=None,
                       **overrides) -> str:
    now = int(time.time())
    claims = {
        "iss": settings.JWT_HANDOFF_ISSUER,
        "aud": settings.JWT_HANDOFF_AUDIENCE,
        "iat": now, "exp": now + ttl, "jti": str(uuid.uuid4()),
        "officer_id": officer_id, "officer_email": officer_email,
        "merchant_id": merchant_id, "merchant_url": merchant_url,
    }
    claims.update(overrides)
    return jwt.encode(claims, secret or settings.JWT_HANDOFF_SECRET, algorithm="HS256")
