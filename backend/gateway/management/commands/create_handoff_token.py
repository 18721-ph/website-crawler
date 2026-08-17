"""
DEV/STAGING-ONLY tool: mint a valid portal→crawler handoff JWT so the /start
flow (api-contract §1) can be tested before the real merchant portal exists.

This is a MANAGEMENT COMMAND on purpose — not a view, URL, or API endpoint —
so it has no HTTP surface and cannot be reached in a running deployment. On top
of that structural guarantee, it refuses to run at all unless DEBUG is on or
ALLOW_DEV_TOKEN_MINTING is explicitly set (both off in production).

It signs with the SAME secret/algorithm/claims that gateway.auth.verify_handoff_token
enforces, read from the SAME settings — a faithful portal simulation, not a
bypass of the real check.
"""

import json
import time
import uuid

import jwt
from django.conf import settings
from django.core.management.base import BaseCommand, CommandError


class Command(BaseCommand):
    help = ("Mint a valid handoff JWT for local/staging testing of /start. "
            "Refuses in production (DEBUG off and ALLOW_DEV_TOKEN_MINTING unset).")

    def add_arguments(self, parser):
        parser.add_argument("--officer-id", required=True)
        parser.add_argument("--officer-email", required=True)
        parser.add_argument("--merchant-id", required=True)
        parser.add_argument("--merchant-url", default="",
                            help="Optional; pre-fills the crawler's start form.")

    def handle(self, *args, **opts):
        # Structural refusal — never mint outside dev/staging. Loud, not a no-op.
        if not (settings.DEBUG or getattr(settings, "ALLOW_DEV_TOKEN_MINTING", False)):
            raise CommandError(
                "create_handoff_token is a DEV/STAGING-ONLY tool and refuses to run: "
                "DEBUG is False and ALLOW_DEV_TOKEN_MINTING is not set. It must never "
                "be usable in production. Run with DJANGO_DEBUG=1 locally, or set "
                "ALLOW_DEV_TOKEN_MINTING=1 in a staging environment that needs it.")

        now = int(time.time())
        claims = {
            "iss": settings.JWT_HANDOFF_ISSUER,
            "aud": settings.JWT_HANDOFF_AUDIENCE,
            "iat": now,
            "exp": now + 120,  # 120s TTL per api-contract §1.2
            "jti": str(uuid.uuid4()),  # fresh, single-use
            "officer_id": opts["officer_id"],
            "officer_email": opts["officer_email"],
            "merchant_id": opts["merchant_id"],
            "merchant_url": opts["merchant_url"],
        }
        token = jwt.encode(claims, settings.JWT_HANDOFF_SECRET, algorithm="HS256")
        # In local dev the browser hits the Vite dev-server origin (the proxy
        # makes the session cookie apply there), so print that URL — no manual
        # port-swapping. Outside DEBUG, unchanged: the crawler's own origin.
        origin = settings.VITE_DEV_ORIGIN if settings.DEBUG else settings.CRAWLER_ORIGIN
        url = f"{origin.rstrip('/')}/start?token={token}"

        self.stdout.write(self.style.SUCCESS("Handoff URL (open in a browser within 120s):"))
        self.stdout.write(url)
        self.stdout.write("")
        self.stdout.write("Raw token:")
        self.stdout.write(token)
        self.stdout.write("")
        self.stdout.write("Decoded claims:")
        self.stdout.write(json.dumps(claims, indent=2))
        self.stdout.write("")
        self.stdout.write(self.style.WARNING(
            f"Single-use (jti {claims['jti']}); expires in 120s at epoch {claims['exp']}."))
