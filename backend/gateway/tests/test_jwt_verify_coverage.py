"""
Security remediation (Phase 6D) — explicit unit coverage for verify_handoff_token.

The existing behaviour is considered CORRECT and is NOT modified. These tests pin,
at the function level, that a token failing each documented check is rejected with
HandoffError: expired, wrong audience, wrong issuer (the /start HTTP path already
covers these end-to-end; this adds direct unit coverage of the verifier itself).
"""

import pytest

from gateway.auth import HandoffError, verify_handoff_token
from gateway.testing import mint_handoff_token


@pytest.mark.parametrize("mutate, label", [
    (lambda: mint_handoff_token(ttl=-200), "expired"),               # beyond the 30s leeway
    (lambda: mint_handoff_token(aud="some-other-service"), "wrong_audience"),
    (lambda: mint_handoff_token(iss="evil-portal"), "wrong_issuer"),
])
def test_verify_rejects_bad_token(mutate, label):
    token = mutate()
    with pytest.raises(HandoffError):
        verify_handoff_token(token)


def test_verify_accepts_a_valid_token_positive_control():
    claims = verify_handoff_token(mint_handoff_token(officer_id="off-ok", merchant_id="m-ok"))
    assert claims["officer_id"] == "off-ok"
    assert claims["merchant_id"] == "m-ok"
