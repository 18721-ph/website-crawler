"""
Security remediation — gateway.E003 production guard for JWT_HANDOFF_SECRET.

A production deployment (DEBUG=False) must not silently run with the known
insecure development default handoff secret (or an empty one) — a guessable
shared secret would let anyone forge a handoff token and obtain an officer
session. Development (DEBUG=True) keeps the fallback. Configuration validation
only: token minting/verification/replay are untouched (covered elsewhere).

The check must never expose the configured secret value anywhere.
"""


from gateway.checks import jwt_handoff_secret_production_check

INSECURE_DEFAULT = "dev-shared-secret-change-me-in-any-deployed-environment"
REAL_SECRET = "R3al-pr0duction-s3cret-not-the-default-xyz"


# --- development: never blocked --------------------------------------------

def test_debug_true_with_default_secret_is_valid(settings):
    settings.DEBUG = True
    settings.JWT_HANDOFF_SECRET = INSECURE_DEFAULT
    assert jwt_handoff_secret_production_check(None) == []


def test_debug_true_with_empty_secret_is_valid(settings):
    settings.DEBUG = True
    settings.JWT_HANDOFF_SECRET = ""
    assert jwt_handoff_secret_production_check(None) == []


# --- production: real secret passes -----------------------------------------

def test_debug_false_with_real_secret_passes(settings):
    settings.DEBUG = False
    settings.JWT_HANDOFF_SECRET = REAL_SECRET
    assert jwt_handoff_secret_production_check(None) == []


# --- production: insecure default / empty fails clearly ---------------------

def test_debug_false_with_insecure_default_fails(settings):
    settings.DEBUG = False
    settings.JWT_HANDOFF_SECRET = INSECURE_DEFAULT
    errors = jwt_handoff_secret_production_check(None)
    assert [e.id for e in errors] == ["gateway.E003"]


def test_debug_false_with_empty_secret_fails(settings):
    """Empty resolves to no real secret — rejected separately from the default."""
    settings.DEBUG = False
    settings.JWT_HANDOFF_SECRET = ""
    errors = jwt_handoff_secret_production_check(None)
    assert [e.id for e in errors] == ["gateway.E003"]
    assert "empty" in errors[0].msg


def test_error_names_the_variable(settings):
    settings.DEBUG = False
    settings.JWT_HANDOFF_SECRET = INSECURE_DEFAULT
    errors = jwt_handoff_secret_production_check(None)
    assert "JWT_HANDOFF_SECRET" in errors[0].msg


def test_error_never_exposes_the_configured_secret(settings):
    """The message must describe the value as 'the insecure development default',
    never print the secret itself — check both the message and the hint, and for
    a real (rejected? no — real passes) and default value."""
    settings.DEBUG = False
    settings.JWT_HANDOFF_SECRET = INSECURE_DEFAULT
    errors = jwt_handoff_secret_production_check(None)
    blob = errors[0].msg + " " + (errors[0].hint or "")
    assert INSECURE_DEFAULT not in blob        # the actual value is never printed


def test_effective_default_from_settings_is_what_the_check_compares(settings):
    """Pin that the named constant the check compares against IS the effective
    development fallback — so the guard can never drift from the real default."""
    assert settings.INSECURE_DEFAULT_JWT_HANDOFF_SECRET == INSECURE_DEFAULT
