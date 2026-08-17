"""
Phase 3 — SSLService (schema §4.3).

Connects to the guard-validated IP (same pinning rule as fetch.py — the
hostname is only SNI/verification material, never resolved here). Two-step
handshake: strict verification first; if the chain fails verification we
reconnect unverified purely to EXTRACT the certificate for the report —
the failure classification stands regardless.

Statuses: found (cert obtained, problems listed) | not_found (nothing
listening on the TLS port — confirmed absence) | error (could not check).
"""

import socket
import ssl as ssl_stdlib
from datetime import datetime, timezone

from cryptography import x509

from ..net.guard import resolve_public_addresses

HANDSHAKE_TIMEOUT = 8
WEAK_TLS_VERSIONS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}


def _handshake(ip: str, hostname: str, port: int, verify: bool):
    """Returns (der_cert_bytes, negotiated_tls_version). Split out for tests."""
    if verify:
        context = ssl_stdlib.create_default_context()
    else:
        context = ssl_stdlib.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl_stdlib.CERT_NONE
    with socket.create_connection((ip, port), timeout=HANDSHAKE_TIMEOUT) as sock:
        with context.wrap_socket(sock, server_hostname=hostname) as tls_sock:
            return tls_sock.getpeercert(binary_form=True), tls_sock.version()


def ssl_check(hostname: str, ip: str | None = None, port: int = 443) -> dict:
    if ip is None:
        ip = resolve_public_addresses(hostname)[0]

    problems: list[str] = []
    chain_valid = False
    der = None
    tls_version = None

    try:
        der, tls_version = _handshake(ip, hostname, port, verify=True)
        chain_valid = True
    except ssl_stdlib.SSLCertVerificationError as exc:
        reason = (getattr(exc, "verify_message", "") or str(exc)).lower()
        if "expired" in reason:
            problems.append("expired")
        if "self-signed" in reason or "self signed" in reason:
            problems.append("self_signed")
        if "hostname mismatch" in reason or "doesn't match" in reason:
            problems.append("hostname_mismatch")
        if not problems:
            problems.append("untrusted_chain")
        try:
            der, tls_version = _handshake(ip, hostname, port, verify=False)
        except (ssl_stdlib.SSLError, OSError):
            der = None
    except ssl_stdlib.SSLError as exc:
        return _error(f"TLS handshake failed: {exc}")
    except ConnectionRefusedError:
        # Confirmed: nothing listening on the TLS port.
        return {"status": "not_found", "issuer": None, "subject": None,
                "valid_from": None, "valid_until": None, "sans": [],
                "problems": [], "chain_valid": False}
    except (socket.timeout, TimeoutError) as exc:
        return _error(f"Connection timed out: {exc}")
    except OSError as exc:
        return _error(f"Connection failed: {exc}")

    if der is None:
        return _error("Certificate could not be retrieved for inspection.")

    cert = x509.load_der_x509_certificate(der)
    valid_until = cert.not_valid_after_utc
    if valid_until < datetime.now(timezone.utc) and "expired" not in problems:
        problems.append("expired")
    if tls_version in WEAK_TLS_VERSIONS:
        problems.append("weak_protocol")

    try:
        san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        sans = sorted(san_ext.value.get_values_for_type(x509.DNSName))
    except x509.ExtensionNotFound:
        sans = []

    return {
        "status": "found",
        "issuer": cert.issuer.rfc4514_string(),
        "subject": cert.subject.rfc4514_string(),
        "valid_from": cert.not_valid_before_utc.isoformat(),
        "valid_until": valid_until.isoformat(),
        "sans": sans,
        "problems": problems,
        "chain_valid": chain_valid,
    }


def _error(detail: str) -> dict:
    return {"status": "error", "issuer": None, "subject": None,
            "valid_from": None, "valid_until": None, "sans": [],
            "problems": [], "chain_valid": False, "error": detail[:200]}
