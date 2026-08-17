"""
Phase 3 — WhoisService: RDAP first, port-43 WHOIS fallback (schema §4.1).

RDAP queries go through safe_fetch (rdap.org is an outbound HTTP target like
any other). The WHOIS fallback opens a raw TCP socket, so it validates the
server address through the same guard before connecting — no outbound
connection in this codebase skips the SSRF check.

Statuses: found | redacted | not_found | error. GDPR-redacted records are
"redacted"/privacy_protected, never "missing" — absence of registrant data is
not absence of a registration.
"""

import json
import re
import socket
from datetime import datetime, timezone

from dateutil import parser as date_parser

from ..domain_utils import registrable_domain
from ..net.fetch import FetchError, safe_fetch
from ..net.guard import DNSResolutionError, resolve_public_addresses

RDAP_BASE = "https://rdap.org/domain/"
IANA_WHOIS = "whois.iana.org"
WHOIS_PORT = 43
WHOIS_TIMEOUT = 8
WHOIS_MAX_BYTES = 262_144

REDACTION_MARKERS = (
    "redacted for privacy", "redacted", "data protected", "privacy protect",
    "whoisguard", "domains by proxy", "identity protection", "gdpr",
)

NOT_FOUND_MARKERS = (
    "no match for", "not found", "no entries found", "no data found",
    "object does not exist", "domain not found",
)


def whois_lookup(hostname: str) -> dict:
    """Query the registrable domain (eTLD+1) directly — the PSL-based
    registrable_domain() replaces the old label-walk heuristic, so
    multi-label TLDs (example.co.uk) are handled correctly. Registries answer
    on the registrable domain; a subdomain query would just 404."""
    domain = registrable_domain(hostname)

    outcome = _rdap_query(domain)
    if outcome["status"] in ("found", "redacted"):
        return outcome
    rdap_errored = outcome["status"] == "error"

    # RDAP said not_found, or RDAP infrastructure failed: try classic WHOIS.
    fallback = _whois43_query(domain)
    if fallback["status"] == "error" and not rdap_errored:
        # WHOIS failed but RDAP conclusively found nothing: not_found stands.
        return _result("not_found", protocol="rdap")
    return fallback


# --- RDAP -------------------------------------------------------------------

def _rdap_query(domain: str) -> dict:
    try:
        res = safe_fetch(RDAP_BASE + domain, max_bytes=524_288)
    except FetchError:
        return _result("error", protocol="rdap")
    if res.status_code == 404:
        return _result("not_found", protocol="rdap")
    if res.status_code != 200:
        return _result("error", protocol="rdap")
    try:
        data = json.loads(res.content.decode("utf-8", errors="replace"))
    except (json.JSONDecodeError, ValueError):
        return _result("error", protocol="rdap")

    events = {e.get("eventAction"): e.get("eventDate")
              for e in data.get("events", [])}
    registration = _iso(events.get("registration"))
    expiry = _iso(events.get("expiration"))
    updated = _iso(events.get("last changed"))

    registrar = None
    for entity in data.get("entities", []):
        if "registrar" in (entity.get("roles") or []):
            registrar = _vcard_fn(entity)
            break

    nameservers = sorted(
        ns["ldhName"].lower().rstrip(".")
        for ns in data.get("nameservers", []) if ns.get("ldhName")
    )

    blob = json.dumps(data).lower()
    privacy = any(marker in blob for marker in REDACTION_MARKERS)

    has_substance = any([registration, expiry, registrar, nameservers])
    status = "found" if has_substance else ("redacted" if privacy else "found")

    return _result(
        status, protocol="rdap", registration=registration, updated=updated,
        expiry=expiry, registrar=registrar, nameservers=nameservers,
        privacy=privacy,
    )


def _vcard_fn(entity: dict):
    try:
        for item in entity["vcardArray"][1]:
            if item[0] == "fn":
                return item[3]
    except (KeyError, IndexError, TypeError):
        pass
    return None


# --- classic WHOIS (port 43) ------------------------------------------------

def _whois43_query(domain: str) -> dict:
    try:
        text = _query_server(IANA_WHOIS, domain)
        referral = re.search(r"refer:\s*(\S+)", text)
        if referral:
            text = _query_server(referral.group(1), domain)
    except (DNSResolutionError, OSError) as exc:
        return _result("error", protocol="whois", raw=str(exc)[:200])

    lowered = text.lower()
    if any(marker in lowered for marker in NOT_FOUND_MARKERS):
        return _result("not_found", protocol="whois")

    registration = _iso(_first(text, r"(?:Creation Date|created|Registered on)[.:]*\s*(.+)"))
    expiry = _iso(_first(
        text, r"(?:Registry Expiry Date|Expiry date|paid-till|Expiration Date)[.:]*\s*(.+)"))
    updated = _iso(_first(text, r"(?:Updated Date|last-update|Last updated)[.:]*\s*(.+)"))
    registrar = _first(text, r"Registrar[.:]*\s*(.+)")
    nameservers = sorted({
        ns.lower().rstrip(".")
        for ns in re.findall(r"(?:Name Server|nserver)[.:]*\s*(\S+)", text, re.IGNORECASE)
    })
    privacy = any(marker in lowered for marker in REDACTION_MARKERS)

    has_substance = any([registration, expiry, registrar, nameservers])
    if not has_substance:
        return _result("redacted" if privacy else "error",
                       protocol="whois", privacy=privacy, raw=text[:500])

    return _result(
        "found", protocol="whois", registration=registration, updated=updated,
        expiry=expiry, registrar=registrar, nameservers=nameservers,
        privacy=privacy, raw=text[:500],
    )


def _query_server(server: str, query: str) -> str:
    """Guarded port-43 exchange: server IP validated by the SSRF guard, bounded
    read, hard timeout."""
    addresses = resolve_public_addresses(server)
    with socket.create_connection((addresses[0], WHOIS_PORT),
                                  timeout=WHOIS_TIMEOUT) as sock:
        sock.settimeout(WHOIS_TIMEOUT)
        sock.sendall((query + "\r\n").encode())
        chunks, total = [], 0
        while total < WHOIS_MAX_BYTES:
            data = sock.recv(4096)
            if not data:
                break
            chunks.append(data)
            total += len(data)
    return b"".join(chunks).decode("utf-8", errors="replace")


# --- shared helpers ---------------------------------------------------------

def _first(text: str, pattern: str):
    match = re.search(pattern, text, re.IGNORECASE)
    return match.group(1).strip() if match else None


def _iso(value):
    if not value:
        return None
    try:
        parsed = date_parser.parse(value.strip())
    except (ValueError, OverflowError, TypeError):
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).isoformat()


def _result(status, *, protocol, registration=None, updated=None, expiry=None,
            registrar=None, nameservers=None, privacy=False, raw=None) -> dict:
    age_days = None
    if registration:
        age_days = (datetime.now(timezone.utc)
                    - datetime.fromisoformat(registration)).days
    return {
        "status": status,
        "protocol_used": protocol,
        "registration_date": registration,
        "updated_date": updated,
        "expiry_date": expiry,
        "registrar": registrar,
        "nameservers": nameservers or [],
        "privacy_protected": privacy,
        "domain_age_days": age_days,
        "raw_excerpt": raw,
    }
