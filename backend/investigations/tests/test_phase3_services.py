"""
Phase 3 unit tests — WHOIS/RDAP, DNS, SSL with all network mocked.
DoD: each service returns a typed result whose status distinguishes
found / not_found / error / redacted; never a bare None.
"""

import json
import ssl as ssl_stdlib
from datetime import datetime, timedelta, timezone
from unittest import mock

import pytest

from investigations.net.fetch import FetchError, FetchResult
from investigations.services.dns_service import dns_lookup
from investigations.services.ssl_service import ssl_check
from investigations.services.whois_service import whois_lookup

PUBLIC_IP = "93.184.216.34"


# --- WHOIS / RDAP -----------------------------------------------------------

RDAP_FIXTURE = {
    "objectClassName": "domain",
    "ldhName": "EXAMPLE.COM",
    "events": [
        {"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
        {"eventAction": "expiration", "eventDate": "2026-08-13T04:00:00Z"},
        {"eventAction": "last changed", "eventDate": "2025-08-14T07:01:31Z"},
    ],
    "entities": [
        {"roles": ["registrar"],
         "vcardArray": ["vcard",
                        [["version", {}, "text", "4.0"],
                         ["fn", {}, "text",
                          "RESERVED-Internet Assigned Numbers Authority"]]]},
    ],
    "nameservers": [{"ldhName": "A.IANA-SERVERS.NET."}, {"ldhName": "B.IANA-SERVERS.NET."}],
}


def rdap_response(status_code, payload=None):
    body = json.dumps(payload).encode() if payload is not None else b""
    return FetchResult(
        url="https://rdap.org/domain/x", final_url="https://rdap.org/domain/x",
        status_code=status_code, headers={}, content=body, truncated=False,
        redirect_chain=[], hostname="rdap.org", first_hop_addresses=[PUBLIC_IP],
    )


def test_rdap_found_extracts_everything():
    with mock.patch("investigations.services.whois_service.safe_fetch",
                    return_value=rdap_response(200, RDAP_FIXTURE)):
        result = whois_lookup("example.com")

    assert result["status"] == "found"
    assert result["protocol_used"] == "rdap"
    assert result["registration_date"].startswith("1995-08-14")
    assert result["expiry_date"].startswith("2026-08-13")
    assert result["updated_date"].startswith("2025-08-14")
    assert "Assigned Numbers" in result["registrar"]
    assert result["nameservers"] == ["a.iana-servers.net", "b.iana-servers.net"]
    assert result["domain_age_days"] > 10_000
    assert result["privacy_protected"] is False


def test_subdomain_input_queries_the_registrable_domain():
    """A subdomain input is resolved to its eTLD+1 (PSL-based) and RDAP is
    queried on THAT, directly — registries answer on the registrable domain,
    not on subdomains."""
    captured = []

    def fake_fetch(url, **kwargs):
        captured.append(url)
        return rdap_response(200, RDAP_FIXTURE)

    with mock.patch("investigations.services.whois_service.safe_fetch", fake_fetch):
        result = whois_lookup("shop.example.com")
    assert result["status"] == "found"
    assert captured == ["https://rdap.org/domain/example.com"]  # eTLD+1, no walk


def test_multi_label_tld_resolves_to_correct_registrable_domain():
    """example.co.uk — the case the old label-walk got wrong."""
    captured = []

    def fake_fetch(url, **kwargs):
        captured.append(url)
        return rdap_response(200, RDAP_FIXTURE)

    with mock.patch("investigations.services.whois_service.safe_fetch", fake_fetch):
        whois_lookup("www.shop.example.co.uk")
    assert captured == ["https://rdap.org/domain/example.co.uk"]


def test_rdap_redacted_record_is_redacted_not_missing():
    redacted = {"objectClassName": "domain",
                "remarks": [{"title": "REDACTED FOR PRIVACY",
                             "description": ["Registrant data redacted (GDPR)"]}]}
    with mock.patch("investigations.services.whois_service.safe_fetch",
                    return_value=rdap_response(200, redacted)):
        result = whois_lookup("gdpr-domain.example")
    assert result["status"] == "redacted"
    assert result["privacy_protected"] is True


def test_rdap_infra_failure_falls_back_to_whois43():
    whois_text = (
        "Domain Name: EXAMPLE.COM\n"
        "Registrar: Example Registrar LLC\n"
        "Creation Date: 1995-08-14T04:00:00Z\n"
        "Registry Expiry Date: 2026-08-13T04:00:00Z\n"
        "Name Server: A.IANA-SERVERS.NET\n"
    )
    with (
        mock.patch("investigations.services.whois_service.safe_fetch",
                   side_effect=FetchError("rdap.org down")),
        mock.patch("investigations.services.whois_service._query_server",
                   return_value=whois_text),
    ):
        result = whois_lookup("example.com")
    assert result["status"] == "found"
    assert result["protocol_used"] == "whois"
    assert result["registrar"] == "Example Registrar LLC"
    assert result["registration_date"].startswith("1995-08-14")
    assert result["nameservers"] == ["a.iana-servers.net"]
    assert result["raw_excerpt"]


def test_whois43_no_match_is_not_found():
    with (
        mock.patch("investigations.services.whois_service.safe_fetch",
                   return_value=rdap_response(404)),
        mock.patch("investigations.services.whois_service._query_server",
                   return_value='No match for "NEVER-REGISTERED.COM".\n'),
    ):
        result = whois_lookup("never-registered.com")
    assert result["status"] == "not_found"


def test_everything_down_is_error_never_none():
    with (
        mock.patch("investigations.services.whois_service.safe_fetch",
                   side_effect=FetchError("down")),
        mock.patch("investigations.services.whois_service._query_server",
                   side_effect=OSError("port 43 unreachable")),
    ):
        result = whois_lookup("example.com")
    assert result["status"] == "error"
    assert isinstance(result, dict)  # typed result even in total failure


# --- DNS --------------------------------------------------------------------

class FakeAnswer(list):
    pass


def make_resolver(answers, errors=None):
    import dns.resolver as dns_resolver

    resolver = mock.Mock()

    def _resolve(hostname, rtype):
        if errors and rtype in errors:
            raise errors[rtype]
        if rtype in answers:
            return FakeAnswer(answers[rtype])
        raise dns_resolver.NoAnswer()

    resolver.resolve = _resolve
    return resolver


def test_dns_reuses_phase2_resolution_for_a_records():
    resolved_ips = {"hostname": "example.com",
                    "addresses": ["93.184.216.34", "2606:2800::1"],
                    "resolved_at": "2026-08-15T00:00:00+00:00"}
    resolver = make_resolver({"MX": ["10 mail.example.com."],
                              "NS": ["ns1.example.com."]})
    with mock.patch("investigations.services.dns_service._get_resolver",
                    return_value=resolver):
        result = dns_lookup("example.com", resolved_ips)

    assert result["a_aaaa_source"] == "phase2_resolution"
    assert result["records"]["A"] == ["93.184.216.34"]
    assert result["records"]["AAAA"] == ["2606:2800::1"]
    assert result["records"]["MX"] == ["10 mail.example.com"]
    assert result["records"]["NS"] == ["ns1.example.com"]
    assert result["status"] == "found"


def test_dns_standalone_falls_back_to_fresh_lookup():
    resolver = make_resolver({"A": ["93.184.216.34"]})
    with mock.patch("investigations.services.dns_service._get_resolver",
                    return_value=resolver):
        result = dns_lookup("example.com", None)
    assert result["a_aaaa_source"] == "fresh_lookup"
    assert result["records"]["A"] == ["93.184.216.34"]


def test_dns_partial_failure_keeps_good_answers():
    import dns.exception

    resolver = make_resolver({"MX": ["10 mail.example.com."]},
                             errors={"TXT": dns.exception.Timeout()})
    resolved = {"addresses": ["93.184.216.34"]}
    with mock.patch("investigations.services.dns_service._get_resolver",
                    return_value=resolver):
        result = dns_lookup("example.com", resolved)
    assert result["status"] == "found"
    assert result["records"]["MX"]
    assert result["lookup_errors"] == {"TXT": "Timeout"}


def test_dns_all_empty_is_not_found_all_errors_is_error():
    import dns.exception

    empty = make_resolver({})
    with mock.patch("investigations.services.dns_service._get_resolver",
                    return_value=empty):
        assert dns_lookup("example.com", None)["status"] == "not_found"

    broken = make_resolver({}, errors={t: dns.exception.Timeout()
                                       for t in ("A", "AAAA", "MX", "TXT", "NS", "CNAME")})
    with mock.patch("investigations.services.dns_service._get_resolver",
                    return_value=broken):
        assert dns_lookup("example.com", None)["status"] == "error"


# --- SSL --------------------------------------------------------------------

def make_der(cn="stub.example", sans=("stub.example",), days_valid=90):
    """Real DER certificate via cryptography — parsing is tested for real."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=30))
        .not_valid_after(now + timedelta(days=days_valid))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]),
                       critical=False)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.DER)


def test_ssl_valid_cert_found_no_problems():
    der = make_der()
    with mock.patch("investigations.services.ssl_service._handshake",
                    return_value=(der, "TLSv1.3")):
        result = ssl_check("stub.example", ip=PUBLIC_IP)
    assert result["status"] == "found"
    assert result["chain_valid"] is True
    assert result["problems"] == []
    assert result["sans"] == ["stub.example"]
    assert "stub.example" in result["subject"]


def test_ssl_expired_cert_detected():
    der = make_der(days_valid=-5)  # already expired

    def handshake(ip, hostname, port, verify):
        if verify:
            raise ssl_stdlib.SSLCertVerificationError(
                "certificate verify failed: certificate has expired")
        return der, "TLSv1.2"

    with mock.patch("investigations.services.ssl_service._handshake", handshake):
        result = ssl_check("expired.example", ip=PUBLIC_IP)
    assert result["status"] == "found"
    assert result["chain_valid"] is False
    assert "expired" in result["problems"]
    assert result["valid_until"]  # cert still extracted for the report


def test_ssl_self_signed_detected():
    der = make_der()

    def handshake(ip, hostname, port, verify):
        if verify:
            raise ssl_stdlib.SSLCertVerificationError(
                "certificate verify failed: self-signed certificate")
        return der, "TLSv1.3"

    with mock.patch("investigations.services.ssl_service._handshake", handshake):
        result = ssl_check("selfsigned.example", ip=PUBLIC_IP)
    assert "self_signed" in result["problems"]
    assert result["chain_valid"] is False


def test_ssl_hostname_mismatch_detected():
    der = make_der(cn="other.example", sans=("other.example",))

    def handshake(ip, hostname, port, verify):
        if verify:
            raise ssl_stdlib.SSLCertVerificationError(
                "Hostname mismatch, certificate is not valid for 'shop.example'")
        return der, "TLSv1.3"

    with mock.patch("investigations.services.ssl_service._handshake", handshake):
        result = ssl_check("shop.example", ip=PUBLIC_IP)
    assert "hostname_mismatch" in result["problems"]


def test_ssl_weak_protocol_flagged():
    der = make_der()
    with mock.patch("investigations.services.ssl_service._handshake",
                    return_value=(der, "TLSv1")):
        result = ssl_check("old.example", ip=PUBLIC_IP)
    assert "weak_protocol" in result["problems"]


def test_ssl_fallback_reconnects_to_pinned_ip_without_reresolution():
    """The verification-failure fallback must reuse the EXACT IP that was
    validated for the strict attempt — and neither attempt may trigger a
    DNS resolution when the caller supplied a pre-validated IP (the
    pipeline path)."""
    der = make_der()
    handshakes = []
    resolutions = []

    def recording_handshake(ip, hostname, port, verify):
        handshakes.append({"ip": ip, "hostname": hostname, "verify": verify})
        if verify:
            raise ssl_stdlib.SSLCertVerificationError(
                "certificate verify failed: self-signed certificate")
        return der, "TLSv1.3"

    def counting_resolver(host, *args, **kwargs):
        resolutions.append(host)
        return [(2, 1, 6, "", (PUBLIC_IP, 0))]

    with (
        mock.patch("investigations.services.ssl_service._handshake",
                   recording_handshake),
        mock.patch("investigations.net.guard.socket.getaddrinfo", counting_resolver),
    ):
        result = ssl_check("selfsigned.example", ip=PUBLIC_IP)

    assert resolutions == []  # pre-validated IP supplied: zero resolutions anywhere
    assert [h["verify"] for h in handshakes] == [True, False]
    assert handshakes[0]["ip"] == handshakes[1]["ip"] == PUBLIC_IP  # same pinned IP
    assert all(h["hostname"] == "selfsigned.example" for h in handshakes)  # SNI intact
    assert "self_signed" in result["problems"]


def test_ssl_standalone_resolves_once_and_pins_both_attempts():
    """Standalone path (no pre-validated IP): resolution happens exactly once,
    in the guard — and both handshake attempts use that validated address."""
    der = make_der()
    handshakes = []
    resolutions = []

    def recording_handshake(ip, hostname, port, verify):
        handshakes.append(ip)
        if verify:
            raise ssl_stdlib.SSLCertVerificationError(
                "certificate verify failed: certificate has expired")
        return der, "TLSv1.3"

    def counting_resolver(host, *args, **kwargs):
        resolutions.append(host)
        return [(2, 1, 6, "", (PUBLIC_IP, 0))]

    with (
        mock.patch("investigations.services.ssl_service._handshake",
                   recording_handshake),
        mock.patch("investigations.net.guard.socket.getaddrinfo", counting_resolver),
    ):
        ssl_check("expired.example")

    assert resolutions == ["expired.example"]  # once — by the guard, nowhere else
    assert handshakes == [PUBLIC_IP, PUBLIC_IP]  # strict + fallback, same pinned IP


def test_handshake_connects_to_ip_literal_never_hostname():
    """The real _handshake's connect target is the pinned IP literal — the
    hostname is never handed to the socket layer, so no connect-time DNS
    query can exist."""
    connect_targets = []

    def refusing_connect(address, timeout=None):
        connect_targets.append(address)
        raise ConnectionRefusedError()

    with mock.patch("investigations.services.ssl_service.socket.create_connection",
                    refusing_connect):
        result = ssl_check("host.example", ip=PUBLIC_IP)

    assert connect_targets == [(PUBLIC_IP, 443)]  # IP literal, not "host.example"
    assert result["status"] == "not_found"


def test_ssl_port_closed_is_not_found_timeout_is_error():
    with mock.patch("investigations.services.ssl_service._handshake",
                    side_effect=ConnectionRefusedError()):
        assert ssl_check("notls.example", ip=PUBLIC_IP)["status"] == "not_found"

    with mock.patch("investigations.services.ssl_service._handshake",
                    side_effect=TimeoutError("timed out")):
        assert ssl_check("slow.example", ip=PUBLIC_IP)["status"] == "error"


# --- pipeline wiring --------------------------------------------------------

@pytest.mark.django_db
def test_pipeline_populates_phase3_modules(client):
    resp = client.post("/api/v1/investigate/", {"url": "merchant.example"},
                       content_type="application/json")
    assert resp.status_code == 202
    from investigations.models import Investigation

    inv = Investigation.objects.get(id=resp.json()["investigation_id"])
    assert inv.status == Investigation.Status.DONE
    assert inv.whois["status"] == "found"
    assert inv.dns["a_aaaa_source"] == "phase2_resolution"
    assert inv.ssl["chain_valid"] is True


@pytest.mark.django_db
def test_module_crash_is_error_state_not_pipeline_failure(client):
    with mock.patch("investigations.tasks.whois_lookup",
                    side_effect=RuntimeError("parser exploded")):
        resp = client.post("/api/v1/investigate/", {"url": "merchant.example"},
                           content_type="application/json")
    from investigations.models import Investigation

    inv = Investigation.objects.get(id=resp.json()["investigation_id"])
    assert inv.status == Investigation.Status.DONE  # pipeline survived
    assert inv.whois["status"] == "error"           # distinguishable, not None
    assert inv.dns["status"] == "found"             # other modules unaffected
