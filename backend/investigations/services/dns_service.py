"""
Phase 3 — DNSService (schema §4.2).

A/AAAA come from the Phase 2 guard's resolution (`resolved_ips`) — never
re-queried, per review fix 8's companion decision: one resolution, one truth,
no race between the guard's answer and this module's. MX/TXT/NS/CNAME are
this module's own queries (the guard never touched those types).

Per-type failures land in lookup_errors without failing the module: a TXT
timeout must not erase a perfectly good MX answer.
"""

import dns.exception
import dns.resolver

QUERY_TYPES = ("MX", "TXT", "NS", "CNAME")


def _get_resolver() -> dns.resolver.Resolver:
    resolver = dns.resolver.Resolver()
    resolver.timeout = 3.0
    resolver.lifetime = 6.0
    return resolver


def dns_lookup(hostname: str, resolved_ips: dict | None = None) -> dict:
    records: dict[str, list] = {t: [] for t in ("A", "AAAA", *QUERY_TYPES)}
    lookup_errors: dict[str, str] = {}

    if resolved_ips and resolved_ips.get("addresses"):
        for address in resolved_ips["addresses"]:
            records["AAAA" if ":" in address else "A"].append(address)
        a_aaaa_source = "phase2_resolution"
        types_to_query = QUERY_TYPES
    else:
        # No Phase 2 resolution available (module invoked standalone):
        # fall back to fresh A/AAAA queries, flagged as such.
        a_aaaa_source = "fresh_lookup"
        types_to_query = ("A", "AAAA", *QUERY_TYPES)

    resolver = _get_resolver()
    for rtype in types_to_query:
        try:
            answer = resolver.resolve(hostname, rtype)
            records[rtype] = sorted(_format(record, rtype) for record in answer)
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            pass  # confirmed empty — a finding, not an error
        except dns.exception.DNSException as exc:
            lookup_errors[rtype] = type(exc).__name__

    if any(records.values()):
        status = "found"
    elif lookup_errors:
        status = "error"
    else:
        status = "not_found"

    return {
        "status": status,
        "records": records,
        "a_aaaa_source": a_aaaa_source,
        "lookup_errors": lookup_errors,
    }


def _format(record, rtype: str) -> str:
    text = str(record)
    if rtype == "TXT":
        return text.strip('"')
    return text.rstrip(".")
