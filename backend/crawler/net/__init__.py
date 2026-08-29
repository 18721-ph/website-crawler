"""
Network access layer — the SSRF trust boundary.

Every outbound request in this project MUST pass through this package:

    guard.py   normalize_url + assert_public_target (resolve → validate IP →
               reject private/reserved/rebinding). A reusable function called
               fresh before every fetch, never a one-time gate.
    fetch.py   safe_fetch — manual per-hop redirect following, each hop
               re-guarded, connections pinned to the guard-validated IP
               (DNS-rebinding defense), byte ceiling, timeouts, robots.txt.

Rule: if you add an outbound call that does NOT go through safe_fetch (or, for
non-HTTP protocols, assert_public_target/resolve_public_addresses before the
socket opens), you are re-opening the SSRF hole this package exists to close.
"""
