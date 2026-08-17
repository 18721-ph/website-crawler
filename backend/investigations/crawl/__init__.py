"""
Phase 5 — website crawl & content extraction.

  parse.py     Pure HTML/text functions (link extraction, policy detection,
               §5.2 content verification, pricing/contacts/age-gate, bot-block
               detection). No network — fixture-testable in isolation.
  service.py   crawl_site() — bounded crawl over safe_fetch (SSRF-guarded,
               IP-pinned, robots-aware), then assembles the schema §5 report.

The binding rule (schema §5.2): a policy is `verified` ONLY when its link is
found, its page is fetched, AND the fetched content matches the policy type.
Link presence alone is never `verified` — at best `link_found_unverified`.
"""
