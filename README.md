# Merchant Website Inspection Crawler

A **stateless, reusable Django app** that performs one-shot website due
diligence for merchant onboarding: SSRF-guarded fetching with explicit
redirect-chain inspection, WHOIS/DNS/SSL/subdomain intelligence, a bounded
content crawl with content-verified policy-page detection (privacy, terms,
refunds, shipping, cookies), pricing/contact extraction, and tech
fingerprinting.

It is designed to be embedded in the **Merchant Onboarding Portal**, which owns
authentication, authorization, infrastructure, and the frontend. The crawler
persists nothing: `inspect_website(url)` returns a transient, JSON-ready dict.

```python
from crawler.service import inspect_website

result = inspect_website("merchant-shop.example")
result["redirect"]["status"]   # no_redirect | single_redirect | multiple_redirects | redirect_loop | ...
result["redirect"]["hops"]     # every URL the chain passed through
result["crawl"]["policies"]    # content-verified policy pages
```

**→ See [INTEGRATION.md](INTEGRATION.md)** for the full result structure,
integration steps, security assumptions, and the list of what was removed from
the former standalone architecture.

## Layout

```
backend/
  crawler/            the reusable app (net/, services/, crawl/, service.py)
  config/             dev/test harness settings only — not used by the portal
  requirements.txt    runtime deps (no Celery, no Redis, no database driver)
  requirements-dev.txt
```

## Development

Requires Python 3.13. No database, broker, or Node toolchain.

```bash
cd backend
pip install -r requirements-dev.txt
pytest -q            # 223 tests — network and DB access are blocked/mocked
pytest -q -m live    # optional: live tests against rdap.org / badssl.com / crt.sh
ruff check .
```

Optional JS rendering (heavy, off by default): `pip install playwright`,
`python -m playwright install --with-deps chromium`, run with `RENDER_ENABLED=1`.

## Security invariants (do not weaken)

Every outbound request — including every redirect hop and every request a
rendered page makes — passes the SSRF guard fresh and connects to the exact
guard-validated IP (DNS-rebinding defense). Timeouts, response-size ceilings,
redirect depth, loop detection, and crawl budgets are all bounded. Details in
[INTEGRATION.md](INTEGRATION.md) and `backend/crawler/net/`.
