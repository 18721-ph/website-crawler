r"""
Security remediation (Phase 6C) — ReDoS guard for the parse.py content regexes.

Two real quadratic regexes were demonstrated (benchmark-first, not theoretical):

  * PRICE_CODE_RE = `(?P<amt>_AMOUNT)\s?(?P<code>CODES)\b` led with an UNBOUNDED
    amount (`(?:[,\s]\d{3})*` / `\d+`). A long run of digits/`,123` groups NOT
    followed by a real currency code was re-matched at every start position — O(n²)
    (~78 s for a 20 000-digit run). Reachable via extract_pricing().
  * EMAIL_RE = `[chars]+@[chars]+\.[a-z]{2,}` led with an UNBOUNDED local part. A
    long run of local-part characters with no `@` was re-scanned at every start
    position — O(n²) (~9 s for a 40 000-char run). Reachable via extract_contacts().

PHONE_RE was benchmarked and is LINEAR — left unchanged.

Fix: bound the offending quantifiers well beyond any real value (prices, and RFC
email maxima). These tests pin BOTH that every valid format still parses AND that
adversarial input completes in bounded, near-linear time (the assertion fails
loudly if either quadratic regresses). Inputs are fixed-size, so tests terminate.
"""

import time

from investigations.crawl import parse

# A generous ceiling: post-fix these inputs run in well under ~0.5 s even on a slow
# box; the pre-fix quadratic took minutes at this size. 3 s cleanly separates the two
# without flaking.
BUDGET_S = 3.0
# ~40k chars: pre-fix this was ~5 minutes (O(n^2)); post-fix ~0.3 s.
PATHOLOGICAL_LEN = 40_000


# --- valid formats still parse (nothing was lost to the fix) ----------------

def test_valid_prices_still_extract():
    samples = parse.extract_pricing("Now $49.99 or 1,200 KES or 39.99 EUR", "u")
    currencies = {s["currency"] for s in samples}
    assert {"USD", "KES", "EUR"} <= currencies
    assert next(s for s in samples if s["currency"] == "USD")["amount"] == 49.99


def test_valid_price_variants_still_match():
    # symbol + big grouped amount, code after a plain decimal, code after a group,
    # a compact symbol code (KSh), and no-space code — all realistic, all preserved.
    cases = {
        "$1,000,000.00": "USD",
        "39.99 EUR": "EUR",
        "1,200 KES": "KES",
        "KSh 2,500": "KES",
        "500USD": "USD",
    }
    for text, code in cases.items():
        currencies = {s["currency"] for s in parse.extract_pricing(text, "u")}
        assert code in currencies, f"{text!r} should yield {code}: got {currencies}"


def test_valid_phone_still_matches():
    c = parse.extract_contacts("", "Call us on +1 415 555 2671 for support.")
    assert any("415" in p for p in c["phones"])


def test_valid_emails_still_match():
    text = ("Reach support@acme.example or sales.team+kyc@sub.acme.co.uk; "
            "billing_9@merchant-shop.io too.")
    emails = parse.extract_contacts("", text)["emails"]
    assert {"support@acme.example", "sales.team+kyc@sub.acme.co.uk",
            "billing_9@merchant-shop.io"} <= set(emails)


# --- adversarial input completes in bounded (near-linear) time --------------

def _under_budget(label, text, fn):
    t0 = time.perf_counter()
    fn(text)
    dt = time.perf_counter() - t0
    assert dt < BUDGET_S, f"{label} took {dt:.2f}s (> {BUDGET_S}s) — ReDoS regressed"


def test_price_code_pure_digit_run_is_not_quadratic():
    # the exact demonstrated catastrophe: long digit run then a non-code tail
    _under_budget("PRICE_CODE pure digits", "1" * PATHOLOGICAL_LEN + " US",
                  lambda s: list(parse.PRICE_CODE_RE.finditer(s)))


def test_price_code_grouped_run_is_not_quadratic():
    _under_budget("PRICE_CODE grouped", "1,234" * (PATHOLOGICAL_LEN // 5) + " US",
                  lambda s: list(parse.PRICE_CODE_RE.finditer(s)))


def test_extract_pricing_on_adversarial_text_is_bounded():
    _under_budget("extract_pricing digits", "$" + "1" * PATHOLOGICAL_LEN,
                  lambda s: parse.extract_pricing(s, "https://x.example"))


def test_email_parser_on_adversarial_text_is_bounded():
    # long local-part run with no '@' — the demonstrated EMAIL_RE catastrophe
    _under_budget("EMAIL local run", "a" * PATHOLOGICAL_LEN,
                  lambda s: list(parse.EMAIL_RE.finditer(s)))


def test_phone_parser_on_adversarial_text_is_bounded():
    # PHONE_RE was already linear; pin it (directly) so a future change can't regress it.
    _under_budget("PHONE digits", "9" * PATHOLOGICAL_LEN + "x",
                  lambda s: list(parse.PHONE_RE.finditer(s)))


def test_extract_contacts_on_adversarial_text_is_bounded():
    # the public entry point runs EMAIL_RE + PHONE_RE together — bounded end-to-end
    _under_budget("extract_contacts", "9" * PATHOLOGICAL_LEN + "x",
                  lambda s: parse.extract_contacts("", s))
