"""
Phase 5 policy-detection redesign (schema v1.5).

Regression tests written against the two CONFIRMED real-world misses and the
principle we must not break:

  * Jumia-shaped candidate SELECTION — a login `?return=` link appearing FIRST in
    DOM order must NOT win the refund slot over a genuine "Returns and Refunds
    Policy" anchor. Assert the CHOSEN URL, not just the end status.
  * Multi-candidate fallback — if the top-ranked candidate fails content
    verification, the pipeline tries the next rather than giving up.
  * THE PRINCIPLE — a strong-signal / thin-content page lands on
    link_irrelevant_content with HIGH confidence, NEVER verified. Contextual
    signals feed confidence, never override content.
  * Query-string preservation doesn't merge distinct pages.
  * Every result (required + discovered, any status) carries the URL checked.
  * discovered_policies captures legal pages beyond the five required types.
"""

from crawler.crawl import parse
from crawler.crawl.service import crawl_site
from crawler.net.fetch import FetchError, FetchResult

PUBLIC_IP = "93.184.216.34"

REAL_PRIVACY = ("<html><head><title>Privacy Policy</title></head>"
                "<body><h1>Privacy Policy</h1><p>"
                + ("This Privacy Policy explains the personal information we collect "
                   "and how we use "
                   "your information. We may share your data with third parties. "
                   "Under the GDPR and "
                   "your data protection rights you may contact our data protection "
                   "officer. We retain "
                   "and secure your personal data using encryption. " * 8) + "</p></body></html>")
REAL_REFUND = ("<html><head><title>Returns and Refunds</title></head>"
               "<body><h1>Returns & Refunds</h1><p>"
               + ("You may return items within 30 days for a refund. Items must be "
                  "unused in original "
                  "packaging with receipt. Contact us to start a return or exchange. Refunds are "
                  "reimbursed to your original payment method. " * 8) + "</p></body></html>")
LOGIN_PAGE = ("<html><head><title>Sign in</title></head><body><h1>Sign in to your account</h1>"
              "<p>Enter your email and password to continue to checkout.</p></body></html>")
THIN_PRIVACY = ("<html><head><title>Privacy Policy</title></head>"
                "<body><h1>Privacy</h1><p>Coming soon.</p></body></html>")


def page(url, html, status=200):
    return FetchResult(url=url, final_url=url, status_code=status,
                       headers={"Content-Type": "text/html"}, content=html.encode(),
                       truncated=False, redirect_chain=[], hostname="acme.example",
                       first_hop_addresses=[PUBLIC_IP])


def fetcher(mapping, calls=None):
    def _fetch(url, **kwargs):
        if calls is not None:
            calls.append(url)
        if url in mapping:
            return mapping[url]
        raise FetchError(f"no fixture for {url}")
    return _fetch


def _crawl(mapping, calls=None, **kw):
    return crawl_site("https://acme.example/", fetch=fetcher(mapping, calls),
                      render=None, rate_limiter=None, max_depth=1, **kw)


# ===========================================================================
# THE Jumia bug — login ?return= must not win the refund slot
# ===========================================================================

JUMIA_HOME = """<html><body>
<a href="/customer/account/login/?return=%2F">Sign In</a>
<p>Welcome to the store. Browse thousands of products with fast delivery.</p>
<footer>
  <a href="/sp-help/?page=create+a+return">Returns and Refunds Policy</a>
  <a href="/sp-privacy/">Privacy Notice</a>
  <a href="/sp-privacy/">Cookies Notice</a>
  <a href="/terms-and-conditions/">Terms and Conditions</a>
  <a href="/sp-dispute-resolution-policy/">Dispute Resolution Policy</a>
</footer></body></html>"""


def _jumia_mapping():
    return {
        "https://acme.example/": page("https://acme.example/", JUMIA_HOME),
        # the login link that WRONGLY won under the old substring logic:
        "https://acme.example/customer/account/login/?return=%2F":
            page("https://acme.example/customer/account/login/?return=%2F", LOGIN_PAGE),
        # the GENUINE refund page, identity in a query param:
        "https://acme.example/sp-help/?page=create+a+return":
            page("https://acme.example/sp-help/?page=create+a+return", REAL_REFUND),
        "https://acme.example/sp-privacy/":
            page("https://acme.example/sp-privacy/", REAL_PRIVACY),
        "https://acme.example/terms-and-conditions/":
            page("https://acme.example/terms-and-conditions/", REAL_PRIVACY.replace(
                "Privacy", "Terms").replace(
                "personal information we collect",
                "these terms and conditions you agree to by using "
                "the site, including limitation of liability, warranty disclaimer, intellectual "
                "property, governing law and jurisdiction, and termination for breach")),
    }


def test_jumia_refund_resolves_to_genuine_page_not_login():
    """The confirmed bug: assert the SELECTED candidate URL, not just the status."""
    calls = []
    result = _crawl(_jumia_mapping(), calls)
    refund = result["policies"]["refund_return"]
    assert refund["status"] == "verified"
    assert refund["link_url"] == "https://acme.example/sp-help/?page=create+a+return"
    # the login URL must NEVER be the chosen refund candidate (the BFS crawl may
    # still visit it as an ordinary same-domain link — that's fine; what matters
    # is that ?return= no longer WINS the refund slot, which it did before).
    assert "login" not in (refund["link_url"] or "")
    assert refund["confidence"] >= 0.8   # genuine anchor phrase + verified content


def test_jumia_privacy_and_cookie_get_distinct_correct_resolution():
    """Privacy resolves to /sp-privacy/ and verifies; the shared page doesn't
    collapse everything onto the wrong slot."""
    result = _crawl(_jumia_mapping())
    assert result["policies"]["privacy"]["status"] == "verified"
    assert result["policies"]["privacy"]["link_url"] == "https://acme.example/sp-privacy/"


# ===========================================================================
# multi-candidate fallback — top-ranked fails, next verifies
# ===========================================================================

def test_multi_candidate_fallback_moves_past_a_failed_top_candidate():
    home = """<html><body><footer>
      <a href="/refund-policy/">Refund Policy</a>
      <a href="/returns">Returns</a>
    </footer></body></html>"""
    mapping = {
        "https://acme.example/": page("https://acme.example/", home),
        # top-ranked ("Refund Policy" strong phrase) but content is IRRELEVANT:
        "https://acme.example/refund-policy/":
            page("https://acme.example/refund-policy/",
                 "<html><body><h1>Welcome</h1><p>Just a homepage, nothing about "
                 "refunds here at all.</p></body></html>"),
        # lower-ranked ("Returns" token) but content genuinely verifies:
        "https://acme.example/returns": page("https://acme.example/returns", REAL_REFUND),
    }
    result = _crawl(mapping)
    refund = result["policies"]["refund_return"]
    assert refund["status"] == "verified"                      # didn't give up after the first
    assert refund["link_url"] == "https://acme.example/returns"  # moved to the one that verifies


# ===========================================================================
# THE PRINCIPLE — strong signal + thin content ⇒ link_irrelevant_content,
# high confidence, NEVER verified
# ===========================================================================

def test_strong_signal_thin_content_is_not_verified_but_high_confidence():
    home = ('<html><body><footer><a href="/privacy-policy/">Privacy Policy</a>'
            '</footer></body></html>')
    mapping = {
        "https://acme.example/": page("https://acme.example/", home),
        "https://acme.example/privacy-policy/":
            page("https://acme.example/privacy-policy/", THIN_PRIVACY),
    }
    priv = _crawl(mapping)["policies"]["privacy"]
    # content did NOT confirm → must NOT be verified, even with a perfect anchor
    assert priv["status"] == "link_irrelevant_content"
    assert priv["status"] != "verified"
    # …but the strong anchor/URL/title context is carried as high confidence,
    # so the officer sees "likely the privacy policy — check it yourself".
    assert priv["confidence"] >= 0.45
    assert priv["link_url"] == "https://acme.example/privacy-policy/"   # clickable


# ===========================================================================
# query-string preservation doesn't merge distinct pages
# ===========================================================================

def test_distinct_query_strings_are_not_merged():
    assert parse.dedup_key("https://x/help?page=create+a+return") != \
           parse.dedup_key("https://x/help?page=track+order")
    home = """<html><body><footer>
      <a href="/help?page=track+order">Track your order</a>
      <a href="/help?page=create+a+return">Returns and Refunds Policy</a>
    </footer></body></html>"""
    mapping = {
        "https://acme.example/": page("https://acme.example/", home),
        "https://acme.example/help?page=track+order":
            page("https://acme.example/help?page=track+order",
                 "<html><body><p>Track your order status here.</p></body></html>"),
        "https://acme.example/help?page=create+a+return":
            page("https://acme.example/help?page=create+a+return", REAL_REFUND),
    }
    refund = _crawl(mapping)["policies"]["refund_return"]
    assert refund["status"] == "verified"
    assert refund["link_url"] == "https://acme.example/help?page=create+a+return"


# ===========================================================================
# every result carries the URL checked; discovered_policies populated
# ===========================================================================

def test_every_result_carries_the_checked_url_and_discovered_is_populated():
    result = _crawl(_jumia_mapping())
    # required: any attempted status carries link_url; not_found may be null
    for ptype, p in result["policies"].items():
        assert "confidence" in p
        if p["status"] != "not_found":
            assert p["link_url"], f"{ptype} has status {p['status']} but no link_url"
    # discovered_policies: the dispute-resolution page (beyond the 5) is captured
    # (typed other_legal in the v1.6 compliance-relevant taxonomy)
    disc = result["discovered_policies"]
    assert any("dispute" in (d["url"] or "") for d in disc)
    for d in disc:
        assert d["url"] and "confidence" in d and "type" in d
    # speculative well-known probe paths must NOT leak into discovered
    assert not any(u in d["url"] for d in disc
                   for u in ("/privacy-policy", "/terms-of-service", "/refund-policy",
                             "/cookie-policy", "/legal/"))


def test_robots_disallowed_policy_candidate_is_not_fetched():
    """robots.txt still bounds the broader discovery — a disallowed policy
    candidate is never fetched, even though it plainly matches."""
    home = ('<html><body><footer><a href="/private-refunds/">Refund Policy</a>'
            '</footer></body></html>')
    calls = []
    mapping = {
        "https://acme.example/": page("https://acme.example/", home),
        "https://acme.example/private-refunds/":
            page("https://acme.example/private-refunds/", REAL_REFUND),
    }
    robots = {"status": "found", "crawl_delay": None, "disallowed_paths": ["/private-refunds"]}
    result = crawl_site("https://acme.example/", fetch=fetcher(mapping, calls),
                        render=None, rate_limiter=None, max_depth=1, robots=robots)
    assert not any("/private-refunds" in u for u in calls)   # never fetched
    assert result["policies"]["refund_return"]["status"] != "verified"


def test_discovered_excludes_the_five_required_and_carries_urls():
    home = """<html><body><footer>
      <a href="/privacy-policy/">Privacy Policy</a>
      <a href="/accessibility/">Accessibility Statement</a>
      <a href="/anti-money-laundering/">Anti-Money Laundering Policy</a>
    </footer></body></html>"""
    mapping = {
        "https://acme.example/": page("https://acme.example/", home),
        "https://acme.example/privacy-policy/":
            page("https://acme.example/privacy-policy/", REAL_PRIVACY),
    }
    result = _crawl(mapping)
    disc = result["discovered_policies"]
    types = {d["type"] for d in disc}
    assert "accessibility" in types
    # the AML page is captured too (generic other_legal — aml is not a first-class
    # v1.6 document type, by scope)
    assert any("anti-money" in (d["url"] or "") for d in disc)
    # privacy is a REQUIRED type → the SELECTED privacy URL must NOT also appear
    urls = " ".join(d["url"] for d in disc)
    assert "privacy-policy" not in urls
