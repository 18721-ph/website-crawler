"""
Phase 5 policy-detection redesign — schema v1.6 (the KLYYR benchmark).

v1.5 proved content — not a link — decides `verified`. v1.6 adds the pieces the
KLYYR site exposed, WITHOUT weakening that principle or any guard:

  * DOCUMENT TYPE (separate from the required category): a page is assigned its
    primary type from MAIN content (footer/nav stripped) + context. "Your Privacy
    Choices" is `privacy_choices`, never the primary Privacy Policy — the one HARD
    topic-dominance rule.
  * TOPIC DOMINANCE is otherwise SOFT: a content-verified page whose dominant
    topic is another policy is penalised and kept only as a fallback, so a truly
    matching page wins — but on a chrome-diluted site (Jumia) where every page
    mis-types, a content-verified page is still accepted rather than lost.
  * POLICY INDEX: a legal/policy index is recognised STRUCTURALLY (several distinct
    policy links), followed, and its targets classified individually — this is how
    KLYYR's Terms (linked only from /pages/policies) is found. The index is never
    itself classified as every policy.
  * DEBUG TRACE: every candidate carries source, fetched status, redirect chain,
    doc-type, scores, evidence and a rejection reason.
  * CRAWLER VERSION: every result carries the code version (stale-worker safeguard).

All fixtures are mocked — no live network. No merchant URL or domain is hardcoded
into the pipeline; these fixtures merely *shape* a site like the real ones.
"""

from investigations import _version
from investigations.crawl import parse
from investigations.crawl.service import crawl_site
from investigations.net.fetch import FetchError, FetchResult

PUBLIC_IP = "93.184.216.34"
BASE = "https://shop.example/"


# --------------------------------------------------------------------------- #
# fixtures
# --------------------------------------------------------------------------- #
def _doc(title, body):
    return (f"<html><head><title>{title}</title></head><body>"
            f"<h1>{title}</h1><p>{body}</p></body></html>")


PRIVACY = _doc("Privacy Policy",
    "This Privacy Policy explains the personal information we collect and how we use "
    "your information. We may share your data with third parties. Under the GDPR and "
    "your data protection rights you can contact our data protection officer. We retain "
    "and secure your personal data using encryption. " * 6)
TERMS = _doc("Terms of Service",
    "By using this site you agree to these terms and conditions; this is the acceptance "
    "of our user agreement. Limitation of liability and warranty disclaimer apply, "
    "provided as is. Intellectual property, copyright and trademark of our content are "
    "protected. Governing law and jurisdiction, arbitration for any dispute. We may "
    "terminate or suspend your account for breach. " * 5)
REFUND = _doc("Refund Policy",
    "You may return items within 30 days for a refund. Items must be unused in original "
    "packaging with receipt. Contact us to start a return or exchange. Refunds are "
    "reimbursed to your original payment method. " * 6)
SHIPPING = _doc("Shipping Policy",
    "We ship your order via carrier and courier with a tracking number. Delivery times "
    "are three to five business days. Shipping cost and rates vary; we offer free "
    "shipping. We deliver to international and domestic destinations in many countries. "
    "Orders are dispatched and delivered promptly. " * 5)
COOKIE = _doc("Cookie Policy",
    "This site uses cookies. We use essential, analytics, advertising and functional "
    "cookies to remember your preferences. You can consent or opt out and manage cookies "
    "or accept cookies. We use tracking technologies such as a pixel or beacon and "
    "third-party cookies. " * 5)
COOKIE_BODY_ONLY = (
    "This site uses cookies. We use essential, analytics, advertising and functional "
    "cookies to remember your preferences. You can consent or opt out and manage cookies "
    "or accept cookies. We use tracking technologies such as a pixel or beacon and "
    "third-party cookies. " * 5)
REFUND_BODY_ONLY = (
    "You may return items within 30 days for a refund. Items must be unused in original "
    "packaging with receipt. Contact us to start a return or exchange. Refunds are "
    "reimbursed to your original payment method. " * 6)

# "Your Privacy Choices" — an opt-out page. LABELLED a choices page; body is opt-out
# language, NOT a full privacy policy → classifies privacy_choices, never Privacy.
PRIVACY_CHOICES = _doc("Your Privacy Choices",
    "You can exercise your right to opt out of the sale of personal information. Do not "
    "sell or share my personal information. Limit the use of my sensitive personal data.")

# A structured legal index: many distinct policy links, Terms among them (and NOT in
# the home footer) — exactly KLYYR's shape.
POLICY_INDEX = """<html><head><title>Our Policies</title></head><body>
<h1>Policies</h1>
<ul>
  <li><a href="/policies/privacy-policy">Privacy Policy</a></li>
  <li><a href="/policies/terms-of-service">Terms of Service</a></li>
  <li><a href="/policies/refund-policy">Refund Policy</a></li>
  <li><a href="/policies/shipping-policy">Shipping Policy</a></li>
  <li><a href="/pages/cookie-policy">Cookie Policy</a></li>
  <li><a href="/pages/data-sharing-opt-out">Your Privacy Choices</a></li>
  <li><a href="/policies/subscription-policy">Subscription Policy</a></li>
  <li><a href="/pages/sms-terms">SMS Terms</a></li>
  <li><a href="/pages/accessibility">Accessibility Statement</a></li>
  <li><a href="/policies/legal-notice">Legal Notice</a></li>
</ul></body></html>"""

# Home footer: the four "direct" policies + the opt-out link + a link to the index.
# Terms is DELIBERATELY absent here — it must be found through the index.
HOME = """<html><body>
<p>Welcome to the store. Browse thousands of products with fast delivery.</p>
<footer>
  <a href="/policies/privacy-policy">Privacy Policy</a>
  <a href="/policies/refund-policy">Refund Policy</a>
  <a href="/policies/shipping-policy">Shipping Policy</a>
  <a href="/pages/cookie-policy">Cookie Policy</a>
  <a href="/pages/data-sharing-opt-out">Your Privacy Choices</a>
  <a href="/pages/policies">All Policies</a>
</footer></body></html>"""


def page(url, html, status=200, final_url=None, redirect_chain=None):
    return FetchResult(url=url, final_url=final_url or url, status_code=status,
                       headers={"Content-Type": "text/html"}, content=html.encode(),
                       truncated=False, redirect_chain=redirect_chain or [],
                       hostname="shop.example", first_hop_addresses=[PUBLIC_IP])


def fetcher(mapping, calls=None):
    def _fetch(url, **kwargs):
        if calls is not None:
            calls.append(url)
        if url in mapping:
            return mapping[url]
        raise FetchError(f"no fixture for {url}")
    return _fetch


def _crawl(mapping, calls=None, **kw):
    return crawl_site(BASE, fetch=fetcher(mapping, calls),
                      render=None, rate_limiter=None, max_depth=1, **kw)


def _klyyr_mapping():
    u = "https://shop.example"
    return {
        f"{u}/": page(f"{u}/", HOME),
        f"{u}/pages/policies": page(f"{u}/pages/policies", POLICY_INDEX),
        f"{u}/policies/privacy-policy": page(f"{u}/policies/privacy-policy", PRIVACY),
        f"{u}/policies/terms-of-service": page(f"{u}/policies/terms-of-service", TERMS),
        f"{u}/policies/refund-policy": page(f"{u}/policies/refund-policy", REFUND),
        f"{u}/policies/shipping-policy": page(f"{u}/policies/shipping-policy", SHIPPING),
        f"{u}/pages/cookie-policy": page(f"{u}/pages/cookie-policy", COOKIE),
        f"{u}/pages/data-sharing-opt-out":
            page(f"{u}/pages/data-sharing-opt-out", PRIVACY_CHOICES),
    }


# --------------------------------------------------------------------------- #
# KLYYR benchmark — the five required policies resolve correctly
# --------------------------------------------------------------------------- #
def test_klyyr_privacy_selects_full_policy_not_the_choices_page():
    """A is the crux: /pages/data-sharing-opt-out ('Your Privacy Choices') must NOT
    win Privacy even though it mentions personal information; the full policy does."""
    priv = _crawl(_klyyr_mapping())["policies"]["privacy"]
    assert priv["status"] == "verified"
    assert priv["link_url"] == "https://shop.example/policies/privacy-policy"
    assert priv["document_type"] == "privacy_policy"
    assert "data-sharing-opt-out" not in (priv["link_url"] or "")


def test_klyyr_terms_found_only_through_the_policy_index():
    """Terms is linked ONLY from the index page; structural index-following is the
    single reason it's found at all (source == policy_index)."""
    terms = _crawl(_klyyr_mapping())["policies"]["terms"]
    assert terms["status"] == "verified"
    assert terms["link_url"] == "https://shop.example/policies/terms-of-service"
    assert terms["document_type"] == "terms"
    assert terms["source"] == "policy_index"


def test_klyyr_refund_shipping_cookie_verify_to_canonical_pages():
    pol = _crawl(_klyyr_mapping())["policies"]
    assert pol["refund_return"]["status"] == "verified"
    assert pol["refund_return"]["link_url"] == "https://shop.example/policies/refund-policy"
    assert pol["refund_return"]["document_type"] == "refund_return"
    assert pol["shipping"]["status"] == "verified"
    assert pol["shipping"]["document_type"] == "shipping_delivery"
    assert pol["cookie"]["status"] == "verified"
    assert pol["cookie"]["document_type"] == "cookie"


def test_klyyr_all_five_verified_at_high_confidence():
    pol = _crawl(_klyyr_mapping())["policies"]
    for ptype in ("privacy", "terms", "refund_return", "shipping", "cookie"):
        assert pol[ptype]["status"] == "verified", ptype
        assert pol[ptype]["confidence"] >= 0.9, ptype   # KLYYR 0.9+ regression bar


# --------------------------------------------------------------------------- #
# discovered taxonomy — DISCOVERED_DOCUMENT_TYPE is separate & extensible
# --------------------------------------------------------------------------- #
def test_privacy_choices_is_discovered_separately_not_as_required_privacy():
    result = _crawl(_klyyr_mapping())
    disc = result["discovered_policies"]
    by_type = {d["type"]: d["url"] for d in disc}
    assert "privacy_choices" in by_type
    assert "data-sharing-opt-out" in by_type["privacy_choices"]
    # the required Privacy slot resolved elsewhere; the opt-out URL is NOT it
    assert result["policies"]["privacy"]["link_url"] != by_type["privacy_choices"]


def test_extended_discovered_types_are_recognised():
    types = {d["type"] for d in _crawl(_klyyr_mapping())["discovered_policies"]}
    # the extensible registry types beyond the five required categories
    for t in ("privacy_choices", "subscription_terms", "sms_terms",
              "accessibility", "legal_notice"):
        assert t in types, f"missing discovered type {t}"


def test_discovered_excludes_the_five_selected_required_urls():
    disc = _crawl(_klyyr_mapping())["discovered_policies"]
    urls = " ".join(d["url"] for d in disc)
    for selected in ("/policies/privacy-policy", "/policies/terms-of-service",
                     "/policies/refund-policy", "/policies/shipping-policy",
                     "/pages/cookie-policy"):
        assert selected not in urls, f"{selected} leaked into discovered"


# --------------------------------------------------------------------------- #
# structural policy-index detection (unit)
# --------------------------------------------------------------------------- #
def test_policy_index_detected_structurally_by_link_set():
    many = [{"url": f"https://x/p{i}", "text": t} for i, t in enumerate(
        ["Privacy Policy", "Terms of Service", "Refund Policy", "Shipping Policy",
         "Cookie Policy"])]
    assert parse.is_policy_index(many) is True
    # a lone footer link is NOT an index
    few = [{"url": "https://x/privacy", "text": "Privacy Policy"},
           {"url": "https://x/about", "text": "About us"}]
    assert parse.is_policy_index(few) is False


# --------------------------------------------------------------------------- #
# topic dominance — PREFERS the matching doc-type over a wrong-policy candidate
# --------------------------------------------------------------------------- #
def test_topic_dominance_prefers_matching_doctype_over_strong_wrong_page():
    """A Privacy Policy full-texts 'shipping/ship/delivery' words incidentally; with
    a real Shipping page present, Shipping must pick the real one, not the privacy
    page — the doc-type PREFERENCE, not a threshold hack."""
    u = "https://shop.example"
    home = """<html><body><footer>
      <a href="/legal/privacy">Delivery & Shipping</a>
      <a href="/shipping-policy">Shipping Policy</a>
    </footer></body></html>"""
    # decoy: a real privacy policy that also contains shipping/delivery words
    decoy = _doc("Privacy Policy", PRIVACY + " We also describe shipping and delivery "
                 "of goods, dispatch, courier, tracking number and delivery times in "
                 "business days to international destinations. " * 3)
    mapping = {
        f"{u}/": page(f"{u}/", home),
        f"{u}/legal/privacy": page(f"{u}/legal/privacy", decoy),
        f"{u}/shipping-policy": page(f"{u}/shipping-policy", SHIPPING),
    }
    shipping = _crawl(mapping)["policies"]["shipping"]
    assert shipping["status"] == "verified"
    assert shipping["link_url"] == f"{u}/shipping-policy"       # not the privacy decoy
    assert shipping["document_type"] == "shipping_delivery"


# --------------------------------------------------------------------------- #
# chrome dilution (the Jumia shape) — content-verified page is NOT lost even when
# its MAIN content mis-types. SOFT topic dominance keeps it as an accepted fallback.
# --------------------------------------------------------------------------- #
def test_chrome_diluted_return_page_is_still_accepted_as_fallback():
    """Rendered <main> is a cookie-consent chrome block (types the page `cookie`),
    but the page's full text genuinely verifies refund. Old hard gate would drop it
    → not_found (a Jumia regression). Soft gate accepts it, penalised & honest."""
    u = "https://shop.example"
    home = ('<html><body><footer>'
            '<a href="/help/returns">Returns and Refunds Policy</a></footer></body></html>')
    diluted = (f"<html><head><title>Help Center</title></head><body>"
               f"<main><h1>Cookie Notice</h1><p>{COOKIE_BODY_ONLY}</p></main>"
               f"<footer><h2>Returns &amp; Refunds</h2><p>{REFUND_BODY_ONLY}</p></footer>"
               f"</body></html>")
    mapping = {
        f"{u}/": page(f"{u}/", home),
        f"{u}/help/returns": page(f"{u}/help/returns", diluted),
    }
    refund = _crawl(mapping)["policies"]["refund_return"]
    assert refund["status"] == "verified"                       # NOT lost to the mis-type
    assert refund["link_url"] == f"{u}/help/returns"
    # honest: the trace records WHY it was penalised (dominant topic was cookie)
    reasons = [c.get("rejection_reason") for c in refund["candidates"]]
    assert any(r and r.startswith("topic_mismatch") for r in reasons)


# --------------------------------------------------------------------------- #
# debug trace — the per-candidate record answers "why did it say X?"
# --------------------------------------------------------------------------- #
def test_debug_trace_records_each_candidate_and_the_choices_rejection():
    priv = _crawl(_klyyr_mapping())["policies"]["privacy"]
    trace = priv["candidates"]
    assert isinstance(trace, list) and trace
    # every record carries the debug fields an officer needs
    for rec in trace:
        for key in ("url", "source", "anchor", "rank"):
            assert key in rec, key
    fetched = [r for r in trace if "document_type" in r and r.get("http_status")]
    assert fetched, "expected at least one fetched candidate with a document_type"
    for r in fetched:
        assert "policy_scores" in r and "redirect_chain" in r
    # the winning candidate is flagged selected exactly once
    assert sum(1 for r in trace if r.get("selected")) == 1


def test_privacy_choices_is_hard_rejected_when_it_is_the_only_candidate():
    """The ONE hard topic-dominance rule, in isolation: when the sole Privacy
    candidate is an opt-out 'Your Privacy Choices' page, Privacy does NOT verify —
    and the trace names the reason, so the officer sees why."""
    u = "https://shop.example"
    home = ('<html><body><footer>'
            '<a href="/pages/data-sharing-opt-out">Your Privacy Choices</a>'
            '</footer></body></html>')
    mapping = {
        f"{u}/": page(f"{u}/", home),
        f"{u}/pages/data-sharing-opt-out":
            page(f"{u}/pages/data-sharing-opt-out", PRIVACY_CHOICES),
    }
    priv = _crawl(mapping)["policies"]["privacy"]
    assert priv["status"] != "verified"
    optout = [r for r in priv["candidates"] if "data-sharing-opt-out" in r["url"]]
    assert optout and optout[0]["rejection_reason"] == "privacy_choices_not_primary_privacy"


# --------------------------------------------------------------------------- #
# auth redirect — a login redirect target is not mistaken for the policy
# --------------------------------------------------------------------------- #
def test_auth_redirected_candidate_does_not_verify_as_policy():
    u = "https://shop.example"
    home = '<html><body><footer><a href="/account/refunds">Refund Policy</a></footer></body></html>'
    login = ("<html><head><title>Sign in</title></head><body><h1>Sign in to your "
             "account</h1><p>Enter your email and password to continue.</p></body></html>")
    mapping = {
        f"{u}/": page(f"{u}/", home),
        # the refund link redirects to a login wall (final_url differs, chain recorded)
        f"{u}/account/refunds": page(
            f"{u}/account/refunds", login, final_url=f"{u}/login",
            redirect_chain=[{"url": f"{u}/account/refunds", "http_status": 302,
                             "ip": PUBLIC_IP, "ssrf_verdict": "allowed"},
                            {"url": f"{u}/login", "http_status": 200,
                             "ip": PUBLIC_IP, "ssrf_verdict": "allowed"}]),
    }
    refund = _crawl(mapping)["policies"]["refund_return"]
    assert refund["status"] != "verified"          # a login page is not a refund policy
    rec = [r for r in refund["candidates"] if "refunds" in r["url"]]
    assert rec and rec[0].get("redirect_chain")     # chain surfaced for the officer


# --------------------------------------------------------------------------- #
# crawler version — stale-worker operational safeguard travels on every result
# --------------------------------------------------------------------------- #
def test_result_carries_the_crawler_version():
    result = _crawl(_klyyr_mapping())
    assert result["crawler_version"] == _version.crawler_version()
    assert result["crawler_version"].startswith("1.6")
