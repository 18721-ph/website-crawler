"""
Phase 5 — crawl & content extraction.

Two layers:
  * Pure parse.py functions against fixture HTML (no network).
  * crawl_site orchestration with a fake fetch injected — covers the DoD
    fixtures (normal / JS-heavy / bot-blocked / no-policies) and, most
    importantly, the §5.2 policy-verification state machine: a policy is
    `verified` ONLY when its link is fetched and its content matches.
"""

from unittest import mock

import pytest

from investigations.crawl import parse
from investigations.crawl.service import crawl_site
from investigations.net.fetch import FetchError, FetchResult
from investigations.net.guard import SSRFBlockedError
from investigations.net.rendered_fetch import RenderError, RenderResult

PUBLIC_IP = "93.184.216.34"

# --- fixtures ---------------------------------------------------------------

REAL_PRIVACY = """<html><body><h1>Privacy Policy</h1>
<p>This Privacy Policy explains the personal information we collect and how we
use your information. We may share your data with third parties. Under the GDPR
and your data protection rights you may contact our data protection officer.
We retain and secure your personal data using encryption.</p>
<p>""" + ("We are committed to protecting your personal information. " * 20) + \
"</p></body></html>"

PLACEHOLDER_PRIVACY = "<html><body><h1>Privacy</h1><p>Coming soon.</p></body></html>"

HOMEPAGE = """<html><body>
<h1>Acme Store</h1>
<p>Welcome to Acme. Contact us at support@acme.example or call +1 (415) 555-0100.</p>
<p>Best seller: $49.99. Also available for £39.99.</p>
<a href="/privacy">Privacy Policy</a>
<a href="/terms">Terms of Service</a>
<a href="/refunds">Refund Policy</a>
<a href="https://facebook.com/acme">Facebook</a>
<a href="https://shop.acme.example/deals">Deals</a>
</body></html>"""

REAL_TERMS = "<html><body><h1>Terms of Service</h1><p>" + (
    "By using this site you agree to these terms. Limitation of liability and "
    "warranty disclaimer apply. Intellectual property and copyright are ours. "
    "Governing law and jurisdiction. We may terminate for breach. " * 8
) + "</p></body></html>"

REAL_REFUND = "<html><body><h1>Refunds</h1><p>" + (
    "You may return items within 30 days for a refund. Items must be unused in "
    "original packaging with receipt. Contact us to start a return or exchange. " * 8
) + "</p></body></html>"

JS_SHELL = '<html><body><div id="root"></div><script>app()</script></body></html>'

# What a renderer would return for a JS-heavy homepage: the same policy links as
# HOMEPAGE but with clearly-non-empty body text (> the near-empty threshold), so
# a successful render is unambiguous.
RENDERED_HOME = """<html><body>
<h1>Acme Store</h1>
<p>Welcome to Acme, your trusted online shop. We ship worldwide and stand behind
every order with a clear returns process. Contact us at support@acme.example or
call +1 (415) 555-0100 for any questions about pricing, delivery or your account.
Best seller: $49.99. Also available for £39.99. Browse hundreds of products.</p>
<a href="/privacy">Privacy Policy</a>
<a href="/terms">Terms of Service</a>
<a href="/refunds">Refund Policy</a>
<a href="https://facebook.com/acme">Facebook</a>
</body></html>"""

BOT_WALL = ("<html><body><h1>Attention Required! | Cloudflare</h1>"
            "<p>Please verify you are human. Checking your browser.</p></body></html>")

# bayes.co.ke-shaped: a near-empty React SPA shell whose ONLY "cloudflare"
# occurrences are benign cdnjs.cloudflare.com CDN links. No challenge language.
# Must classify as JS-rendered, NOT a bot block.
CDNJS_SPA_SHELL = (
    '<html><head><title>Bayes | Instant Mobile Loans in Kenya to M-Pesa</title>'
    '<link rel="preconnect" href="https://cdnjs.cloudflare.com" crossorigin>'
    '<link rel="dns-prefetch" href="https://cdnjs.cloudflare.com">'
    '<link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/x/1.0/x.css">'
    '</head><body><div id="root"></div><script src="/assets/app.js"></script>'
    '</body></html>')

# A real Cloudflare Error 1020 block: a 403 whose body carries only weak tokens
# ("cloudflare", "access denied"), no strong challenge phrase. The blocking
# status is what corroborates it.
CF_ERROR_1020 = ("<html><body><h1>Access denied</h1>"
                 "<p>Error 1020. This website is using a Cloudflare security "
                 "service to protect itself.</p></body></html>")

AGE_GATE_PAGE = ("<html><body><h1>Age Verification</h1><p>You must be 21 years or "
                 "older. Are you 21? Please confirm your age.</p></body></html>")


def page(url, html, status=200, ctype="text/html"):
    return FetchResult(url=url, final_url=url, status_code=status, headers={"Content-Type": ctype},
                       content=html.encode(), truncated=False, redirect_chain=[],
                       hostname="acme.example", first_hop_addresses=[PUBLIC_IP])


def fetcher(mapping, errors=None):
    """Fake fetch: url -> html string (via page()). `errors` maps url -> exc."""
    def _fetch(url, **kwargs):
        if errors and url in errors:
            raise errors[url]
        if url in mapping:
            return mapping[url]
        raise FetchError(f"no fixture for {url}")
    return _fetch


def renderer(mapping):
    """Fake renderer: url -> rendered html. Unknown urls raise RenderError, so
    tests can drive the honest-degradation path. Signature matches render_page."""
    def _render(url, **kwargs):
        if url in mapping:
            return RenderResult(final_url=url, html=mapping[url], status=200,
                                engine="playwright", blocked_requests=[])
        raise RenderError(f"no render fixture for {url}")
    return _render


def render_must_not_run(url, **kwargs):
    raise AssertionError(f"renderer should NOT have been called for {url}")


# ===========================================================================
# parse.py — pure
# ===========================================================================

def test_find_policy_links_are_candidates_only():
    links = parse.extract_links(HOMEPAGE, "https://acme.example/")
    pol = parse.find_policy_links(links)
    assert pol["privacy"]["url"] == "https://acme.example/privacy"
    assert pol["terms"]["url"] == "https://acme.example/terms"
    assert pol["refund_return"]["url"] == "https://acme.example/refunds"


def test_classify_real_vs_placeholder_privacy():
    matched, score = parse.classify_policy_content(parse.visible_text(REAL_PRIVACY), "privacy")
    assert score >= parse.POLICY_SIGNAL_THRESHOLD
    assert "data_collection_language" in matched
    assert parse.is_verified_policy(parse.visible_text(REAL_PRIVACY), matched, score) is True

    ptext = parse.visible_text(PLACEHOLDER_PRIVACY)
    m2, s2 = parse.classify_policy_content(ptext, "privacy")
    assert parse.is_verified_policy(ptext, m2, s2) is False  # too short / no signals


def test_bot_challenge_detection():
    assert parse.detect_bot_challenge(BOT_WALL, 403) is True
    assert parse.detect_bot_challenge(BOT_WALL, 200) is True   # 200 interstitial
    assert parse.detect_bot_challenge(REAL_PRIVACY, 200) is False


def test_cdnjs_cloudflare_spa_is_not_a_bot_challenge():
    """Regression (bayes.co.ke): a near-empty SPA shell whose only 'cloudflare'
    is cdnjs.cloudflare.com CDN links, with NO challenge language, must NOT be
    read as a bot block on a 200 — it is JS-rendered, handled downstream."""
    assert parse.detect_bot_challenge(CDNJS_SPA_SHELL, 200) is False
    assert parse.looks_near_empty(CDNJS_SPA_SHELL) is True   # ⇒ js_suspected path


def test_weak_marker_still_blocks_on_blocking_status():
    """A weak token alone (no strong phrase) still counts as a challenge when a
    blocking HTTP status corroborates it — a real Cloudflare Error 1020 (403)."""
    assert parse.detect_bot_challenge(CF_ERROR_1020, 403) is True
    # …but the SAME body on a 200 (no corroborating status) is NOT a block.
    assert parse.detect_bot_challenge(CF_ERROR_1020, 200) is False


def test_near_empty_detection():
    assert parse.looks_near_empty(JS_SHELL) is True
    assert parse.looks_near_empty(REAL_PRIVACY) is False


def test_pricing_extraction_symbols_and_codes():
    samples = parse.extract_pricing("Now $49.99 or 1,200 KES or 39.99 EUR", "u")
    currencies = {s["currency"] for s in samples}
    assert "USD" in currencies and "KES" in currencies and "EUR" in currencies
    usd = next(s for s in samples if s["currency"] == "USD")
    assert usd["amount"] == 49.99


def test_contacts_extraction():
    c = parse.extract_contacts(HOMEPAGE, parse.visible_text(HOMEPAGE))
    assert "support@acme.example" in c["emails"]
    assert any("415" in p for p in c["phones"])
    assert {"platform": "facebook", "url": "https://facebook.com/acme"} in c["social_links"]


def test_age_gate_detection():
    assert "21_plus_language" in parse.detect_age_gate(parse.visible_text(AGE_GATE_PAGE))
    assert "verification_dialog" in parse.detect_age_gate(parse.visible_text(AGE_GATE_PAGE))
    assert parse.detect_age_gate("just a normal shop") == []


# ===========================================================================
# crawl_site — orchestration & §5.2 state machine
# ===========================================================================

def test_normal_site_verifies_fetched_policies():
    mapping = {
        "https://acme.example/": page("https://acme.example/", HOMEPAGE),
        "https://acme.example/privacy": page("https://acme.example/privacy", REAL_PRIVACY),
        "https://acme.example/terms": page("https://acme.example/terms", REAL_TERMS),
        "https://acme.example/refunds": page("https://acme.example/refunds", REAL_REFUND),
    }
    result = crawl_site("https://acme.example/", fetch=fetcher(mapping),
                        rate_limiter=None, max_depth=1)

    assert result["status"] == "found"
    assert result["policies"]["privacy"]["status"] == "verified"
    assert result["policies"]["privacy"]["excerpt"]
    assert result["policies"]["privacy"]["fetch"]["signal_score"] >= parse.POLICY_SIGNAL_THRESHOLD
    assert result["policies"]["terms"]["status"] == "verified"
    assert result["policies"]["refund_return"]["status"] == "verified"
    # not-linked policies
    assert result["policies"]["shipping"]["status"] == "not_found"
    assert result["pricing"]["status"] == "found"
    assert "USD" in result["pricing"]["currencies_seen"]
    assert result["contacts"]["status"] == "found"


def test_link_present_but_content_irrelevant_is_not_verified():
    """THE §5.2 rule: a privacy link that resolves to a placeholder page is
    link_irrelevant_content, NOT verified. Link presence proves nothing."""
    mapping = {
        "https://acme.example/": page("https://acme.example/", HOMEPAGE),
        "https://acme.example/privacy": page("https://acme.example/privacy",
                                             PLACEHOLDER_PRIVACY),
    }
    result = crawl_site("https://acme.example/", fetch=fetcher(mapping),
                        rate_limiter=None, max_depth=1)
    pol = result["policies"]["privacy"]
    assert pol["status"] == "link_irrelevant_content"
    assert pol["link_url"] == "https://acme.example/privacy"   # link recorded
    assert pol["excerpt"] is None                              # but NOT verified


def test_dead_policy_link_is_link_dead():
    mapping = {
        "https://acme.example/": page("https://acme.example/", HOMEPAGE),
        "https://acme.example/privacy": page("https://acme.example/privacy",
                                             "<h1>Not found</h1>", status=404),
    }
    result = crawl_site("https://acme.example/", fetch=fetcher(mapping),
                        rate_limiter=None, max_depth=1)
    assert result["policies"]["privacy"]["status"] == "link_dead"


def test_policy_link_our_side_fetch_failure_is_link_found_unverified():
    """Link found, but WE couldn't fetch it (timeout) — distinct from dead or
    absent; must not count as verified."""
    mapping = {"https://acme.example/": page("https://acme.example/", HOMEPAGE)}
    errors = {"https://acme.example/privacy": FetchError("timeout")}
    result = crawl_site("https://acme.example/", fetch=fetcher(mapping, errors),
                        rate_limiter=None, max_depth=1)
    pol = result["policies"]["privacy"]
    assert pol["status"] == "link_found_unverified"
    assert pol["link_url"] == "https://acme.example/privacy"
    assert pol["unverified_reason"] == "fetch_error"     # bad luck, not a signal


def test_policy_link_to_internal_ip_is_guard_blocked_signal():
    """A policy link that turns out to point inward is blocked by the guard —
    unverified, never verified, AND the guard_blocked reason is preserved (a
    policy link resolving to an internal address is a signal in its own right)."""
    mapping = {"https://acme.example/": page("https://acme.example/", HOMEPAGE)}
    errors = {"https://acme.example/privacy": SSRFBlockedError("internal")}
    result = crawl_site("https://acme.example/", fetch=fetcher(mapping, errors),
                        rate_limiter=None, max_depth=1)
    pol = result["policies"]["privacy"]
    assert pol["status"] == "link_found_unverified"
    assert pol["unverified_reason"] == "guard_blocked"   # distinct from a timeout


def test_no_policies_site_reports_not_found_not_false_positive():
    bare = "<html><body><h1>Hello</h1><p>Nothing here but a greeting.</p></body></html>"
    mapping = {"https://acme.example/": page("https://acme.example/", bare)}
    result = crawl_site("https://acme.example/", fetch=fetcher(mapping),
                        rate_limiter=None, max_depth=1)
    for ptype in parse.POLICY_TYPES:
        assert result["policies"][ptype]["status"] == "not_found"


def test_bot_blocked_site_reports_blocked_not_empty():
    """A site that challenges us must say 'could not verify', never report
    empty/false-negative results."""
    mapping = {"https://acme.example/": page("https://acme.example/", BOT_WALL, status=403)}
    result = crawl_site("https://acme.example/", fetch=fetcher(mapping),
                        rate_limiter=None, max_depth=1)
    assert result["status"] == "blocked"
    assert result["bot_challenge_detected"] is True
    for ptype in parse.POLICY_TYPES:
        assert result["policies"][ptype]["status"] == "blocked"
    assert result["pricing"]["status"] == "blocked"
    assert result["contacts"]["status"] == "blocked"
    assert result["age_gate"]["status"] == "blocked"


def test_age_gate_surfaces_at_site_level():
    """End-to-end wiring: an age-gate landing page is reported by crawl_site,
    not just by the pure detector."""
    mapping = {"https://acme.example/": page("https://acme.example/", AGE_GATE_PAGE)}
    result = crawl_site("https://acme.example/", fetch=fetcher(mapping),
                        rate_limiter=None, max_depth=1)
    assert result["age_gate"]["status"] == "found"
    assert "21_plus_language" in result["age_gate"]["indicators"]
    assert "verification_dialog" in result["age_gate"]["indicators"]


def test_js_heavy_site_flags_limitation_and_suspected_render():
    mapping = {"https://acme.example/": page("https://acme.example/", JS_SHELL)}
    result = crawl_site("https://acme.example/", fetch=fetcher(mapping),
                        rate_limiter=None, max_depth=1)
    assert result["pricing"]["js_rendered_suspected"] is True
    assert any("JS-rendered" in lim for lim in result["limitations"])
    assert result["render_engine_used"] == "static"


def test_render_extracts_policies_from_js_shell_engine_mixed():
    """A near-empty static homepage is RENDERED; the rendered DOM reveals policy
    links which are then fetched and content-verified. Because the policy pages
    themselves were static, render_engine_used is 'mixed'."""
    mapping = {
        "https://acme.example/": page("https://acme.example/", CDNJS_SPA_SHELL),
        "https://acme.example/privacy": page("https://acme.example/privacy", REAL_PRIVACY),
        "https://acme.example/terms": page("https://acme.example/terms", REAL_TERMS),
        "https://acme.example/refunds": page("https://acme.example/refunds", REAL_REFUND),
    }
    result = crawl_site("https://acme.example/", fetch=fetcher(mapping),
                        render=renderer({"https://acme.example/": RENDERED_HOME}),
                        rate_limiter=None, max_depth=1)
    assert result["status"] == "found"
    assert result["render_engine_used"] == "mixed"
    assert result["policies"]["privacy"]["status"] == "verified"
    assert result["policies"]["terms"]["status"] == "verified"
    # rendering succeeded ⇒ NO js-not-extracted limitation
    assert not any("JS-rendered" in lim for lim in result["limitations"])
    assert result["pricing"]["js_rendered_suspected"] is False


def test_render_single_page_engine_is_playwright():
    """When every fetched page came from the renderer, the engine is
    'playwright' (not 'mixed')."""
    mapping = {
        "https://acme.example/": page("https://acme.example/", JS_SHELL),
        "https://acme.example/privacy": page("https://acme.example/privacy", REAL_PRIVACY),
    }
    result = crawl_site("https://acme.example/", fetch=fetcher(mapping),
                        render=renderer({"https://acme.example/": RENDERED_HOME}),
                        rate_limiter=None, max_depth=0)   # no BFS link-following
    assert result["render_engine_used"] == "playwright"
    assert result["policies"]["privacy"]["status"] == "verified"  # link fetched directly


def test_render_failure_degrades_honestly_not_blocked():
    """If rendering itself fails, report it honestly: crawl still 'found', engine
    'static', a render_failed limitation AND the JS-rendered note — never a
    silent empty result or a false 'blocked'."""
    mapping = {"https://acme.example/": page("https://acme.example/", JS_SHELL)}
    result = crawl_site("https://acme.example/", fetch=fetcher(mapping),
                        render=renderer({}),   # every render raises RenderError
                        rate_limiter=None, max_depth=1)
    assert result["status"] == "found"
    assert result["bot_challenge_detected"] is False
    assert result["render_engine_used"] == "static"
    assert any("render_failed" in lim for lim in result["limitations"])
    assert any("JS-rendered" in lim for lim in result["limitations"])
    assert result["pricing"]["js_rendered_suspected"] is True


def test_soft_404_spa_policy_page_is_rendered_and_verified():
    """A policy LINK whose direct GET is a near-empty soft-404 SPA shell (the
    real bayes.co.ke shape) must be RENDERED and content-verified — §5.2: the
    rendered content decides, never the 404 status."""
    rich_home = ("<html><body><h1>Shop</h1><p>" +
                 ("Welcome to our server-rendered store with plenty of real "
                  "visible content on the landing page. " * 5) +
                 "</p><a href='/privacy'>Privacy Policy</a></body></html>")
    mapping = {
        "https://acme.example/": page("https://acme.example/", rich_home),
        # /privacy direct GET → soft-404 near-empty SPA shell
        "https://acme.example/privacy": page("https://acme.example/privacy",
                                             JS_SHELL, status=404),
    }
    result = crawl_site("https://acme.example/", fetch=fetcher(mapping),
                        render=renderer({"https://acme.example/privacy": REAL_PRIVACY}),
                        rate_limiter=None, max_depth=0)
    pol = result["policies"]["privacy"]
    assert pol["status"] == "verified"          # rendered soft-404 → real policy
    assert pol["excerpt"]
    assert result["render_engine_used"] == "mixed"   # only the policy page rendered


def test_genuine_404_stays_link_dead_when_render_off():
    """A near-empty 404 with rendering OFF is still link_dead — no false verify."""
    mapping = {
        "https://acme.example/": page("https://acme.example/", HOMEPAGE),
        "https://acme.example/privacy": page("https://acme.example/privacy",
                                             "<h1>Not found</h1>", status=404),
    }
    result = crawl_site("https://acme.example/", fetch=fetcher(mapping),
                        render=None, rate_limiter=None, max_depth=1)
    assert result["policies"]["privacy"]["status"] == "link_dead"


def test_well_known_path_probe_finds_unlinked_policy():
    """zamupay-shaped: the homepage MENTIONS 'Privacy Policy' in TEXT but exposes
    no <a href> for it (a JS click-handler footer). The well-known-path probe
    finds and CONTENT-verifies /privacy-policy. 'shipping' is NOT mentioned, so
    it is never probed — the mention gate holds."""
    home = ("<html><body><h1>Pay</h1><p>" +
            ("A modern payments platform for businesses across the region. " * 6) +
            "</p><footer><span>Privacy Policy</span>"
            "<span>Terms &amp; Conditions</span></footer></body></html>")
    calls = []
    mapping = {
        "https://acme.example/": page("https://acme.example/", home),
        "https://acme.example/privacy-policy":
            page("https://acme.example/privacy-policy", REAL_PRIVACY),
    }

    def tracking_fetch(url, **kw):
        calls.append(url)
        if url in mapping:
            return mapping[url]
        raise FetchError("no fixture")

    result = crawl_site("https://acme.example/", fetch=tracking_fetch, render=None,
                        rate_limiter=None, max_depth=1)
    priv = result["policies"]["privacy"]
    assert priv["status"] == "verified"                      # found by probe
    assert priv["probed"] is True                            # provenance recorded
    assert priv["link_url"].endswith("/privacy-policy")
    # shipping was never mentioned → the gate must have skipped probing it
    assert result["policies"]["shipping"]["status"] == "not_found"
    assert not any("shipping" in u for u in calls)


def test_probe_does_not_run_for_unmentioned_policies():
    """A site that mentions NO policy names triggers ZERO probe fetches — the
    probe never fans out conventional paths on arbitrary sites."""
    bare = "<html><body><h1>Hello</h1><p>Just a greeting, nothing else here.</p></body></html>"
    calls = []

    def tracking_fetch(url, **kw):
        calls.append(url)
        if url == "https://acme.example/":
            return page("https://acme.example/", bare)
        raise FetchError("no fixture")

    result = crawl_site("https://acme.example/", fetch=tracking_fetch, render=None,
                        rate_limiter=None, max_depth=1)
    for ptype in parse.POLICY_TYPES:
        assert result["policies"][ptype]["status"] == "not_found"
    # Discovery always tries sitemap.xml (one bounded, guarded fetch) — but with
    # NO policy mentioned, ZERO conventional probe paths fan out.
    assert set(calls) == {"https://acme.example/", "https://acme.example/sitemap.xml"}
    assert not any(w in u for u in calls
                   for w in ("privacy", "refund", "return", "terms", "shipping", "cookie"))


def test_render_is_not_attempted_on_a_bot_wall():
    """A genuine bot challenge is terminal — do NOT spend a render on it (and
    never send a browser into a challenge loop)."""
    mapping = {"https://acme.example/": page("https://acme.example/", BOT_WALL, status=403)}
    result = crawl_site("https://acme.example/", fetch=fetcher(mapping),
                        render=render_must_not_run,   # asserts if called
                        rate_limiter=None, max_depth=1)
    assert result["status"] == "blocked"
    assert result["render_engine_used"] == "static"


def test_render_disabled_keeps_static_behaviour():
    """render=None (rendering off) reproduces the pre-Playwright behaviour: a JS
    shell stays near-empty, engine static, 'not enabled' limitation."""
    mapping = {"https://acme.example/": page("https://acme.example/", JS_SHELL)}
    result = crawl_site("https://acme.example/", fetch=fetcher(mapping),
                        render=None, rate_limiter=None, max_depth=1)
    assert result["render_engine_used"] == "static"
    assert any("not enabled" in lim for lim in result["limitations"])


def test_cdnjs_cloudflare_spa_flows_to_js_rendered_not_blocked():
    """End-to-end regression (bayes.co.ke): the SPA shell must report a
    successful (JS-rendered) crawl, NOT a bot block — policies come back
    not_found with a JS limitation, never the 'blocked' false negative."""
    mapping = {"https://acme.example/": page("https://acme.example/", CDNJS_SPA_SHELL)}
    result = crawl_site("https://acme.example/", fetch=fetcher(mapping),
                        rate_limiter=None, max_depth=1)
    assert result["status"] == "found"                  # NOT "blocked"
    assert result["bot_challenge_detected"] is False
    assert result["pricing"]["js_rendered_suspected"] is True
    assert any("JS-rendered" in lim for lim in result["limitations"])
    for ptype in parse.POLICY_TYPES:
        # honest "not_found" (JS content unseen), never a "blocked" mislabel
        assert result["policies"][ptype]["status"] == "not_found"


def test_unreachable_start_is_error():
    result = crawl_site("https://acme.example/", fetch=fetcher({}), rate_limiter=None)
    assert result["status"] == "error"
    assert result["pages_crawled"] == 0


def test_crawl_stays_within_registrable_domain_and_page_limit():
    linky = ("<html><body>" +
             "".join(f'<a href="https://acme.example/p{i}">{i}</a>' for i in range(10)) +
             '<a href="https://evil.other.com/x">off</a></body></html>')
    mapping = {"https://acme.example/": page("https://acme.example/", linky)}
    for i in range(10):
        u = f"https://acme.example/p{i}"
        mapping[u] = page(u, f"<p>page {i} content here</p>")
    # off-domain fixture deliberately absent — if we tried to crawl it, FetchError
    result = crawl_site("https://acme.example/", fetch=fetcher(mapping),
                        rate_limiter=None, max_pages=4, max_depth=2)
    assert result["pages_crawled"] == 4              # capped
    assert result["status"] == "found"               # off-domain never fetched


def test_robots_disallow_is_respected():
    mapping = {
        "https://acme.example/": page("https://acme.example/",
                                      '<a href="/secret">s</a><a href="/ok">o</a>'
                                      '<p>home page text</p>'),
        "https://acme.example/ok": page("https://acme.example/ok", "<p>ok page text</p>"),
        "https://acme.example/secret": page("https://acme.example/secret", "<p>secret</p>"),
    }
    robots = {"status": "found", "crawl_delay": None, "disallowed_paths": ["/secret"]}
    result = crawl_site("https://acme.example/", robots=robots, fetch=fetcher(mapping),
                        rate_limiter=None, max_depth=1)
    assert result["pages_crawled"] == 2  # home + /ok, /secret skipped
    assert any("robots_disallowed" in lim for lim in result["limitations"])


# ===========================================================================
# pipeline wiring
# ===========================================================================

@pytest.mark.django_db
def test_pipeline_populates_crawl(client):
    resp = client.post("/api/v1/investigate/", {"url": "merchant.example"},
                       content_type="application/json")
    from investigations.models import Investigation

    inv = Investigation.objects.get(id=resp.json()["investigation_id"])
    assert inv.status == Investigation.Status.DONE
    assert inv.crawl["status"] == "found"
    assert "policies" in inv.crawl


@pytest.mark.django_db
def test_crawl_module_crash_is_isolated(client):
    with mock.patch("investigations.tasks.crawl_site",
                    side_effect=RuntimeError("bs4 exploded")):
        resp = client.post("/api/v1/investigate/", {"url": "merchant.example"},
                           content_type="application/json")
    from investigations.models import Investigation

    inv = Investigation.objects.get(id=resp.json()["investigation_id"])
    assert inv.status == Investigation.Status.DONE   # pipeline survived
    assert inv.crawl["status"] == "error"            # distinguishable
