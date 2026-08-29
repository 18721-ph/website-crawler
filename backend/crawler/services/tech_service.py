"""
Phase 6 — Technology fingerprinting (schema §6).

A Wappalyzer-style detector, but built in-house on a curated signature set
rather than pulling a heavy, now-proprietary/unmaintained dependency (same
judgment as deferring Playwright: control + testability over a fragile lib).

detect() is a PURE function over (headers, html) — fixture-testable with no
network. fingerprint_tech() does the one guarded fetch and delegates.

Signatures match on definitive evidence (response headers, Set-Cookie, <meta
generator>) at `high` confidence, and on softer HTML/script heuristics at
`medium`. Output is a simple deduplicated list per the schema.
"""

import re

from bs4 import BeautifulSoup

from ..net.fetch import FetchError, polite_rate_limit, safe_fetch

# Each signature: name, category, and one or more matcher groups. A signature
# fires if ANY of its matchers hits. `confidence` is the tag applied when it does.
SIGNATURES = [
    # --- CDN / edge ---
    {"name": "Cloudflare", "category": "cdn", "confidence": "high",
     "headers": {"server": r"cloudflare", "cf-ray": r".+", "cf-cache-status": r".+"}},
    {"name": "Fastly", "category": "cdn", "confidence": "high",
     "headers": {"x-served-by": r"cache-.*", "x-fastly-request-id": r".+"}},
    {"name": "Amazon CloudFront", "category": "cdn", "confidence": "high",
     "headers": {"x-amz-cf-id": r".+", "via": r"cloudfront"}},
    {"name": "Akamai", "category": "cdn", "confidence": "high",
     "headers": {"x-akamai-transformed": r".+", "server": r"akamai"}},
    # --- servers / PaaS ---
    {"name": "nginx", "category": "server", "confidence": "high",
     "headers": {"server": r"nginx"}},
    {"name": "Apache", "category": "server", "confidence": "high",
     "headers": {"server": r"apache"}},
    {"name": "Microsoft IIS", "category": "server", "confidence": "high",
     "headers": {"server": r"iis|microsoft-iis"}},
    {"name": "GitHub Pages", "category": "paas", "confidence": "high",
     "headers": {"server": r"github\.com"}},
    {"name": "Vercel", "category": "paas", "confidence": "high",
     "headers": {"server": r"vercel", "x-vercel-id": r".+"}},
    {"name": "Netlify", "category": "paas", "confidence": "high",
     "headers": {"server": r"netlify", "x-nf-request-id": r".+"}},
    # --- languages / frameworks (server-side) ---
    {"name": "PHP", "category": "language", "confidence": "high",
     "headers": {"x-powered-by": r"php"}},
    {"name": "ASP.NET", "category": "framework", "confidence": "high",
     "headers": {"x-powered-by": r"asp\.net", "x-aspnet-version": r".+"}},
    {"name": "Laravel", "category": "framework", "confidence": "high",
     "cookies": r"laravel_session|xsrf-token"},
    {"name": "Ruby on Rails", "category": "framework", "confidence": "high",
     "cookies": r"_session_id", "headers": {"x-powered-by": r"phusion passenger"}},
    {"name": "Express", "category": "framework", "confidence": "high",
     "headers": {"x-powered-by": r"express"}},
    # --- CMS / commerce ---
    {"name": "WordPress", "category": "cms", "confidence": "high",
     "meta_generator": r"wordpress", "html": [r"/wp-content/", r"/wp-includes/"]},
    {"name": "Drupal", "category": "cms", "confidence": "high",
     "meta_generator": r"drupal", "headers": {"x-generator": r"drupal"},
     "html": [r"/sites/default/files/"]},
    {"name": "Joomla", "category": "cms", "confidence": "high",
     "meta_generator": r"joomla"},
    {"name": "Wix", "category": "cms", "confidence": "high",
     "headers": {"x-wix-request-id": r".+", "server": r"pepyaka"},
     "html": [r"static\.wixstatic\.com"]},
    {"name": "Squarespace", "category": "cms", "confidence": "high",
     "headers": {"server": r"squarespace"}, "html": [r"static1\.squarespace\.com"]},
    {"name": "Ghost", "category": "cms", "confidence": "medium",
     "meta_generator": r"ghost"},
    # NB: e-commerce HTML markers must be ASSET-PATH specific, never bare brand
    # names — a page that merely links to or mentions "shopify.com"/"woocommerce"
    # is not built on it. Matching mentions is the classic fingerprint false
    # positive; every pattern here requires a first-party asset/module path.
    {"name": "Shopify", "category": "ecommerce", "confidence": "high",
     "headers": {"x-shopify-stage": r".+", "x-shopid": r".+"},
     "cookies": r"_shopify|_secure_session_id",
     "html": [r"cdn\.shopify\.com"]},
    {"name": "WooCommerce", "category": "ecommerce", "confidence": "medium",
     "cookies": r"woocommerce_",
     "html": [r"/wp-content/plugins/woocommerce", r"woocommerce/assets"]},
    {"name": "Magento", "category": "ecommerce", "confidence": "medium",
     "cookies": r"x-magento",
     "html": [r"/static/version\d", r"/mage/", r"magento_\w"]},
    {"name": "BigCommerce", "category": "ecommerce", "confidence": "medium",
     "html": [r"cdn\d+\.bigcommerce\.com"]},
    # --- JS frameworks / libraries (heuristic) ---
    {"name": "React", "category": "js-framework", "confidence": "medium",
     "html": [r"data-reactroot", r"data-reactid"], "scripts": [r"/react(\.min)?\.js"]},
    {"name": "Vue.js", "category": "js-framework", "confidence": "medium",
     "html": [r"data-v-[0-9a-f]{8}"], "scripts": [r"/vue(\.min|\.runtime)?\.js"]},
    {"name": "Angular", "category": "js-framework", "confidence": "medium",
     "html": [r"ng-version", r"ng-app"]},
    {"name": "Next.js", "category": "js-framework", "confidence": "high",
     "headers": {"x-powered-by": r"next\.js"}, "html": [r"/_next/static/"]},
    {"name": "jQuery", "category": "js-library", "confidence": "medium",
     "scripts": [r"jquery[.-]"]},
    {"name": "Bootstrap", "category": "css-framework", "confidence": "medium",
     "scripts": [r"bootstrap(\.min)?\.js"], "html": [r"bootstrap(\.min)?\.css"]},
    # --- analytics / tags ---
    {"name": "Google Analytics", "category": "analytics", "confidence": "medium",
     "scripts": [r"google-analytics\.com/analytics\.js", r"gtag/js",
                 r"googletagmanager\.com/gtag"]},
    {"name": "Google Tag Manager", "category": "analytics", "confidence": "medium",
     "scripts": [r"googletagmanager\.com/gtm\.js"], "html": [r"googletagmanager\.com/ns\.html"]},
    {"name": "Meta Pixel", "category": "analytics", "confidence": "medium",
     "scripts": [r"connect\.facebook\.net/.*/fbevents\.js"]},
    {"name": "HubSpot", "category": "marketing", "confidence": "medium",
     "scripts": [r"js\.hs-scripts\.com", r"js\.hsforms\.net"]},
]


def fingerprint_tech(url, *, fetch=safe_fetch, rate_limiter=polite_rate_limit) -> dict:
    """One guarded fetch of the landing page, then pure detection over its
    headers + HTML. SSRF blocks propagate (pipeline records ssrf); other fetch
    failures become a distinguishable error state, never a false 'no tech'."""
    try:
        res = fetch(url, rate_limiter=rate_limiter)
    except FetchError:
        return {"status": "error", "technologies": []}
    headers = {k.lower(): v for k, v in res.headers.items()}
    html = res.content.decode("utf-8", errors="replace")
    techs = detect(headers, html)
    return {"status": "found" if techs else "not_found", "technologies": techs}


def detect(headers: dict, html: str) -> list[dict]:
    """Pure: (response headers, HTML) -> deduplicated technology list."""
    headers = {k.lower(): (v or "") for k, v in headers.items()}
    set_cookie = headers.get("set-cookie", "").lower()
    soup = BeautifulSoup(html or "", "html.parser")

    generator = ""
    meta = soup.find("meta", attrs={"name": re.compile(r"^generator$", re.I)})
    if meta and meta.get("content"):
        generator = meta["content"].lower()

    script_srcs = " ".join(s.get("src", "") for s in soup.find_all("script"))
    link_hrefs = " ".join(link.get("href", "") for link in soup.find_all("link"))
    scripts_blob = f"{script_srcs} {link_hrefs}".lower()
    html_low = (html or "").lower()

    results = []
    for sig in SIGNATURES:
        if _matches(sig, headers, set_cookie, generator, scripts_blob, html_low):
            results.append({"name": sig["name"], "category": sig["category"],
                            "confidence": sig["confidence"]})
    # dedupe by name, stable order
    seen = set()
    deduped = []
    for r in results:
        if r["name"] not in seen:
            seen.add(r["name"])
            deduped.append(r)
    return deduped


def _matches(sig, headers, set_cookie, generator, scripts_blob, html_low) -> bool:
    for header, pattern in sig.get("headers", {}).items():
        value = headers.get(header)
        if value and re.search(pattern, value, re.I):
            return True
    if "cookies" in sig and set_cookie and re.search(sig["cookies"], set_cookie, re.I):
        return True
    if "meta_generator" in sig and generator and re.search(sig["meta_generator"], generator, re.I):
        return True
    for pattern in sig.get("scripts", []):
        if re.search(pattern, scripts_blob, re.I):
            return True
    for pattern in sig.get("html", []):
        if re.search(pattern, html_low, re.I):
            return True
    return False
