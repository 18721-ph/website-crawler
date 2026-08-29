"""
Pure HTML/text analysis for Phase 5 — no network, no I/O. Every function here
takes already-fetched content and returns structured data, so the whole
extraction layer is testable against local fixture pages (Phase 5 DoD).
"""

import re
from difflib import SequenceMatcher
from urllib.parse import parse_qsl, unquote_plus, urljoin, urlsplit

from bs4 import BeautifulSoup

from ..net.guard import TRACKING_PARAMS

POLICY_TYPES = ("privacy", "terms", "refund_return", "shipping", "cookie")

# Anchor text / href hints that mark a link as a CANDIDATE for a policy type.
# Finding one only makes the link a candidate — it is NEVER proof the policy
# exists (§5.2). Verification happens by fetching and classifying the target.
POLICY_LINK_HINTS = {
    "privacy": ("privacy", "privacy policy", "privacy notice", "data protection"),
    "terms": ("terms", "terms of service", "terms of use", "terms and conditions",
              "terms & conditions", "conditions of use", "legal", "tos"),
    "refund_return": ("refund", "return", "returns", "refund policy", "return policy",
                      "returns & refunds", "money back", "cancellation"),
    "shipping": ("shipping", "delivery", "shipping policy", "shipping & returns",
                 "delivery information", "dispatch"),
    "cookie": ("cookie", "cookies", "cookie policy", "cookie notice", "cookie settings"),
}

# Conventional URL paths per policy, tried as a BOUNDED fallback ONLY when the
# site clearly mentions a policy by name but exposes no crawlable <a href> for
# it — e.g. a footer that navigates via JS click handlers on <span>/<div>
# instead of real links (a real SPA pattern, e.g. zamupay.com). Probing is still
# content-verified (§5.2): a path only counts if what it serves reads like that
# policy. Ordered most-conventional first; the first that verifies wins.
WELL_KNOWN_POLICY_PATHS = {
    "privacy": ("/privacy-policy", "/privacy", "/privacy-notice", "/legal/privacy"),
    "terms": ("/terms-and-conditions", "/terms", "/terms-of-service",
              "/terms-of-use", "/legal/terms"),
    "refund_return": ("/refund-policy", "/return-policy", "/refunds", "/returns"),
    "shipping": ("/shipping-policy", "/shipping", "/delivery-policy"),
    "cookie": ("/cookie-policy", "/cookies", "/cookie-notice"),
}


def policy_mentioned(text: str, policy_type: str) -> bool:
    """True if the page text references this policy BY NAME (a strong hint the
    site has it) — gates the well-known-path probe so we only probe policies the
    site actually names, never every path on every site. Uses the multi-word
    hints only, so an incidental bare 'terms' / 'delivery' in prose does NOT
    trigger a probe."""
    low = (text or "").lower()
    specific = [h for h in POLICY_LINK_HINTS[policy_type] if " " in h]
    return any(h in low for h in specific)


# ===========================================================================
# v1.5 — candidate discovery, ranking & multi-signal confidence
#
# Replaces the old first-substring-match-wins selection (which let a login URL's
# `?return=` param win the refund slot — see the Jumia diagnosis). Matching is
# TOKEN/PHRASE-aware, never raw substring, and query params are handled by ROLE:
# a policy word in a redirect/tracking param is NOT a signal; a content param
# value (?page=create+a+return) IS.
# ===========================================================================

# Query params whose NAME marks a redirect/flow/session, never page content — a
# policy word inside their VALUE is not a policy signal (this is exactly why
# `?return=%2F` on a login URL must not match "refund/return").
FLOW_QUERY_PARAMS = {
    "return", "returnurl", "return_url", "redirect", "redirect_uri", "redirecturl",
    "next", "ref", "referrer", "referer", "callback", "continue", "url", "dest",
    "destination", "goto", "go", "r", "u", "session", "sid", "sessionid",
    "token", "csrf", "state", "auth",
}

# Strong, self-labeling phrases — the site naming the policy plainly. A match in
# ANCHOR TEXT is the strongest signal there is (§5.2: "a page the site itself
# labels 'Returns and Refunds Policy' is strong evidence").
POLICY_STRONG_PHRASES = {
    "privacy": ("privacy policy", "privacy notice", "privacy statement",
                "data protection policy", "data protection notice"),
    "terms": ("terms of service", "terms of use", "terms and conditions",
              "terms & conditions", "conditions of use", "user agreement"),
    "refund_return": ("refund policy", "return policy", "returns policy",
                      "returns and refunds", "returns & refunds", "return and refund",
                      "refund and return", "cancellation policy", "returns and refunds policy"),
    "shipping": ("shipping policy", "delivery policy", "shipping and delivery",
                 "shipping information", "delivery information", "shipping & delivery"),
    "cookie": ("cookie policy", "cookies policy", "cookie notice", "cookies notice"),
}

# Individual tokens (whole-word) — a weaker signal than a full phrase. Kept tight:
# "legal" is deliberately NOT a terms token (too generic — it mislabeled Jumia's
# "I accept the Legal Terms" → privacy page); the strong phrases carry terms.
POLICY_TOKENS = {
    "privacy": ("privacy",),
    "terms": ("terms", "tos"),
    "refund_return": ("refund", "refunds", "return", "returns", "cancellation"),
    "shipping": ("shipping", "delivery", "dispatch"),
    "cookie": ("cookie", "cookies"),
}

# Broad legal/policy vocabulary for discovered_policies (v1.5) — everything
# BEYOND the five required types. Best-guess label from anchor/URL.
DISCOVERED_POLICY_LABELS = {
    "aml_kyc": ("anti-money laundering", "aml policy", "know your customer", "kyc policy"),
    "acceptable_use": ("acceptable use", "fair use policy", "aup"),
    "accessibility": ("accessibility",),
    "dispute_resolution": ("dispute resolution", "complaints policy", "grievance"),
    "store_credit": ("store credit",),
    "disclaimer": ("disclaimer",),
    "community_guidelines": ("community guidelines", "code of conduct"),
    "warranty": ("warranty policy", "guarantee policy"),
    "security": ("security policy", "responsible disclosure", "vulnerability disclosure"),
    "modern_slavery": ("modern slavery", "anti-slavery"),
    "intellectual_property": ("intellectual property policy", "copyright policy", "dmca"),
    "data_protection": ("data protection", "gdpr"),
    "anti_bribery": ("anti-bribery", "anti-corruption"),
}
# Generic "this looks legal/policy-ish" tokens — gate for discovered_policies.
_LEGALISH_TOKENS = ("policy", "policies", "notice", "terms", "legal", "agreement",
                    "guidelines", "disclaimer", "compliance", "conditions")


def _tokenize(text: str) -> str:
    """Lowercased, separator-normalized text for whole-word matching."""
    return re.sub(r"[/\-_+.]+", " ", (text or "").lower())


def _token_present(haystack: str, token: str) -> bool:
    """Whole-word / phrase match — NOT substring. 'return' matches 'return policy'
    but not 'returned' or the 'return' inside '?return='(handled upstream)."""
    return re.search(r"(?<![a-z0-9])" + re.escape(token) + r"(?![a-z0-9])", haystack) is not None


def candidate_signal_text(url: str, anchor_text: str = "") -> str:
    """The text a policy match is scored against: anchor text + URL path tokens +
    the VALUES of content-bearing query params. Redirect/session/tracking param
    values are EXCLUDED, and param NAMES never contribute — so `?return=%2F` on a
    login URL yields no 'return' signal, while `?page=create+a+return` does."""
    parts = urlsplit(url or "")
    path = _tokenize(parts.path)
    q_values = []
    for k, v in parse_qsl(parts.query, keep_blank_values=True):
        name = k.lower()
        if name in FLOW_QUERY_PARAMS or name in TRACKING_PARAMS:
            continue
        q_values.append(_tokenize(unquote_plus(v)))
    return " ".join([_tokenize(anchor_text), path, *q_values]).strip()


def rank_policy_candidate(url: str, anchor_text: str, region: str, policy_type: str) -> float:
    """Signal strength that this candidate is `policy_type`, BEFORE fetching.
    Anchor > URL; strong phrase > bare token; nav/footer gets a small bonus.
    A candidate that matches nowhere scores 0 and is dropped."""
    anchor = _tokenize(anchor_text)
    sig = candidate_signal_text(url, anchor_text)
    phrases = POLICY_STRONG_PHRASES[policy_type]
    tokens = POLICY_TOKENS[policy_type]
    score = 0.0
    if any(p in anchor for p in phrases):                     # site labeled it plainly
        score += 1.0
    elif any(_token_present(anchor, t) for t in tokens):      # bare token in anchor
        score += 0.5
    if any(p in sig for p in phrases):                        # phrase in URL/query
        score += 0.5
    elif any(_token_present(sig, t) for t in tokens):         # token in URL/query
        score += 0.3
    if region in ("nav", "footer") and score > 0:
        score += 0.2
    return round(score, 3)


def context_confidence(url: str, anchor_text: str, title: str, policy_type: str) -> float:
    """0–1 confidence from CONTEXT only (anchor + URL + title) — no body content.
    Feeds the blended confidence and is high when the site plainly labels the
    page, even if the body later fails to verify."""
    anchor = _tokenize(anchor_text)
    sig = candidate_signal_text(url, anchor_text)
    title_t = _tokenize(title)
    phrases = POLICY_STRONG_PHRASES[policy_type]
    tokens = POLICY_TOKENS[policy_type]
    c = 0.0
    if any(p in anchor for p in phrases):
        c = max(c, 0.9)
    elif any(_token_present(anchor, t) for t in tokens):
        c = max(c, 0.55)
    if any(p in title_t for p in phrases):
        c = max(c, 0.85)
    elif any(_token_present(title_t, t) for t in tokens):
        c = max(c, 0.5)
    if any(p in sig for p in phrases):
        c = max(c, 0.7)
    elif any(_token_present(sig, t) for t in tokens):
        c = max(c, 0.4)
    return round(min(c, 1.0), 3)


def blend_confidence(context: float, content_score: float) -> float:
    """Blend context (anchor+URL+title) with body content_score into one 0–1.
    Content is weighted highest (it is the source of truth), but strong context
    lifts confidence even when content is thin — so a plainly-labelled page with
    unconfirmable body reads as high-confidence-but-unverified, never a blank."""
    return round(min(1.0, 0.45 * content_score + 0.4 * context
                          + 0.15 * max(context, content_score)), 3)


def best_guess_discovered(url: str, anchor_text: str, title: str = "") -> tuple[str | None, float]:
    """For a legal/policy page BEYOND the five required types, guess a label and a
    0–1 confidence from anchor/URL/title. Returns (None, 0.0) if it doesn't look
    like a policy/legal page at all."""
    hay = " ".join([_tokenize(anchor_text), candidate_signal_text(url, anchor_text),
                    _tokenize(title)])
    best_label, best_c = None, 0.0
    for label, phrases in DISCOVERED_POLICY_LABELS.items():
        for p in phrases:
            if _tokenize(p) in hay:          # tokenize so "anti-money laundering" matches
                if 0.8 > best_c:
                    best_label, best_c = label, 0.8
    if best_label:
        return best_label, best_c
    # Generic legal-ish page with no specific label.
    if any(_token_present(hay, t) for t in _LEGALISH_TOKENS):
        return "other_legal", 0.45
    return None, 0.0


def extract_links_with_region(html: str, base_url: str) -> list[dict]:
    """Like extract_links, but tags each link with its region (nav/footer/body)
    — footer/nav links are the highest signal-to-noise for policy discovery."""
    s = soup(html)
    region_of: dict[int, str] = {}
    for tag_name, region in (("nav", "nav"), ("footer", "footer"), ("header", "nav")):
        for container in s.find_all(tag_name):
            for a in container.find_all("a", href=True):
                region_of[id(a)] = region
    # role/class heuristics for sites that don't use semantic <nav>/<footer>.
    for container in s.find_all(attrs={"class": re.compile(r"(footer|nav|menu)", re.I)}):
        for a in container.find_all("a", href=True):
            region_of.setdefault(id(a), "footer")

    out = []
    for a in s.find_all("a", href=True):
        href = a["href"].strip()
        if href.startswith(("mailto:", "tel:", "javascript:", "#")):
            continue
        absolute = urljoin(base_url, href)
        if urlsplit(absolute).scheme not in ("http", "https"):
            continue
        out.append({"url": absolute, "text": a.get_text(" ").strip(),
                    "region": region_of.get(id(a), "body")})
    return out


def parse_sitemap_urls(xml: str, base_url: str, limit: int = 2000) -> list[str]:
    """Extract <loc> URLs from a sitemap or sitemap-index. Pure parse; the caller
    fetches nested sitemaps through safe_fetch if it wants them."""
    if not xml:
        return []
    locs = re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", xml, re.I)
    out = []
    for loc in locs[:limit]:
        absolute = urljoin(base_url, loc.strip())
        if urlsplit(absolute).scheme in ("http", "https"):
            out.append(absolute)
    return out


def dedup_key(url: str) -> str:
    """Dedup key that strips ONLY tracking/flow params (utm_*, ?return=, session
    ids) but PRESERVES content-identifying params — so `?page=create+a+return`
    and `?page=track+order` stay distinct candidates, while `?utm_source=x`
    variants collapse. This is what keeps the Jumia refund page from being merged
    away, without exploding the candidate set on tracking noise."""
    parts = urlsplit(url or "")
    kept = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True)
            if k.lower() not in TRACKING_PARAMS and k.lower() not in FLOW_QUERY_PARAMS]
    kept.sort()
    query = "&".join(f"{k}={v}" for k, v in kept)
    path = (parts.path or "/").rstrip("/") or "/"
    return f"{parts.scheme}://{parts.netloc.lower()}{path}?{query}"


def content_fingerprint(text: str, length: int = 2000) -> str:
    """Normalized text prefix for near-duplicate comparison (shared-template
    detection). Cheap and deterministic."""
    return re.sub(r"\s+", " ", (text or "").lower()).strip()[:length]


def near_duplicate(a: str, b: str, threshold: float = 0.9) -> bool:
    """True if two fetched pages are near-identical text — the signal that a site
    is dominated by shared chrome/template rather than page-specific content
    (v1.5: crawl.limitations 'shared_template_content_suspected')."""
    if not a or not b:
        return False
    return SequenceMatcher(None, a, b).quick_ratio() >= threshold


# Content signal categories per policy type. classify_policy_content scores a
# fetched page by how many of these categories its text hits — that score, not
# the link, is what decides `verified`.
POLICY_CONTENT_SIGNALS = {
    "privacy": {
        "data_collection_language": ("information we collect", "personal data",
                                     "personal information", "we collect", "data we collect"),
        "usage_language": ("how we use", "use your information", "process your data",
                           "purposes"),
        "sharing_language": ("third parties", "third-party", "share your", "disclose"),
        "gdpr_mention": ("gdpr", "data protection", "your rights", "lawful basis",
                         "data protection officer", "ccpa"),
        "retention_or_security": ("retain", "retention", "security", "safeguard", "encrypt"),
    },
    "terms": {
        "agreement_language": ("agree to", "these terms", "by using", "acceptance of"),
        "liability_language": ("liability", "warranty", "disclaimer", "as is",
                               "limitation of liability"),
        "ip_language": ("intellectual property", "copyright", "trademark", "our content"),
        "governing_law": ("governing law", "jurisdiction", "arbitration", "dispute"),
        "termination_language": ("terminate", "termination", "suspend your", "breach"),
    },
    "refund_return": {
        "refund_language": ("refund", "money back", "reimburse"),
        "return_language": ("return", "returned", "send it back", "exchange"),
        "window_language": ("days", "within", "period"),
        "condition_language": ("unused", "original packaging", "receipt", "proof of purchase",
                               "condition"),
        "process_language": ("contact us", "rma", "authorization", "how to return"),
    },
    "shipping": {
        "shipping_language": ("shipping", "shipped", "ship your"),
        "delivery_language": ("delivery", "delivered", "arrive", "dispatch"),
        "carrier_language": ("carrier", "courier", "postal", "tracking", "tracking number"),
        "cost_or_time_language": ("shipping cost", "delivery time", "business days",
                                  "free shipping", "rates"),
        "region_language": ("international", "domestic", "countries", "destinations"),
    },
    "cookie": {
        "cookie_language": ("cookie", "cookies"),
        "purpose_language": ("essential", "analytics", "advertising", "functional",
                             "preferences"),
        "consent_language": ("consent", "opt out", "opt-out", "manage cookies", "accept cookies"),
        "tracking_language": ("tracking technologies", "pixel", "beacon", "third-party cookies"),
    },
}

# A verified policy must clear this fraction of its signal categories AND have
# enough text to be a real document (not a stub/placeholder). These two numbers
# are the single most consequential threshold in the schema — they decide
# whether a policy counts as present at all, feeding directly into risk scoring.
# They are the §5.2 verification thresholds; keep docs/comments in sync.
POLICY_SIGNAL_THRESHOLD = 0.4
POLICY_MIN_TEXT_LENGTH = 400

# Static pages shorter than this (visible text) are treated as "near-empty",
# i.e. probably JS-rendered — trigger for Playwright / js_rendered_suspected.
NEAR_EMPTY_TEXT_LENGTH = 200

# Unambiguous challenge language — a single match is a strong signal that the
# page IS an interstitial/block, on any HTTP status.
BOT_CHALLENGE_MARKERS = (
    "captcha", "recaptcha", "hcaptcha", "cf-challenge", "checking your browser",
    "verify you are human", "verify you are a human", "are you a robot",
    "attention required", "ddos protection", "just a moment",
    "enable javascript and cookies to continue",
)

# Weak tokens that ALSO appear in perfectly benign markup — "cloudflare" is in
# every `cdnjs.cloudflare.com` preconnect/stylesheet link; "access denied" is
# ordinary prose. These count as a challenge ONLY when a blocking HTTP status
# (401/403/429/503) corroborates them — never on their own on a 200. Without
# this split, a near-empty JS-SPA shell that merely references cdnjs.cloudflare
# .com was misread as a Cloudflare wall (a false "blocked" instead of the
# correct "JS-rendered").
BOT_CHALLENGE_WEAK_MARKERS = ("cloudflare", "access denied")

AGE_GATE_PATTERNS = {
    "18_plus_language": (r"\b18\+\b", r"over 18", r"must be (?:at least )?18",
                         r"18 years", r"are you 18"),
    "21_plus_language": (r"\b21\+\b", r"over 21", r"must be (?:at least )?21", r"21 years"),
    "verification_dialog": (r"age verification", r"verify your age", r"confirm your age",
                            r"enter your date of birth", r"are you of legal"),
}

# Bounded quantifiers (were `+`) to prevent quadratic backtracking: a long run of
# local-part characters with no `@` (or a long domain run with no `.tld`) was
# re-scanned at every start position — O(n²), a real ReDoS reachable through crawled
# page text via extract_contacts() (Phase 6C). The bounds are the RFC 5321 maxima
# (local ≤64, domain ≤255, TLD ≤24), so every valid address still matches; per-
# position work is now O(1) → linear overall.
EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+\-]{1,64}@[a-zA-Z0-9.\-]{1,255}\.[a-zA-Z]{2,24}")
# Loose international phone: optional +, groups of digits with separators, 7-15 digits.
PHONE_RE = re.compile(
    r"(?<![\w.])(?:\+?\d{1,3}[\s.\-]?)?(?:\(?\d{2,4}\)?[\s.\-]?){2,4}\d{2,4}(?![\w])"
)

CURRENCY_SYMBOLS = {
    "$": "USD", "US$": "USD", "£": "GBP", "€": "EUR", "¥": "JPY", "₹": "INR",
    "₦": "NGN", "R$": "BRL", "KSh": "KES", "Ksh": "KES", "KES": "KES",
}
CURRENCY_CODES = ("USD", "EUR", "GBP", "JPY", "INR", "NGN", "KES", "BRL", "CAD",
                  "AUD", "ZAR", "CNY", "CHF")
_SYMBOL_ALT = "|".join(re.escape(s) for s in sorted(CURRENCY_SYMBOLS, key=len, reverse=True))
# Bounded quantifiers (were `(?:…)*` and `\d+`) to prevent quadratic backtracking:
# when this amount LEADS PRICE_CODE_RE and the trailing currency code fails to match,
# an unbounded run of digits (or `,123` groups) was re-scanned at every start position
# — O(n²), a real ReDoS reachable through crawled page text (Phase 6C). The bounds far
# exceed any real price (grouped up to 10^21, or 18 plain digits, 2 decimals), so every
# valid format still matches; per-position work is now O(1) → linear overall.
_AMOUNT = r"\d{1,3}(?:[,\s]\d{3}){0,6}(?:\.\d{1,2})?|\d{1,18}(?:\.\d{1,2})?"
PRICE_SYMBOL_RE = re.compile(rf"(?P<sym>{_SYMBOL_ALT})\s?(?P<amt>{_AMOUNT})")
PRICE_CODE_RE = re.compile(rf"(?P<amt>{_AMOUNT})\s?(?P<code>{'|'.join(CURRENCY_CODES)})\b")

SOCIAL_HOSTS = {
    "facebook.com": "facebook", "fb.com": "facebook", "twitter.com": "twitter",
    "x.com": "x", "instagram.com": "instagram", "linkedin.com": "linkedin",
    "youtube.com": "youtube", "tiktok.com": "tiktok", "pinterest.com": "pinterest",
    "wa.me": "whatsapp", "t.me": "telegram",
}


def soup(html: str) -> BeautifulSoup:
    return BeautifulSoup(html or "", "html.parser")


def visible_text(html: str) -> str:
    s = soup(html)
    for tag in s(["script", "style", "noscript", "template"]):
        tag.decompose()
    return re.sub(r"\s+", " ", s.get_text(" ")).strip()


def page_title(html: str) -> str:
    """The page's <title>, falling back to its first <h1> — a strong context
    signal for classification and the discovered_policies label."""
    s = soup(html)
    if s.title and s.title.get_text(strip=True):
        return s.title.get_text(strip=True)
    h1 = s.find("h1")
    return h1.get_text(" ", strip=True) if h1 else ""


def extract_links(html: str, base_url: str) -> list[dict]:
    """All <a href> as {url, text}, resolved absolute, http(s) only."""
    out = []
    for a in soup(html).find_all("a", href=True):
        href = a["href"].strip()
        if href.startswith(("mailto:", "tel:", "javascript:", "#")):
            continue
        absolute = urljoin(base_url, href)
        if urlsplit(absolute).scheme not in ("http", "https"):
            continue
        out.append({"url": absolute, "text": a.get_text(" ").strip()})
    return out


def find_policy_links(links: list[dict]) -> dict[str, dict]:
    """Best candidate link per policy type by anchor text / href hints.
    A candidate is NOT verification — only a lead to fetch (§5.2)."""
    found: dict[str, dict] = {}
    for link in links:
        hay = f"{link['text']} {link['url']}".lower()
        for policy, hints in POLICY_LINK_HINTS.items():
            if policy in found:
                continue
            if any(hint in hay for hint in hints):
                found[policy] = link
    return found


def classify_policy_content(text: str, policy_type: str) -> tuple[list[str], float]:
    """Score fetched page text against a policy type's signal categories.
    Returns (matched_category_names, signal_score in [0,1]). This score — not
    the presence of a link — is what §5.2 uses to decide `verified`."""
    signals = POLICY_CONTENT_SIGNALS[policy_type]
    low = text.lower()
    matched = [name for name, kws in signals.items() if any(k in low for k in kws)]
    return matched, round(len(matched) / len(signals), 3)


def is_verified_policy(text: str, matched: list[str], score: float) -> bool:
    """Content genuinely reads like the policy: enough signal categories AND
    enough substance (a 3-word placeholder can't be a verified policy)."""
    return score >= POLICY_SIGNAL_THRESHOLD and len(text) >= POLICY_MIN_TEXT_LENGTH


# ===========================================================================
# v1.6 — content zoning, document-type taxonomy (topic dominance), policy index
#
# Motivation (KLYYR benchmark): a single policy document scores high for MANY
# required types (a privacy policy full-texts to shipping 1.0, cookie 1.0 …
# because it cross-references them). Selection was surviving on anchor/URL
# ranking alone. v1.6 adds a CONTENT-driven document TYPE — computed on the MAIN
# content (footer/nav stripped) — so a page is assigned to the type it is
# *primarily about*, and an opt-out/"Your Privacy Choices" page is typed
# `privacy_choices`, never the primary privacy policy.
#
# DISCOVERED_DOCUMENT_TYPE (what a page IS) is deliberately SEPARATE from the
# five REQUIRED compliance categories (what we score). The registry is extensible.
# ===========================================================================

def extract_main_text(html: str) -> tuple[str, bool]:
    """Return (main_content_text, zoned). Strips script/style, then prefers a
    semantic <main>/<article>/[role=main]; failing that, drops nav/footer/header/
    aside chrome. This is what keeps footer 'Privacy · Terms · Shipping' link text
    from dominating a document's TYPE classification (v1.6)."""
    s = soup(html)
    for tag in s(["script", "style", "noscript", "template"]):
        tag.decompose()
    region = s.find("main") or s.find(attrs={"role": "main"}) or s.find("article")
    if region is not None:
        txt = re.sub(r"\s+", " ", region.get_text(" ")).strip()
        if len(txt) >= 200:
            return txt, True
    for tag in s(["nav", "footer", "header", "aside"]):
        tag.decompose()
    body = s.find("body") or s
    return re.sub(r"\s+", " ", body.get_text(" ")).strip(), False


def extract_headings(html: str, limit: int = 8) -> list[str]:
    """h1/h2/h3 text — evidence for the debug trace and a topic signal."""
    s = soup(html)
    out = []
    for h in s.find_all(["h1", "h2", "h3"]):
        t = re.sub(r"\s+", " ", h.get_text(" ")).strip()
        if t and t not in out:
            out.append(t)
        if len(out) >= limit:
            break
    return out


# Maps a required compliance category → its document-type, and back. The five
# required categories are unchanged; these are just the type LABELS.
REQUIRED_TO_DOCTYPE = {
    "privacy": "privacy_policy", "terms": "terms", "refund_return": "refund_return",
    "shipping": "shipping_delivery", "cookie": "cookie",
}
CONTENTTYPE_TO_DOCTYPE = {
    "privacy": "privacy_policy", "terms": "terms", "refund_return": "refund_return",
    "shipping": "shipping_delivery", "cookie": "cookie",
}

# Extensible document-type registry. `content_type` (when present) points at the
# POLICY_CONTENT_SIGNALS set used to CONFIRM the type by content; types without
# one (subscription/sms/accessibility/legal_notice) are best-effort, context-led.
# `required` links a discovered type to a required compliance category (or None).
DISCOVERED_TYPES = {
    "privacy_policy": {"phrases": ("privacy policy", "privacy notice", "privacy statement",
                                   "data protection policy", "data protection notice"),
                       "content_type": "privacy", "required": "privacy"},
    "privacy_choices": {"phrases": ("your privacy choices", "privacy choices",
                                    "do not sell", "do not share", "data sharing opt",
                                    "sale of personal", "sale or sharing of personal",
                                    "limit the use of my"),
                        "content_type": "privacy", "required": None},
    "terms": {"phrases": ("terms of service", "terms of use", "terms and conditions",
                          "terms & conditions", "conditions of use", "user agreement"),
              "content_type": "terms", "required": "terms"},
    "refund_return": {"phrases": ("refund policy", "return policy", "returns policy",
                                  "returns and refunds", "returns & refunds",
                                  "cancellation policy", "return & refund"),
                      "content_type": "refund_return", "required": "refund_return"},
    "shipping_delivery": {"phrases": ("shipping policy", "delivery policy",
                                      "shipping and delivery", "shipping & delivery",
                                      "delivery information", "shipping information"),
                          "content_type": "shipping", "required": "shipping"},
    "cookie": {"phrases": ("cookie policy", "cookies policy", "cookie notice", "cookies notice"),
               "content_type": "cookie", "required": "cookie"},
    "subscription_terms": {"phrases": ("subscription terms", "subscription policy",
                                       "auto-renew", "recurring billing",
                                       "cancel anytime subscription"),
                           "content_type": None, "required": None},
    "sms_terms": {"phrases": ("sms terms", "text message terms", "messaging terms",
                              "sms policy", "mobile message"),
                  "content_type": None, "required": None},
    "accessibility": {"phrases": ("accessibility statement", "accessibility policy",
                                  "wcag", "accessibility commitment", "accessibility"),
                      "content_type": None, "required": None},
    "legal_notice": {"phrases": ("legal notice", "imprint", "impressum",
                                 "who operates"),
                     "content_type": None, "required": None},
}
# Choices/opt-out language that marks a privacy page as privacy_choices, not the
# primary privacy policy — even if it contains data-collection language.
_CHOICES_PHRASES = DISCOVERED_TYPES["privacy_choices"]["phrases"]


def _content_supports(dtype: str, content_scores: dict, main_text: str) -> bool:
    ct = DISCOVERED_TYPES[dtype].get("content_type")
    if ct is None:                       # no content model → context-led type
        return True
    return content_scores.get(ct, 0.0) >= POLICY_SIGNAL_THRESHOLD \
        and len(main_text) >= POLICY_MIN_TEXT_LENGTH


def _content_dominant(content_scores: dict):
    """The single content-type a page is PRIMARILY about, or None if ambiguous —
    a clear top score with a margin over the runner-up (topic dominance)."""
    ranked = sorted(content_scores.items(), key=lambda kv: kv[1], reverse=True)
    if not ranked or ranked[0][1] < POLICY_SIGNAL_THRESHOLD:
        return None
    top_t, top_s = ranked[0]
    second = ranked[1][1] if len(ranked) > 1 else 0.0
    return top_t if (top_s >= 0.6 or top_s - second >= 0.2) else None


def classify_document_type(url: str, anchor: str, title: str, main_text: str):
    """Assign a page its primary DOCUMENT TYPE from content + context, with
    negative/competing evidence. Returns (doc_type|None, confidence 0-1,
    evidence[], content_scores{}). Content (on MAIN text) leads; title/anchor
    support and disambiguate; footer/nav is already stripped upstream."""
    ctx = _tokenize(f"{title or ''} {anchor or ''}")
    low_main = (main_text or "").lower()
    content = {ct: classify_policy_content(main_text, ct)[1] for ct in POLICY_TYPES}

    named = {dt: [p for p in spec["phrases"] if p in ctx]
             for dt, spec in DISCOVERED_TYPES.items()}
    named = {dt: hits for dt, hits in named.items() if hits}

    # 1) privacy_choices: the page is LABELLED an opt-out / do-not-sell / "Your
    #    Privacy Choices" page (title/anchor). We key on CONTEXT, not body text —
    #    a Cookie or Terms page that merely *links to* "Privacy Choices" must not
    #    be mistyped. A body genuinely dominated by opt-out language (short page,
    #    do-not-sell wording, no full privacy content) also qualifies.
    choices = [p for p in _CHOICES_PHRASES if p in ctx]
    body_choices = (not named   # only when the page isn't already clearly labelled
                    and any(p in low_main for p in _CHOICES_PHRASES[:6])
                    and content["privacy"] < 0.6 and len(main_text) < 3000)
    if (choices or body_choices) and not ("privacy_policy" in named and content["privacy"] >= 0.6):
        why = choices or [p for p in _CHOICES_PHRASES[:6] if p in low_main]
        return "privacy_choices", 0.85, [f"opt-out/choices page: {why[:2]}"], content

    # 2) a single clearly-named type whose content supports it (or is context-led)
    supported = [dt for dt in named if _content_supports(dt, content, main_text)]
    if len(supported) == 1:
        dt = supported[0]
        ct = DISCOVERED_TYPES[dt].get("content_type")
        conf = round(min(1.0, 0.75 + 0.25 * content.get(ct or "", 0.0)), 3)
        detail = f"labelled '{named[dt][0]}'" + (f" + content {content[ct]:.2f}" if ct else "")
        return dt, conf, [detail], content
    if len(supported) > 1:                # multiple labels → content-dominant wins
        dt = max(supported,
                 key=lambda d: content.get(DISCOVERED_TYPES[d].get("content_type") or "", 0.0))
        return dt, 0.7, [f"multiple labels {list(named)}; content-dominant"], content

    # 3) no clear label → pure content dominance (topic dominance)
    ct = _content_dominant(content)
    if ct is not None:
        return CONTENTTYPE_TO_DOCTYPE[ct], round(content[ct], 3), \
            [f"content-dominant: {ct} ({content[ct]:.2f})"], content

    # 4) named but content didn't confirm (subscription/sms/accessibility/…)
    if named:
        dt = next(iter(named))
        return dt, 0.5, [f"labelled '{named[dt][0]}' (no content model)"], content

    # 5) generic legal/policy page
    if any(_token_present(ctx, t) for t in _LEGALISH_TOKENS):
        return "other_legal", 0.4, ["generic legal/policy label"], content
    return None, 0.0, [], content


def is_policy_index(links: list[dict], text: str = "") -> bool:
    """Structural detection of a policy/legal INDEX page: several DISTINCT internal
    links whose anchors name policy/legal documents. No hardcoded URL — a page
    qualifies by exposing a structured list of legal destinations."""
    policy_dests = set()
    for ln in links or []:
        anchor = _tokenize(ln.get("text", ""))
        hit = any(any(p in anchor for p in spec["phrases"]) for spec in DISCOVERED_TYPES.values()) \
            or any(_token_present(anchor, t)
                   for t in ("privacy", "terms", "refund", "returns", "shipping",
                             "delivery", "cookie", "policy", "legal"))
        if hit:
            policy_dests.add(dedup_key(ln.get("url", "")))
    return len(policy_dests) >= 4        # a structured list, not one stray footer link


def detect_bot_challenge(html: str, http_status: int | None) -> bool:
    low = (html or "").lower()
    strong = any(m in low for m in BOT_CHALLENGE_MARKERS)
    weak = any(m in low for m in BOT_CHALLENGE_WEAK_MARKERS)
    # On a blocking status the status IS the corroboration, so a weak vendor
    # token (cloudflare / access-denied) is allowed to count alongside strong.
    if http_status in (401, 403, 429, 503) and (strong or weak):
        return True
    # On a 200 with a tiny body, ONLY unambiguous challenge language counts. A
    # weak token alone here (e.g. cdnjs.cloudflare.com on a JS-SPA shell) is NOT
    # a challenge — that page is JS-rendered and is handled by looks_near_empty.
    if strong and len(visible_text(html)) < NEAR_EMPTY_TEXT_LENGTH:
        return True
    return False


def looks_near_empty(html: str) -> bool:
    """Static fetch yielded almost no visible text ⇒ probably JS-rendered."""
    return len(visible_text(html)) < NEAR_EMPTY_TEXT_LENGTH


def extract_pricing(text: str, page_url: str, cap: int = 25) -> list[dict]:
    samples = []
    for m in PRICE_SYMBOL_RE.finditer(text):
        samples.append(_price_sample(m.group("sym"), m.group("amt"),
                                     CURRENCY_SYMBOLS.get(m.group("sym")), page_url))
    for m in PRICE_CODE_RE.finditer(text):
        samples.append(_price_sample(f"{m.group('amt')} {m.group('code')}",
                                     m.group("amt"), m.group("code"), page_url))
    return samples[:cap]


def _price_sample(raw, amt, currency, page_url):
    try:
        amount = float(amt.replace(",", "").replace(" ", ""))
    except ValueError:
        amount = None
    return {"raw": raw.strip(), "currency": currency, "amount": amount,
            "page_url": page_url}


def extract_contacts(html: str, text: str) -> dict:
    emails = sorted(set(EMAIL_RE.findall(text)))
    phones = sorted({p.strip() for p in PHONE_RE.findall(text)
                     if len(re.sub(r"\D", "", p)) >= 7})
    social = []
    seen = set()
    for a in soup(html).find_all("a", href=True):
        host = urlsplit(a["href"]).netloc.lower().removeprefix("www.")
        platform = SOCIAL_HOSTS.get(host)
        if platform and a["href"] not in seen:
            seen.add(a["href"])
            social.append({"platform": platform, "url": a["href"]})
    return {"emails": emails, "phones": phones, "social_links": social}


def detect_age_gate(text: str) -> list[str]:
    low = text.lower()
    indicators = []
    for name, patterns in AGE_GATE_PATTERNS.items():
        if any(re.search(p, low) for p in patterns):
            indicators.append(name)
    return indicators
