"""
Pure HTML/text analysis for Phase 5 — no network, no I/O. Every function here
takes already-fetched content and returns structured data, so the whole
extraction layer is testable against local fixture pages (Phase 5 DoD).
"""

import re
from urllib.parse import urljoin, urlsplit

from bs4 import BeautifulSoup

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
# They are documented in investigation-schema.md §5.2; keep the two in sync.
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

EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}")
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
_AMOUNT = r"\d{1,3}(?:[,\s]\d{3})*(?:\.\d{1,2})?|\d+(?:\.\d{1,2})?"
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
