"""
Phase 5 orchestrator — crawl_site().

Bounded BFS crawl over safe_fetch (SSRF-guarded, IP-pinned, robots-aware,
rate-limited), then assembles the schema §5 report. All parsing/classification
is delegated to parse.py (pure); this module owns the network and the state
machine.

§5.2 is enforced structurally here: a policy link is only a lead. Its status is
decided by what happens when we FETCH it — never by the link existing.
"""

from urllib.parse import urljoin, urlsplit

from ..domain_utils import is_subdomain_of, registrable_domain
from ..net.fetch import FetchError, redis_rate_limit, safe_fetch
from ..net.guard import SSRFBlockedError
from . import parse

DEFAULT_MAX_PAGES = 25
DEFAULT_MAX_DEPTH = 2
EXCERPT_LEN = 300

# v1.5 policy-resolution budgets — all bounded, consistent with the crawl budget.
MAX_CANDIDATES_PER_TYPE = 5    # fetch at most the top-N ranked candidates per type
MAX_POLICY_RENDERS = 8         # per-investigation render budget for policy candidates
MAX_DISCOVERED = 30            # cap on the discovered_policies list
MAX_SITEMAP_CANDIDATES = 500   # cap sitemap <loc> URLs scanned for policy links

# Sentinel so a caller can pass render=None to force rendering OFF, distinct from
# "not specified" (→ resolve from settings). Tests inject their own fake here.
_RENDER_UNSET = object()


def _default_renderer():
    """The production renderer, or None when JS rendering is disabled/unavailable.

    Opt-in (RENDER_ENABLED, default off) — rendering is expensive, so it is never
    ambient. Returns None (→ static-only) rather than raising when Playwright or
    its browser binary is absent, so a mis-provisioned worker degrades instead of
    crashing the crawl module."""
    from django.conf import settings
    if not getattr(settings, "RENDER_ENABLED", False):
        return None
    try:
        from ..net.rendered_fetch import playwright_available, render_page
    except Exception:
        return None
    return render_page if playwright_available() else None


def crawl_site(
    start_url: str,
    *,
    robots: dict | None = None,
    max_pages: int = DEFAULT_MAX_PAGES,
    max_depth: int = DEFAULT_MAX_DEPTH,
    rate_limiter=redis_rate_limit,
    fetch=safe_fetch,
    render=_RENDER_UNSET,
) -> dict:
    base = registrable_domain(urlsplit(start_url).hostname or "")
    disallowed = (robots or {}).get("disallowed_paths") or []
    if render is _RENDER_UNSET:
        render = _default_renderer()

    pages: list[dict] = []
    by_url: dict[str, dict] = {}
    visited: set[str] = set()
    queue: list[tuple[str, int]] = [(start_url, 0)]
    limitations: list[str] = []
    bot_blocked = False
    js_suspected = False       # a near-empty page we could NOT render
    rendered_count = 0         # pages whose content came from Playwright

    while queue and len(pages) < max_pages:
        url, depth = queue.pop(0)
        if url in visited:
            continue
        visited.add(url)
        if _disallowed(url, disallowed):
            limitations.append(f"robots_disallowed_skipped: {urlsplit(url).path[:60]}")
            continue

        page = _fetch_page(url, fetch, rate_limiter, limitations)
        if page is None:
            continue

        # A genuine bot wall on the STATIC response is terminal — do not waste a
        # render on it (and a challenge page is exactly where a browser would be
        # sent into a loop). Decide this before any render attempt.
        static_blocked = parse.detect_bot_challenge(page["html"], page["status"])

        # §5/H1: a near-empty static page is our JS-rendered signal. Render it
        # (bounded, SSRF-safe) and use the rendered DOM instead. This happens
        # INSIDE the BFS — any links the render reveals go back through the same
        # queue under the same max_pages/max_depth/robots bounds, never a budget
        # increase.
        if (not static_blocked and render is not None
                and parse.looks_near_empty(page["html"])):
            rendered, reason = _render_page(url, render, rate_limiter)
            if rendered is not None:
                page = rendered
                rendered_count += 1
            else:
                # Honest degradation: rendering was attempted and failed. Keep
                # the (near-empty) static page; js_suspected below will flag it.
                limitations.append(f"render_failed: {reason} [{url[:70]}]")

        pages.append(page)
        by_url[page["url"]] = page
        by_url.setdefault(url, page)  # also index by the requested URL

        if static_blocked or parse.detect_bot_challenge(page["html"], page["status"]):
            bot_blocked = True
            break
        if parse.looks_near_empty(page["html"]):
            # Still near-empty ⇒ either rendering was off/unavailable, or it ran
            # and the page genuinely has little content.
            js_suspected = True

        if depth < max_depth:
            for link in parse.extract_links(page["html"], page["url"]):
                target = link["url"]
                host = urlsplit(target).hostname or ""
                if target not in visited and is_subdomain_of(
                    registrable_domain(host), base
                ):
                    queue.append((target, depth + 1))

    if js_suspected:
        rendering_off = render is None
        limitations.append(
            "one or more pages returned near-empty static HTML and appear "
            "JS-rendered; " + (
                "Playwright rendering is not enabled, so their dynamic content "
                "was not extracted" if rendering_off else
                "rendering did not yield extractable content for them"
            )
        )

    # --- assemble report ---------------------------------------------------
    if bot_blocked:
        crawl_status = "blocked"
    elif not pages:
        crawl_status = "error"
    else:
        crawl_status = "found"

    # --- v1.5 policy resolution ------------------------------------------------
    # Broad discovery (crawled links w/ region + sitemap + well-known probes),
    # then per required type: rank candidates, fetch/classify the top few IN
    # ORDER, and accept the first whose CONTENT verifies. Content is still the
    # sole authority for `verified`; ranking + confidence only choose/annotate.
    policy_render_budget = [MAX_POLICY_RENDERS]
    fetched_fps: list = []   # (url, fingerprint) of every policy page fetched
    if bot_blocked:
        policies = {pt: _policy_result("blocked", None, None, None, confidence=0.0)
                    for pt in parse.POLICY_TYPES}
        discovered_policies: list = []
    else:
        origin = _origin_of(pages[0]["url"], start_url) if pages else None
        all_text = " ".join(p.get("text", "") for p in pages)
        candidates = _gather_candidates(pages, origin, all_text, base, disallowed,
                                        fetch, rate_limiter, limitations)
        policies = {
            pt: _resolve_policy_type(pt, candidates, by_url, fetch, rate_limiter,
                                     render, policy_render_budget, fetched_fps)
            for pt in parse.POLICY_TYPES
        }
        discovered_policies = _build_discovered(candidates, by_url, policies)

    # Shared-template flag (v1.5): if the policy pages we fetched are near-
    # duplicate text, the site is dominated by shared chrome (Jumia-shaped) —
    # surface it so a chrome-diluted low score reads as explained, not a clean pass.
    if _has_near_duplicate_pages(fetched_fps):
        limitations.append(
            "shared_template_content_suspected: two or more policy pages returned "
            "near-identical text (site dominated by shared template/chrome), so "
            "content confidence is diluted — verify these manually")

    policy_rendered = MAX_POLICY_RENDERS - policy_render_budget[0]
    rendered_any = rendered_count > 0 or policy_rendered > 0
    all_pages_rendered = bool(pages) and rendered_count == len(pages)
    render_engine_used = (
        "static" if not rendered_any
        else "playwright" if all_pages_rendered and policy_rendered == 0
        else "mixed"
    )

    return {
        "status": crawl_status,
        "pages_crawled": len(pages),
        "pages_limit": max_pages,
        "render_engine_used": render_engine_used,
        "bot_challenge_detected": bot_blocked,
        "policies": policies,
        "discovered_policies": discovered_policies,
        "pricing": _pricing(pages, bot_blocked, js_suspected),
        "contacts": _contacts(pages, bot_blocked),
        "age_gate": _age_gate(pages, bot_blocked),
        "limitations": limitations,
    }


# --- fetching ---------------------------------------------------------------

def _fetch_page(url, fetch, rate_limiter, limitations) -> dict | None:
    try:
        res = fetch(url, rate_limiter=rate_limiter)
    except SSRFBlockedError:
        limitations.append(f"ssrf_blocked_link_skipped: {url[:70]}")
        return None
    except FetchError:
        limitations.append(f"fetch_failed: {url[:70]}")
        return None
    html = res.content.decode("utf-8", errors="replace")
    return {
        "url": res.final_url,
        "html": html,
        "text": parse.visible_text(html),
        "status": res.status_code,
        "content_bytes": len(res.content),
        "title": parse.page_title(html),
    }


def _render_page(url, render_fn, rate_limiter) -> tuple[dict | None, str | None]:
    """Render a near-empty page via the injected renderer (Playwright in prod).
    Returns (page_dict, None) on success or (None, reason) on any render failure,
    so the caller can degrade honestly. The renderer itself keeps every request
    SSRF-safe — see net/rendered_fetch."""
    from ..net.rendered_fetch import RenderError
    try:
        r = render_fn(url, rate_limiter=rate_limiter)
    except RenderError as exc:
        return None, str(exc)[:120]
    except Exception as exc:  # never let a renderer bug escape the crawl module
        return None, f"render_exception: {type(exc).__name__}: {exc}"[:120]
    html = r.html
    return {
        "url": r.final_url,
        "html": html,
        "text": parse.visible_text(html),
        "status": r.status,
        "content_bytes": len(html.encode("utf-8", "replace")),
        "title": parse.page_title(html),
        "rendered": True,
    }, None


def _origin_of(page_url: str, fallback_url: str) -> str:
    """scheme://host of the (post-redirect) homepage, for building probe URLs."""
    parts = urlsplit(page_url) if urlsplit(page_url).hostname else urlsplit(fallback_url)
    return f"{parts.scheme}://{parts.hostname}"


def _disallowed(url: str, disallowed_paths: list[str]) -> bool:
    path = urlsplit(url).path or "/"
    return any(path.startswith(d) for d in disallowed_paths if d)


# --- §5.2 policy verification (v1.5: discovery → ranking → multi-candidate) --

def _gather_candidates(pages, origin, all_text, base, disallowed, fetch,
                       rate_limiter, limitations):
    """Broad candidate pool from crawled-page links (tagged nav/footer/body),
    sitemap.xml, and well-known probes (mention-gated, last resort). Same-
    registrable-domain only, robots-disallowed paths dropped, deduped by a
    content-preserving key. Every fetch here is a guarded fetch — no unguarded
    discovery, and robots.txt still bounds what we will fetch."""
    raw = []
    for p in pages:
        for ln in parse.extract_links_with_region(p["html"], p["url"]):
            host = urlsplit(ln["url"]).hostname or ""
            if is_subdomain_of(registrable_domain(host), base):
                raw.append(ln)
    if origin:
        raw += _fetch_sitemap_candidates(origin, base, fetch, rate_limiter, limitations)
        for ptype in parse.POLICY_TYPES:                 # well-known probes, last resort
            if parse.policy_mentioned(all_text, ptype):
                for path in parse.WELL_KNOWN_POLICY_PATHS.get(ptype, ()):
                    raw.append({"url": urljoin(origin + "/", path.lstrip("/")),
                                "text": "", "region": "probe"})
    # robots.txt bounds broader discovery too — never fetch a disallowed path.
    raw = [c for c in raw if not _disallowed(c["url"], disallowed)]
    return _dedup_candidates(raw)


def _fetch_sitemap_candidates(origin, base, fetch, rate_limiter, limitations):
    """Pull policy/legal-looking URLs from sitemap.xml (via safe_fetch). Filtered
    to policy-ish links so we never drag a whole product catalogue into the pool."""
    url = origin.rstrip("/") + "/sitemap.xml"
    try:
        res = fetch(url, rate_limiter=rate_limiter)
    except SSRFBlockedError:
        limitations.append(f"ssrf_blocked_link_skipped: {url[:70]}")
        return []
    except FetchError:
        return []
    if res.status_code != 200:
        return []
    urls = parse.parse_sitemap_urls(res.content.decode("utf-8", "replace"), origin,
                                    limit=MAX_SITEMAP_CANDIDATES)
    hints = ("privacy", "terms", "refund", "return", "shipping", "delivery",
             "cookie", "policy", "legal", "notice")
    out = []
    for u in urls:
        host = urlsplit(u).hostname or ""
        if not is_subdomain_of(registrable_domain(host), base):
            continue
        sig = parse.candidate_signal_text(u)
        if any(parse._token_present(sig, h) or h in sig for h in hints):
            out.append({"url": u, "text": "", "region": "sitemap"})
    return out


def _dedup_candidates(raw):
    """Dedup by content-preserving key (tracking/flow params stripped), keeping
    the richest instance (real anchor text + nav/footer region beat empty/probe)."""
    best = {}
    for c in raw:
        key = parse.dedup_key(c["url"])
        if key not in best or _cand_priority(c) > _cand_priority(best[key]):
            best[key] = c
    return list(best.values())


def _cand_priority(c):
    score = 2 if c.get("text") else 0
    if c.get("region") in ("nav", "footer"):
        score += 1
    if c.get("region") == "probe":
        score -= 1
    return score


def _resolve_policy_type(ptype, candidates, by_url, fetch, rate_limiter, render,
                         render_budget, fetched_fps) -> dict:
    """Rank every candidate for `ptype`, then fetch/classify the top few IN RANKED
    ORDER and accept the first whose CONTENT verifies. If none verify, return the
    best-ranked attempt (carrying its URL + confidence) — never a blank not_found
    when a real candidate was tried. Content alone decides `verified`; ranking and
    confidence never flip an unverified page to verified."""
    ranked = sorted(
        ((parse.rank_policy_candidate(c["url"], c["text"], c["region"], ptype), c)
         for c in candidates),
        key=lambda rc: rc[0], reverse=True)
    ranked = [(r, c) for r, c in ranked if r > 0][:MAX_CANDIDATES_PER_TYPE]
    if not ranked:
        return _policy_result("not_found", None, None, None, confidence=0.0)

    best = None
    for rank, c in ranked:
        probed = c.get("region") == "probe"
        page, fail = _fetch_policy_page(c["url"], ptype, by_url, fetch, rate_limiter,
                                        render, render_budget, fetched_fps,
                                        render_on_weak=(rank >= 1.0))
        if fail is not None:
            ctx = parse.context_confidence(c["url"], c["text"], "", ptype)
            best = _better(best, _policy_result(
                "link_found_unverified", c["url"], c["text"], None,
                confidence=parse.blend_confidence(ctx, 0.0),
                unverified_reason=fail, probed=probed))
            continue

        title = parse.page_title(page["html"])
        ctx = parse.context_confidence(c["url"], c["text"], title, ptype)
        if page["status"] >= 400 and parse.looks_near_empty(page["html"]):
            best = _better(best, _policy_result(
                "link_dead", c["url"], c["text"], _fetch_meta(page, ptype),
                confidence=parse.blend_confidence(ctx, 0.0), probed=probed))
            continue

        matched, score = parse.classify_policy_content(page["text"], ptype)
        fetch_meta = _fetch_meta(page, ptype, matched, score)
        conf = parse.blend_confidence(ctx, score)
        if parse.is_verified_policy(page["text"], matched, score):
            # CONTENT verified — the only path to `verified`.
            return _policy_result("verified", c["url"], c["text"], fetch_meta,
                                  confidence=conf, excerpt=page["text"][:EXCERPT_LEN],
                                  probed=probed)
        # Fetched fine but content didn't confirm. Strong context still lifts
        # confidence so the officer sees "likely this, unconfirmed — check it".
        best = _better(best, _policy_result(
            "link_irrelevant_content", c["url"], c["text"], fetch_meta,
            confidence=conf, probed=probed))

    return best if best is not None else _policy_result("not_found", None, None,
                                                        None, confidence=0.0)


def _fetch_policy_page(url, ptype, by_url, fetch, rate_limiter, render,
                       render_budget, fetched_fps, render_on_weak):
    """Fetch a candidate (reusing the crawl's page if already fetched) through the
    guard. Returns (page, None) or (None, fail_reason). Renders a strong candidate
    whose STATIC content fails to verify (policy pages are high-value and commonly
    JS-rendered; a boilerplate-padded JS shell slips past the <200-char near-empty
    trigger — see the Jumia /sp-privacy/ diagnosis). Bounded by render_budget."""
    page = by_url.get(url)
    if page is None:
        try:
            res = fetch(url, rate_limiter=rate_limiter)
        except SSRFBlockedError:
            return None, "guard_blocked"
        except FetchError:
            return None, "fetch_error"
        html = res.content.decode("utf-8", errors="replace")
        page = {"url": res.final_url, "html": html, "text": parse.visible_text(html),
                "status": res.status_code, "content_bytes": len(res.content),
                "title": parse.page_title(html)}
    fetched_fps.append((page["url"], parse.content_fingerprint(page["text"])))

    if render is not None and render_budget[0] > 0 and not page.get("rendered"):
        matched, score = parse.classify_policy_content(page["text"], ptype)
        weak = not parse.is_verified_policy(page["text"], matched, score)
        if parse.looks_near_empty(page["html"]) or (render_on_weak and weak):
            rp, _reason = _render_page(url, render, rate_limiter)
            if rp is not None:
                render_budget[0] -= 1
                page = rp
                fetched_fps.append((page["url"], parse.content_fingerprint(page["text"])))
    return page, None


def _better(best, candidate):
    """Keep the higher-confidence of two non-verified attempts."""
    if best is None:
        return candidate
    return candidate if candidate["confidence"] > best["confidence"] else best


def _build_discovered(candidates, by_url, policies) -> list:
    """Every policy/legal page BEYOND the five required types — informational,
    never risk-scored. Best-guess label + confidence from anchor/URL/title; no
    extra fetches (title reuses a crawled page's <title> when available)."""
    used = {p.get("link_url") for p in policies.values() if p.get("link_url")}
    out, seen = [], set()
    for c in candidates:
        # Speculative well-known-path guesses are not "pages the site links to" —
        # never surface them as discovered.
        if c.get("region") == "probe":
            continue
        if c["url"] in used:
            continue
        # A strong match for a REQUIRED type is a (lower-ranked) required
        # candidate, not an "other" — don't duplicate it into discovered.
        if any(parse.rank_policy_candidate(c["url"], c["text"], c["region"], pt) >= 1.0
               for pt in parse.POLICY_TYPES):
            continue
        crawled = by_url.get(c["url"]) or {}
        label, conf = parse.best_guess_discovered(c["url"], c["text"],
                                                  crawled.get("title", ""))
        if label is None:
            continue
        key = parse.dedup_key(c["url"])
        if key in seen:
            continue
        seen.add(key)
        out.append({"type": label, "url": c["url"],
                    "title": crawled.get("title") or c["text"] or None,
                    "confidence": conf})
        if len(out) >= MAX_DISCOVERED:
            break
    return out


def _has_near_duplicate_pages(fetched_fps) -> bool:
    fps = list({url: fp for url, fp in fetched_fps}.values())
    return any(parse.near_duplicate(fps[i], fps[j])
               for i in range(len(fps)) for j in range(i + 1, len(fps)))


def _fetch_meta(page, ptype, matched=None, score=None):
    if matched is None:
        matched, score = parse.classify_policy_content(page["text"], ptype)
    return {
        "http_status": page["status"],
        "final_url": page["url"],
        "content_length": page["content_bytes"],
        "content_signals": matched,
        "signal_score": score,
    }


def _policy_result(status, link_url, link_text, fetch_meta, excerpt=None,
                   unverified_reason=None, probed=False, confidence=0.0) -> dict:
    return {
        "status": status,
        "confidence": round(confidence, 3),   # v1.5 blended multi-signal score
        "link_url": link_url,                  # v1.5: the URL actually checked
        "link_text": link_text,
        "fetch": fetch_meta,
        "unverified_reason": unverified_reason,
        "excerpt": excerpt,
        "probed": probed,
    }


# --- other extractors -------------------------------------------------------

def _pricing(pages, bot_blocked, js_suspected) -> dict:
    if bot_blocked:
        return {"status": "blocked", "currencies_seen": [], "samples": [],
                "js_rendered_suspected": js_suspected}
    samples = []
    for p in pages:
        samples.extend(parse.extract_pricing(p["text"], p["url"]))
    currencies = sorted({s["currency"] for s in samples if s["currency"]})
    return {
        "status": "found" if samples else "not_found",
        "currencies_seen": currencies,
        "samples": samples[:50],
        "js_rendered_suspected": js_suspected,
    }


def _contacts(pages, bot_blocked) -> dict:
    if bot_blocked:
        return {"status": "blocked", "emails": [], "phones": [], "social_links": []}
    emails, phones, social = set(), set(), []
    seen_social = set()
    for p in pages:
        c = parse.extract_contacts(p["html"], p["text"])
        emails.update(c["emails"])
        phones.update(c["phones"])
        for s in c["social_links"]:
            if s["url"] not in seen_social:
                seen_social.add(s["url"])
                social.append(s)
    found = emails or phones or social
    return {
        "status": "found" if found else "not_found",
        "emails": sorted(emails),
        "phones": sorted(phones),
        "social_links": social,
    }


def _age_gate(pages, bot_blocked) -> dict:
    note = ("Age-restricted commerce indicator only — not a legal "
            "age-of-consent determination.")
    if bot_blocked:
        return {"status": "blocked", "indicators": [], "note": note}
    indicators = set()
    for p in pages:
        indicators.update(parse.detect_age_gate(p["text"]))
    return {
        "status": "found" if indicators else "not_found",
        "indicators": sorted(indicators),
        "note": note,
    }
