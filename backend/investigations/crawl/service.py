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

    all_links = [ln for p in pages for ln in parse.extract_links(p["html"], p["url"])]
    policy_links = parse.find_policy_links(all_links)

    # A policy page can ITSELF be a JS-rendered SPA route (near-empty static
    # body, sometimes a soft-404). _verify_policy renders those too and appends
    # to this tally so the engine field reflects it.
    policy_render_tally: list = []
    policies = {
        ptype: _verify_policy(ptype, policy_links.get(ptype), by_url, fetch,
                              rate_limiter, bot_blocked, render, policy_render_tally)
        for ptype in parse.POLICY_TYPES
    }

    # Well-known-path fallback: for a policy the site MENTIONS by name but we did
    # not verify by link (footer links that are JS click handlers, not <a href>),
    # probe conventional paths and content-verify them. Gated by mention so we
    # never probe every path on every site, and skipped entirely behind a bot
    # wall (we can't trust anything then).
    if not bot_blocked and pages:
        all_text = " ".join(p.get("text", "") for p in pages)
        origin = _origin_of(pages[0]["url"], start_url)
        for ptype in parse.POLICY_TYPES:
            if (policies[ptype]["status"] in ("not_found", "link_dead")
                    and parse.policy_mentioned(all_text, ptype)):
                probed = _probe_well_known(ptype, origin, by_url, fetch,
                                           rate_limiter, render, policy_render_tally)
                if probed is not None:
                    policies[ptype] = probed

    rendered_any = rendered_count > 0 or policy_render_tally
    all_pages_rendered = bool(pages) and rendered_count == len(pages)
    render_engine_used = (
        "static" if not rendered_any
        else "playwright" if all_pages_rendered and not policy_render_tally
        else "mixed"
    )

    return {
        "status": crawl_status,
        "pages_crawled": len(pages),
        "pages_limit": max_pages,
        "render_engine_used": render_engine_used,
        "bot_challenge_detected": bot_blocked,
        "policies": policies,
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
        "rendered": True,
    }, None


def _origin_of(page_url: str, fallback_url: str) -> str:
    """scheme://host of the (post-redirect) homepage, for building probe URLs."""
    parts = urlsplit(page_url) if urlsplit(page_url).hostname else urlsplit(fallback_url)
    return f"{parts.scheme}://{parts.hostname}"


def _disallowed(url: str, disallowed_paths: list[str]) -> bool:
    path = urlsplit(url).path or "/"
    return any(path.startswith(d) for d in disallowed_paths if d)


# --- §5.2 policy verification ----------------------------------------------

def _verify_policy(ptype, link, by_url, fetch, rate_limiter, bot_blocked,
                   render=None, render_tally=None, allow_render=True) -> dict:
    if link is None:
        # No candidate link anywhere. If the site blocked us we can't be sure
        # a link doesn't exist behind the wall → blocked, else a confident
        # not_found.
        status = "blocked" if bot_blocked else "not_found"
        return _policy_result(status, None, None, None)

    link_url, link_text = link["url"], link["text"]

    # Reuse the page if the crawl already fetched it; else fetch it now (still
    # through the guard). Fetching is what turns a link into evidence.
    page = by_url.get(link_url)
    if page is None:
        try:
            res = fetch(link_url, rate_limiter=rate_limiter)
        except SSRFBlockedError:
            # The link resolved to a private/internal address — the guard
            # refused it. Distinct from a timeout: a policy link pointing
            # inward is unusual enough to be its own signal (Phase 7 may score
            # guard_blocked differently). Preserve the reason, don't discard it.
            return _policy_result("link_found_unverified", link_url, link_text,
                                  None, unverified_reason="guard_blocked")
        except FetchError:
            # Our side couldn't retrieve it (timeout/connection) — bad luck,
            # NOT the same as absent, dead, or guard-blocked.
            return _policy_result("link_found_unverified", link_url, link_text,
                                  None, unverified_reason="fetch_error")
        html = res.content.decode("utf-8", errors="replace")
        page = {"url": res.final_url, "html": html, "text": parse.visible_text(html),
                "status": res.status_code, "content_bytes": len(res.content)}

    # §5.2: content is the source of truth, never the link OR the status code. A
    # policy page can itself be a JS-rendered SPA route — a near-empty static
    # body, sometimes served with a soft-404 (the shell 404s but the client
    # router renders the real policy). Render those and re-classify the rendered
    # DOM; the rendered content is what decides verified/irrelevant.
    rendered = False
    if allow_render and render is not None and parse.looks_near_empty(page["html"]):
        rp, _reason = _render_page(link_url, render, rate_limiter)
        if rp is not None:
            page = rp
            rendered = True
            if render_tally is not None:
                render_tally.append(link_url)

    # Dead link: an HTTP error that rendering did NOT turn into real content. A
    # rendered soft-404 with substantial content is NOT dead — fall through and
    # let its content be classified.
    if page["status"] >= 400 and (not rendered or parse.looks_near_empty(page["html"])):
        return _policy_result("link_dead", link_url, link_text,
                              _fetch_meta(page, ptype))

    matched, score = parse.classify_policy_content(page["text"], ptype)
    fetch_meta = _fetch_meta(page, ptype, matched, score)

    if parse.is_verified_policy(page["text"], matched, score):
        return _policy_result("verified", link_url, link_text, fetch_meta,
                              excerpt=page["text"][:EXCERPT_LEN])
    # Fetched fine, but the content is not actually that policy.
    return _policy_result("link_irrelevant_content", link_url, link_text, fetch_meta)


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
                   unverified_reason=None, probed=False) -> dict:
    return {
        "status": status,
        "link_url": link_url,
        "link_text": link_text,
        "fetch": fetch_meta,
        "unverified_reason": unverified_reason,
        "excerpt": excerpt,
        # True when this policy was found by the well-known-path probe rather
        # than a crawlable link (provenance — the finding is still content-
        # verified, but it was not hyperlinked from the site).
        "probed": probed,
    }


def _probe_well_known(ptype, origin, by_url, fetch, rate_limiter, render,
                      render_tally) -> dict | None:
    """Bounded fallback for a policy the site MENTIONS but never hyperlinks: try
    conventional paths and accept the first that CONTENT-verifies (§5.2). Returns
    a verified result (marked probed) or None. Reuses _verify_policy so a probed
    path that is itself a JS/soft-404 SPA route is rendered and verified too."""
    renders_at_start = len(render_tally) if render_tally is not None else 0
    for path in parse.WELL_KNOWN_POLICY_PATHS.get(ptype, ()):
        url = urljoin(origin + "/", path.lstrip("/"))
        link = {"url": url, "text": f"[well-known path] {path}"}
        # Cap rendering to ONE path per policy type. On an SPA catch-all EVERY
        # guessed path returns the same near-empty shell, and rendering each
        # (a full browser launch) is expensive with low yield — the client
        # router only has the REAL policy under its real path, which the first
        # conventional guess either hits or doesn't. Static candidates are still
        # always classified (cheap).
        spent = (len(render_tally) - renders_at_start) if render_tally is not None else 0
        result = _verify_policy(ptype, link, by_url, fetch, rate_limiter,
                                False, render, render_tally, allow_render=spent < 1)
        if result["status"] == "verified":
            result["probed"] = True
            return result
    return None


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
