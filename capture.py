#!/usr/bin/env python3
"""Headless two-account HAR capture (opt-in, ACTIVE). Playwright required.

Automates the one genuinely tedious step: logging in as account A, walking the
app to see which object endpoints it actually calls, and then **re-requesting
those exact endpoints as account B** - producing the `account_a.har` and
`account_b.har` that scanner.py expects.

Why request-replay and not page-replay
--------------------------------------
A modern SPA (Angular/React) decides which object id to fetch from its OWN
in-memory/localStorage session. If you merely re-open the same *pages* as
account B, B's app substitutes B's own ids (B's basket, B's profile) and the
cross-account comparison is destroyed - both HARs only ever touch their own
objects, so a real IDOR can never be proven. (This is exactly what an earlier
page-replay build did on OWASP Juice Shop: both accounts hit
`/rest/basket/<their own id>`, never each other's.)

So instead we record the real GET **requests** account A's browser issues
(`/rest/basket/5`, `/api/Users/3`, ...), then replay those literal URLs from
inside account B's page with B's own credentials. If B gets 200 + A's data,
that is a genuine IDOR.

Rules baked in and NOT optional:
  * GET only. Every non-GET request is aborted before it leaves the browser.
  * Same-origin, in-scope only. Off-scope and cross-origin requests are aborted.
  * Rate-limited through RateLimiter (set --rate to the program's cap, e.g. 5).
  * Heavy subresources (images/media/fonts/css) are aborted, not fetched - less
    load, fewer requests against your rate budget, cleaner HARs. Static scripts
    are skipped on replay for the same reason.
  * Your own two accounts only, supplied as Playwright storageState JSON files
    (`--auth-a`, `--auth-b`). Generate them with login_once.py. This tool never
    sees or types a password.
  * Never submits anything anywhere.

Install the active extra once:
    pip install -r requirements-active.txt
    python -m playwright install chromium

Then:
    python capture.py --start https://app.example.com --scope example.com \\
        --auth-a a.state.json --auth-b b.state.json --rate 5 \\
        --out-a account_a.har --out-b account_b.har
    python scanner.py --har account_a.har --compare account_b.har --scope example.com
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from urllib.parse import urlsplit

from ratelimit import RateLimiter

ABORT_RESOURCE_TYPES = {"image", "media", "font", "stylesheet"}
# Extensions we never bother replaying as B: static assets carry no object id,
# so they waste the rate budget and add noise to account_b.har.
STATIC_EXT = (".js", ".mjs", ".css", ".map", ".ico", ".svg", ".png", ".jpg",
              ".jpeg", ".gif", ".webp", ".woff", ".woff2", ".ttf", ".eot",
              ".html", ".htm", ".txt")

# Read a bearer token out of account B's localStorage (any key, any shallow JSON
# wrapper) so replayed fetches carry B's identity. Cookie-auth apps need no token
# (fetch(credentials:'include') sends B's cookies); for those this returns null.
_BEARER_SNIFFER = r"""() => {
  const isJwt = s => typeof s === 'string'
    && /^eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(s);
  for (const k of Object.keys(localStorage)) {
    const v = localStorage.getItem(k);
    if (isJwt(v)) return v;
    try {
      const o = JSON.parse(v);
      if (o && typeof o === 'object') {
        for (const kk in o) if (isJwt(o[kk])) return o[kk];
      }
    } catch (e) { /* not JSON */ }
  }
  return null;
}"""

# Replay A's recorded endpoints from inside B's page, sequentially (so the route
# guard's rate limiter paces them), carrying B's bearer + cookies. Returns
# [url, status] pairs. Recorded in account_b.har because these are real network
# requests from B's browser context.
_REPLAY_FETCH = r"""async ([urls, token]) => {
  const out = [];
  for (const u of urls) {
    try {
      const h = {};
      if (token) h['Authorization'] = 'Bearer ' + token;
      const r = await fetch(u, {method: 'GET', headers: h, credentials: 'include'});
      out.push([u, r.status]);
    } catch (e) {
      out.push([u, String(e)]);
    }
  }
  return out;
}"""


def _host_in_scope(host: str, scope: set[str]) -> bool:
    host = (host or "").lower()
    return any(host == d or host.endswith("." + d) for d in scope)


def _is_replayable(url: str) -> bool:
    """True for endpoints worth replaying as B (skip static assets by extension)."""
    path = urlsplit(url).path.lower()
    return not path.endswith(STATIC_EXT)


def _session_init_script(auth_path: str) -> str | None:
    """If login_once saved a <auth>.session.json, return a script that restores
    that sessionStorage on the matching origin before app code runs. Playwright's
    storageState does not carry sessionStorage, yet SPAs keep per-session object
    ids there (Juice Shop's basket id `bid`); without this, A's own basket call
    comes out as /rest/basket/NaN and there is no real id to replay as B."""
    path = auth_path + ".session.json"
    if not os.path.exists(path):
        return None
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except Exception:  # noqa: BLE001
        return None
    origin = data.get("origin")
    store = data.get("sessionStorage") or {}
    if not origin or not store:
        return None
    return (f"if (location.origin === {json.dumps(origin)}) {{"
            f" const d = {json.dumps(store)};"
            f" for (const k in d) {{ try {{ sessionStorage.setItem(k, d[k]); }} catch (e) {{}} }}"
            f" }}")


def _route_guard(rate: RateLimiter, scope: set[str]):
    """Playwright route handler: GET-only, in-scope-only, rate-limited, no heavy
    subresources. The compliance backbone of the capture, enforced per request -
    it governs both A's crawl and B's replayed fetches."""
    def handler(route):
        request = route.request
        host = (urlsplit(request.url).hostname or "").lower()
        if request.method.upper() != "GET":
            return route.abort()
        if scope and not _host_in_scope(host, scope):
            return route.abort()
        if request.resource_type in ABORT_RESOURCE_TYPES:
            return route.abort()
        rate.acquire(host)
        return route.continue_()
    return handler


def _same_origin_links(page, origin: str, scope: set[str]) -> list[str]:
    hrefs = page.eval_on_selector_all("a[href]", "els => els.map(e => e.href)")
    out: list[str] = []
    for href in hrefs:
        parts = urlsplit(href)
        if parts.scheme not in ("http", "https"):
            continue
        if scope and not _host_in_scope(parts.hostname or "", scope):
            continue
        clean = f"{parts.scheme}://{parts.netloc}{parts.path}"
        if parts.query:
            clean += f"?{parts.query}"
        out.append(clean)
    return out


def _crawl(context, start: str, scope: set[str], max_pages: int) -> int:
    """BFS the app from `start`, GET-only, within scope, up to max_pages. Waits
    for the network to settle on each page so the SPA's XHR/fetch object calls
    actually fire (and get recorded by the request collector). Returns the number
    of pages visited; the endpoints themselves are gathered by the collector
    attached in capture()."""
    page = context.new_page()
    seen: set[str] = set()
    visited = 0
    queue: list[str] = [start]
    while queue and visited < max_pages:
        url = queue.pop(0)
        if url in seen:
            continue
        seen.add(url)
        try:
            page.goto(url, wait_until="domcontentloaded", timeout=30000)
            try:
                # Let the SPA's data requests fire; networkidle may never settle
                # on some apps (websockets/polling), so this is best-effort.
                page.wait_for_load_state("networkidle", timeout=10000)
            except Exception:  # noqa: BLE001
                pass
        except Exception as exc:  # noqa: BLE001 - a dead link should not stop the crawl
            print(f"[!] skip {url}: {exc}", file=sys.stderr)
            continue
        visited += 1
        for link in _same_origin_links(page, start, scope):
            if link not in seen:
                queue.append(link)
    page.close()
    return visited


def _replay(context, start: str, urls: list[str]) -> list[tuple[str, object]]:
    """Open account B's page, read B's bearer, and re-request each of A's recorded
    endpoints as B. The fetches run inside B's origin so they carry B's cookies,
    pass through the route guard (GET/scope/rate), and are recorded in B's HAR."""
    page = context.new_page()
    try:
        page.goto(start, wait_until="domcontentloaded", timeout=30000)
        try:
            page.wait_for_load_state("networkidle", timeout=10000)
        except Exception:  # noqa: BLE001
            pass
    except Exception as exc:  # noqa: BLE001
        print(f"[!] replay could not open {start}: {exc}", file=sys.stderr)

    token = None
    try:
        token = page.evaluate(_BEARER_SNIFFER)
    except Exception as exc:  # noqa: BLE001
        print(f"[!] could not read B's token: {exc}", file=sys.stderr)
    print(f"[*] Account B credentials: "
          f"{'bearer token found' if token else 'no bearer (cookie-auth assumed)'}")

    targets = [u for u in urls if _is_replayable(u)]
    print(f"[*] Account B: replaying {len(targets)} of A's {len(urls)} recorded endpoint(s)")
    results: list[tuple[str, object]] = []
    if targets:
        try:
            raw = page.evaluate(_REPLAY_FETCH, [targets, token])
            results = [(u, s) for u, s in raw]
        except Exception as exc:  # noqa: BLE001
            print(f"[!] replay failed: {exc}", file=sys.stderr)
    page.close()
    ok = sum(1 for _, s in results if isinstance(s, int) and 200 <= s < 400)
    denied = sum(1 for _, s in results if isinstance(s, int) and s in (401, 403))
    print(f"[+] Account B replay: {ok} endpoint(s) returned <400, {denied} denied (401/403)")
    return results


def capture(start: str, scope: set[str], auth_a: str, auth_b: str,
            out_a: str, out_b: str, rate: float, max_pages: int) -> None:
    try:
        from playwright.sync_api import sync_playwright  # lazy: passive users need no browser
    except ImportError:
        raise SystemExit("[FATAL] Playwright not installed. Run:\n"
                         "  pip install -r requirements-active.txt\n"
                         "  python -m playwright install chromium")

    limiter = RateLimiter(rate)
    guard = _route_guard(limiter, scope)

    # Collect the real in-scope GET endpoints account A's browser requests, in
    # order, deduplicated. These - not the page URLs - are what we replay as B.
    api_urls: list[str] = []
    seen_api: set[str] = set()

    def _collect(request) -> None:
        if request.method.upper() != "GET":
            return
        host = (urlsplit(request.url).hostname or "").lower()
        if scope and not _host_in_scope(host, scope):
            return
        if request.resource_type in ABORT_RESOURCE_TYPES:
            return
        url = request.url
        if url not in seen_api:
            seen_api.add(url)
            api_urls.append(url)

    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)

        ctx_a = browser.new_context(storage_state=auth_a, record_har_path=out_a)
        ctx_a.route("**/*", guard)
        sess_a = _session_init_script(auth_a)
        if sess_a:
            ctx_a.add_init_script(sess_a)
            print("[*] Account A: restored sessionStorage snapshot (session ids available)")
        ctx_a.on("request", _collect)
        print(f"[*] Account A: crawling {start} (<= {max_pages} pages, {rate} req/s, GET only)")
        visited = _crawl(ctx_a, start, scope, max_pages)
        ctx_a.close()  # flush HAR
        print(f"[+] Account A visited {visited} page(s), recorded "
              f"{len(api_urls)} in-scope GET endpoint(s) -> {out_a}")

        ctx_b = browser.new_context(storage_state=auth_b, record_har_path=out_b)
        ctx_b.route("**/*", guard)
        sess_b = _session_init_script(auth_b)
        if sess_b:
            ctx_b.add_init_script(sess_b)
        print("[*] Account B: re-requesting A's endpoints with B's own identity")
        _replay(ctx_b, start, api_urls)
        ctx_b.close()
        browser.close()
        print(f"[+] Account B replay -> {out_b}")

    print("[+] Done. Next:\n"
          f"    python scanner.py --har {out_a} --compare {out_b} "
          f"--scope {' '.join(sorted(scope)) or 'YOURDOMAIN'} --only-different")
    print("[!] Review both HARs before trusting them, and never commit them "
          "(they carry live session cookies).")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Headless two-account HAR capture (ACTIVE, GET-only).")
    parser.add_argument("--start", required=True, help="URL to start the crawl from")
    parser.add_argument("--scope", action="append", default=[], metavar="DOMAIN",
                        help="In-scope domain (repeatable). Off-scope requests are aborted.")
    parser.add_argument("--auth-a", required=True, help="Playwright storageState JSON for account A")
    parser.add_argument("--auth-b", required=True, help="Playwright storageState JSON for account B")
    parser.add_argument("--out-a", default="account_a.har")
    parser.add_argument("--out-b", default="account_b.har")
    parser.add_argument("--rate", type=float, default=3.0,
                        help="Max requests/second (set to the program's cap, e.g. 5). Default 3.")
    parser.add_argument("--max-pages", type=int, default=60, help="Crawl budget. Default 60.")
    args = parser.parse_args(argv)

    if args.rate <= 0:
        parser.error("--rate must be > 0")
    scope = {d.lower().lstrip("*.") for d in args.scope}
    if not scope:
        print("[!] No --scope given: the crawl will follow same-scheme links from "
              "the start host only. Pass --scope to bound it to the program.", file=sys.stderr)
        scope = {(urlsplit(args.start).hostname or "").lower()}
    capture(args.start, scope, args.auth_a, args.auth_b,
            args.out_a, args.out_b, args.rate, args.max_pages)
    return 0


if __name__ == "__main__":
    sys.exit(main())
