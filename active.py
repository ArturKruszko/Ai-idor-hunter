#!/usr/bin/env python3
"""Active helpers (opt-in). Everything here touches the target, so it is kept
out of the passive scanner and gated behind explicit flags.

Non-negotiable rules, enforced in code, not left to the operator:
  * GET only. No state-changing method is ever issued from here.
  * Rate-limited through a shared RateLimiter (program cap, e.g. 5 req/s).
  * Your own two accounts only. The caller supplies B's own session header(s).
  * Stop on third-party data. If a response carries PII that belongs to neither
    of your own test accounts, raise ForeignDataStop and stop - matching the
    program rule "if you access someone else's data, stop and report".
  * Never dump. A confirmation keeps the overlap proof, not the body.
  * Never submit. Nothing here talks to a bounty platform's write API.
"""
from __future__ import annotations

from urllib.parse import urlsplit

import requests

import scanner  # reuse personal_data / scrub / is_pesel

CONFIRM_TIMEOUT = 20


class ForeignDataStop(Exception):
    """A response carried PII belonging to neither of your own accounts.

    During confirmation A and B are *your* two test accounts, so seeing A's data
    as B is the expected proof. This fires only when a *third party's* data shows
    up - the point at which every program says: stop, keep nothing, report."""


def confirm_candidate(url: str, session_headers: dict[str, str],
                      rate_limiter, own_ids: set[str],
                      timeout: int = CONFIRM_TIMEOUT) -> dict:
    """One minimal GET as account B against account A's object URL.

    Rate-limited, GET only, redirects not followed. Returns a small proof dict
    (status, byte length, which of *your own* ids/data overlapped). Raises
    ForeignDataStop if a third party's PII appears. The response body is never
    returned or stored beyond the overlap proof.
    """
    host = (urlsplit(url).hostname or "").lower()
    rate_limiter.acquire(host)
    response = requests.get(url, headers=session_headers, timeout=timeout,
                            allow_redirects=False)
    body = response.text or ""
    pii = scanner.personal_data(body)
    foreign = {value for value in pii if value not in own_ids}
    if foreign:
        raise ForeignDataStop(
            f"{len(foreign)} PII item(s) in the response to {url} belong to "
            "neither of your own accounts - stop testing and report this.")
    return {
        "url": url,
        "status": response.status_code,
        "bytes": len(body),
        "own_overlap": sorted(value for value in pii if value in own_ids),
    }


def parse_header_args(pairs: list[str]) -> dict[str, str]:
    """Turn --confirm-header 'Name: value' entries into a header dict."""
    headers: dict[str, str] = {}
    for pair in pairs:
        name, sep, value = pair.partition(":")
        if not sep:
            raise ValueError(f"--confirm-header must be 'Name: value', got {pair!r}")
        headers[name.strip()] = value.strip()
    return headers
