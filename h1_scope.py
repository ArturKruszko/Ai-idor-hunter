#!/usr/bin/env python3
"""Read a program's structured scope from the HackerOne API (read-only).

Pulls the eligible in-scope URL/domain/wildcard assets for a program handle and
returns them as scope strings, so `--scope` can be filled from the program
itself instead of by hand. This is pure metadata reading - no target traffic,
no write - so it is safe on any program. It does not decide whether automated
testing is allowed; that is still your job to read in the policy.
"""
from __future__ import annotations

import requests

API_ROOT = "https://api.hackerone.com/v1"
SCOPE_ASSET_TYPES = {"URL", "DOMAIN", "WILDCARD", "CIDR"}


def fetch_scope(handle: str, api_user: str, api_token: str,
                timeout: int = 30) -> list[str]:
    """Return eligible-for-submission scope identifiers for a program handle."""
    url: str | None = f"{API_ROOT}/hackers/programs/{handle}/structured_scopes"
    found: list[str] = []
    while url:
        response = requests.get(url, auth=(api_user, api_token),
                                headers={"Accept": "application/json"}, timeout=timeout)
        response.raise_for_status()
        data = response.json()
        for item in data.get("data", []):
            attr = item.get("attributes") or {}
            if not attr.get("eligible_for_submission"):
                continue
            if attr.get("asset_type") not in SCOPE_ASSET_TYPES:
                continue
            identifier = (attr.get("asset_identifier") or "").strip()
            if identifier and identifier not in found:
                found.append(identifier)
        url = ((data.get("links") or {}).get("next"))
    return found
