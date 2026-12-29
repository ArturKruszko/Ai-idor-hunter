#!/usr/bin/env python3
"""Passive HAR analyzer for IDOR / Broken Access Control triage.

Design goals:
  * 100% passive - only reads exported .har files, never replays traffic.
  * Grounded - every prompt pairs the request with the real server response.
  * Two-account aware - --compare pairs the SAME OBJECT from two HAR exports,
    which is the actual signal for object-level authorization bugs.
  * Deterministic first - status, body size, ownership overlap and method are
    computed in Python and handed to the model as facts. The model interprets,
    it does not measure.
  * Fail loud - runtime problems land in a dedicated report section instead of
    being silently counted as "safe".

Exit codes:
  0  scan finished (findings may or may not exist)
  1  usage / input problem
  2  Ollama unreachable or model missing
  3  every analysis failed
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import os
import re
import sys
import threading
import time
from collections import defaultdict, deque
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

import requests

__version__ = "0.4.0"

DEFAULT_OLLAMA_URL = "http://localhost:11434"
DEFAULT_MODEL = "idor-hunter"

# --- LLM backend (set from CLI in main) ------------------------------------- #
# "ollama"  -> local Ollama /api/generate (default; private, free, offline).
# "openai"  -> any OpenAI-compatible /chat/completions endpoint (OpenAI,
#              OpenRouter, a local OpenAI-compatible server, ...). The key is
#              read from the environment, never passed on the command line.
PROVIDER = "ollama"
API_BASE = ""
API_KEY = ""
API_KEY_ENV = "IDOR_HUNTER_API_KEY"

IGNORED_EXTENSIONS = (
    ".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp",
    ".woff", ".woff2", ".ico", ".ttf", ".otf", ".map", ".mp4", ".webm",
)

# First-party telemetry/client-logging paths. Unlike DEFAULT_DENYLIST (a host
# allow/deny decision) these live on the target's own domain, so no host-based
# rule can drop them - seen eating into --max-endpoints budget on a large
# React/Relay SPA during live validation.
DEFAULT_NOISE_PATHS = {
    "/logging_client_events", "/ajax/bz",
}
# Filled from DEFAULT_NOISE_PATHS unless --no-noise-filter is given.
NOISE_PATHS: set[str] = set()
NOISE_HITS: dict[str, int] = defaultdict(int)

IGNORED_METHODS = {"OPTIONS", "HEAD"}

SESSION_HEADERS = {"cookie", "authorization", "x-xsrf-token", "x-csrf-token"}

# Only these headers are forwarded to the model. Everything else is noise.
KEPT_HEADERS = {
    "host", "content-type", "referer", "origin",
    "x-requested-with", "x-tenant-id", "x-account-id", "x-org-id",
    "x-user-id", "x-http-method-override", "x-original-url", "x-api-version",
}

# Filled from --extra-header before parsing starts.
EXTRA_HEADERS: set[str] = set()

# Filled from --scope. Empty means every host.
SCOPE: set[str] = set()

# Known third-party analytics/marketing/ad vendors. A captured HAR from a
# logged-in SPA is full of calls to these hosts, and they are never the
# target program's own infrastructure - reporting a "finding" against them
# wastes researcher reputation (closed as Not Applicable) even when --scope
# was forgotten. This is a default, not a scope boundary: an explicit
# --scope entry for one of these hosts always wins (the researcher said so
# on purpose), and --no-denylist disables this entirely. Keep this list to
# hosts that are *never* a bug bounty target in their own right, not a guess
# at any particular program's rules.
DEFAULT_DENYLIST = {
    "doubleclick.net", "googletagmanager.com", "google-analytics.com",
    "googleadservices.com", "googlesyndication.com", "google.com", "google.pl",
    "bing.com", "clarity.ms", "hotjar.com", "fullstory.com", "mouseflow.com",
    "oracleinfinity.io", "decibelinsight.net", "sitecorecloud.io",
    "facebook.com", "facebook.net", "fbcdn.net",
    "linkedin.com", "licdn.com", "tiktok.com", "snapchat.com", "pinterest.com",
    "criteo.com", "adsrvr.org", "quantserve.com", "scorecardresearch.com",
}

# Filled from DEFAULT_DENYLIST unless --no-denylist is given.
DENYLIST: set[str] = set()

# host -> count of requests dropped by DENYLIST this run, for the summary line.
DENYLIST_HITS: dict[str, int] = defaultdict(int)

# Per-request noise in Meta (form GraphQL) and Google (batchexecute) traffic.
SECRET_FIELDS = {"fb_dtsg", "lsd", "jazoest", "at"}
ACTOR_FIELDS = {"av", "__user"}            # shown to the model, ignored for pairing
VOLATILE_QUERY = {"_reqid", "bl", "f.sid", "hl", "rt", "source-path", "_", "cb"}

# JSON keys that carry an identity, used only on self endpoints.
IDENTITY_KEYS = {"id", "user_id", "account_id", "org_id", "uuid", "actor_id",
                 "viewer_id", "tenant_id"}

# JWT claims that carry the caller's own identity. Decoded from the token
# PAYLOAD only (never the signature), before the Authorization/Cookie header is
# masked, so a JWT-based app (Juice Shop and most modern SPAs) populates
# self_ids without a /me endpoint or manual --id-a/--id-b. The token itself is
# never stored or printed.
JWT_IDENTITY_CLAIMS = IDENTITY_KEYS | {"sub", "email", "mail", "upn", "preferred_username"}
JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{5,}\.(eyJ[A-Za-z0-9_-]{5,})\.[A-Za-z0-9_-]{5,}")

# Secrets that survive header redaction (URLs, JSON bodies).
SECRET_PATTERNS = (
    (re.compile(r"(Bearer\s+)[A-Za-z0-9\-._~+/]{16,}=*"), r"\1<TOKEN>"),
    (re.compile(r"((?:^|[?&])(?:token|access_token|refresh_token|id_token|api_key|apikey|sig|signature|state|password|client_secret|X-Amz-Signature|X-Amz-Security-Token)=)[^&\s\"']+", re.M), r"\1<TOKEN>"),
    (re.compile(r"(\"(?:access_token|refresh_token|id_token|api_key|client_secret|password)\"\s*:\s*\")[^\"]+"), r"\1<TOKEN>"),
    (re.compile(r"(Basic\s+)[A-Za-z0-9+/]{12,}=*"), r"\1<BASIC>"),
    (re.compile(r"\b(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b"), "<JWT>"),
)

RISK_RE = re.compile(r"^RISK:\s*(HIGH|MEDIUM|LOW)", re.MULTILINE)
CONFIDENCE_RE = re.compile(r"^CONFIDENCE:\s*([01](?:\.\d+)?)", re.MULTILINE)
RISK_RANK = {"HIGH": 3, "MEDIUM": 2, "UNKNOWN": 1, "LOW": 0}
METHOD_PRIORITY = {"DELETE": 3, "PATCH": 3, "PUT": 3, "POST": 2}

# Path segments that look like an object identifier.
ID_SEGMENT = re.compile(
    r"/(?:[0-9]+|[0-9a-fA-F]{8}-[0-9a-fA-F-]{27,}|(?=[A-Za-z_-]*[0-9])[A-Za-z0-9_-]{16,})(?=/|$)"
)
# Endpoints that answer with the caller's own identity. `whoami`/`userinfo`
# cover JWT/OIDC apps (Juice Shop's /rest/user/whoami); `account`/`profile`
# singular (not the plural /accounts/{id}, which is a foreign object).
SELF_RE = re.compile(
    r"/(?:me|current|self|whoami|userinfo)(?:/|$)|/(?:account|profile)(?:/|$)|\bviewer\b", re.I)
# A bracketed/array field name (items[0].field) or a RemoveAtIndex=N style
# key: a *position* within the caller's own session-scoped list, not a global
# object id. Seen on a real VDP's profile-form endpoint, where a single-
# account POST with no second account to compare against was scored as a
# client-controlled identifier purely because of the bracket syntax.
LIST_INDEX_RE = re.compile(r"[A-Za-z_]+\[\d+\]\.|\bRemoveAtIndex=\d+")
EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+\.[\w.]{2,}")
# A numeric/UUID value under a key that looks like an object id, in a JSON
# body or a form-encoded field (e.g. "companionId": 42, CompanionId=42). Path
# segments already get this via ID_SEGMENT; plenty of modern APIs pass the id
# in the body of a POST/PATCH instead, which ID_SEGMENT alone cannot see.
BODY_ID_RE = re.compile(
    r'"[A-Za-z_]*[Ii]d"\s*:\s*"?(?:[0-9]{2,}|[0-9a-fA-F]{8}-[0-9a-fA-F-]{27,})"?'
    r'|\b[A-Za-z_]*[Ii]d=(?:[0-9]{2,}|[0-9a-fA-F]{8}-[0-9a-fA-F-]{27,})\b'
)
STATUS_RE = re.compile(r"^HTTP/1\.1 (\d{3})")
DIGITS_11 = re.compile(r"(?<!\d)\d{11}(?!\d)")

PESEL_MONTHS = frozenset(
    list(range(1, 13)) + list(range(21, 33)) + list(range(41, 53))
    + list(range(61, 73)) + list(range(81, 93))
)


def is_pesel(value: str) -> bool:
    """Date plus checksum test, so ordinary 11-digit ids are left alone."""
    if len(value) != 11 or not value.isdigit():
        return False
    if int(value[2:4]) not in PESEL_MONTHS or not 1 <= int(value[4:6]) <= 31:
        return False
    weights = (1, 3, 7, 9, 1, 3, 7, 9, 1, 3)
    return (10 - sum(w * int(c) for w, c in zip(weights, value)) % 10) % 10 == int(value[10])


def personal_data(text: str) -> set[str]:
    return set(EMAIL_RE.findall(text)) | {v for v in DIGITS_11.findall(text) if is_pesel(v)}


REQUEST_CLIP = 1500
RESPONSE_CLIP = 900
MAX_PER_OBJECT = 2             # keep one A/B pair per exact object
MAX_PER_ROUTE = 40             # guard against paginated list explosions
DEFAULT_WORKERS = 4
RETRY_DELAY = 2.0
KEEP_ALIVE = "10m"
NUM_CTX = 6144                 # must match the Modelfile
NUM_PREDICT = 550              # must match the Modelfile

INSTRUCTION = (
    "You are a bug bounty hunter specialised in access control and IDOR. "
    "Analyze the ACTUAL HTTP exchange(s) below. Reason only from the evidence given - "
    "do not invent responses, headers or server behaviour. "
    "If two exchanges are shown they come from two different authenticated accounts "
    "(A and B) and target the SAME OBJECT; compare which object identifier reaches the server "
    "and whether the server re-checks ownership. A deterministic signal block is provided - "
    "treat it as measured fact, not as a verdict."
)

OUTPUT_CONTRACT = (
    "Answer in this exact shape, nothing before the first line:\n"
    "RISK: HIGH|MEDIUM|LOW\n"
    "CONFIDENCE: <0.0-1.0>\n"
    "PARAMETER: <identifier that is client-controlled, or NONE>\n"
    "MECHANISM: <why authorization can fail here, 1-3 sentences>\n"
    "IMPACT: <what exactly leaks or changes for the victim>\n"
    "POC: <numbered manual verification steps using account B against account A's object>"
)

# The Ollama model bakes the full system prompt into the Modelfile. The
# OpenAI-compatible backend has no baked model, so it sends the same prompt as
# a system message - read straight from the Modelfile to avoid drift, with a
# minimal fallback if the file is not next to scanner.py.
_FALLBACK_SYSTEM = INSTRUCTION + "\n\n" + OUTPUT_CONTRACT


def _load_system_prompt() -> str:
    try:
        text = (Path(__file__).parent / "Modelfile").read_text(encoding="utf-8")
    except OSError:
        return _FALLBACK_SYSTEM
    match = re.search(r'SYSTEM """(.*?)"""', text, re.S)
    return match.group(1) if match else _FALLBACK_SYSTEM


SYSTEM_PROMPT = _load_system_prompt()


@dataclass
class Exchange:
    """One sanitized request/response pair read from a HAR file."""

    side: str                      # "A" or "B"
    route_key: str                 # masked shape, used for capping / weak pairing
    object_key: str                # concrete path + query, used for strong pairing
    endpoint: str                  # "GET https://host/path?query"
    raw_request: str
    raw_response: str
    self_ids: frozenset[str] = frozenset()

    @property
    def method(self) -> str:
        return self.endpoint.split(" ", 1)[0].upper()

    @property
    def status(self) -> int:
        match = STATUS_RE.match(self.raw_response)
        return int(match.group(1)) if match else 0

    @property
    def body(self) -> str:
        parts = self.raw_response.split("\n\n", 1)
        return parts[1] if len(parts) > 1 else ""


@dataclass
class Group:
    """One analysis unit: a pair of exchanges, or a single exchange."""

    exchanges: list[Exchange]
    match: str                     # "object" | "route" | "single"
    signal: int = 0
    notes: list[str] = field(default_factory=list)

    @property
    def endpoint(self) -> str:
        return self.exchanges[0].endpoint

    @property
    def paired(self) -> bool:
        return len(self.exchanges) > 1


@dataclass
class Analysis:
    """Result of analyzing one group."""

    group: Group
    risk: str = "UNKNOWN"
    confidence: float | None = None
    model_confidence: float | None = None
    cap_reason: str | None = None
    signals_shown: list[str] = field(default_factory=list)
    text: str = ""
    error: str | None = None
    confirmation: dict | None = None

    @property
    def endpoint(self) -> str:
        return self.group.endpoint

    @property
    def failed(self) -> bool:
        return self.error is not None


# --------------------------------------------------------------------------- #
# Sanitization helpers
# --------------------------------------------------------------------------- #

def scrub(text: str) -> str:
    """Mask common secret shapes that survive header redaction."""
    for pattern, repl in SECRET_PATTERNS:
        text = pattern.sub(repl, text)
    return text


def neutralise(text: str) -> str:
    """Strip prompt markers so a response body cannot break the template."""
    return text.replace("### Instruction:", "[INSTRUCTION]").replace(
        "### Input:", "[INPUT]").replace("### Response:", "[RESPONSE]").replace(
        "### SIGNALS", "[SIGNALS]")


def jwt_identities(values: Iterable[str]) -> set[str]:
    """Identity claims (sub, email, user_id, ...) from any JWT in these header
    values. Decodes the base64url PAYLOAD only; the signature is ignored and the
    token itself is never returned. Called before the Authorization/Cookie
    header is masked, so a bearer or cookie JWT seeds self_ids the way a /me
    endpoint would - without it, JWT-only apps need manual --id-a/--id-b."""
    found: set[str] = set()
    for value in values:
        for match in JWT_RE.finditer(value or ""):
            payload = match.group(1)
            try:
                raw = base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))
                claims = json.loads(raw)
            except (binascii.Error, ValueError, UnicodeDecodeError):
                continue
            if not isinstance(claims, dict):
                continue
            for key, item in claims.items():
                if str(key).lower() in JWT_IDENTITY_CLAIMS and isinstance(item, (str, int)):
                    text = str(item)
                    if 0 < len(text) <= 64:
                        found.add(text)
    return found


def clip(text: str, limit: int) -> str:
    """Truncate text and say so, so the model knows it lost context."""
    if len(text) <= limit:
        return text
    return f"{text[:limit]}\n[...TRUNCATED {len(text) - limit} chars]"


def decode_body(content: dict) -> str:
    """Decode HAR body content, including base64-encoded entries."""
    text = content.get("text") or ""
    if not text:
        return ""
    if content.get("encoding") == "base64":
        try:
            raw = base64.b64decode(text, validate=True)
        except (binascii.Error, ValueError):
            return "<UNDECODABLE BASE64>"
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            return f"<BINARY {len(raw)} bytes>"
    return text


def gql_operation(body: str) -> str:
    """Extract GraphQL operationName so distinct operations do not collapse."""
    if not body:
        return ""
    try:
        data = json.loads(body)
    except (json.JSONDecodeError, TypeError):
        return ""
    if isinstance(data, dict):
        return str(data.get("operationName") or "")[:64]
    return ""


def request_body(req: dict) -> str:
    """Rebuild the request body, including form-encoded params."""
    post = req.get("postData") or {}
    text = post.get("text")
    if text:
        return scrub(text)
    params = post.get("params") or []
    if params:
        return scrub("&".join(f"{p.get('name', '')}={p.get('value', '')}" for p in params))
    return ""


def body_key(body: str) -> str:
    """Hash of what selects the object in a request body (GraphQL: the variables)."""
    if not body:
        return ""
    try:
        data = json.loads(body)
    except json.JSONDecodeError:
        data = body
    if isinstance(data, dict) and "query" in data:
        data = [data.get("query"), data.get("variables")]
    canonical = json.dumps(data, sort_keys=True)
    return ":" + hashlib.sha1(canonical.encode()).hexdigest()[:10]


def form_fields(req: dict) -> list[tuple[str, str]]:
    """Decoded form fields without per-request noise and CSRF tokens."""
    post = req.get("postData") or {}
    if "x-www-form-urlencoded" not in (post.get("mimeType") or ""):
        return []
    text = post.get("text")
    pairs = (parse_qsl(text, keep_blank_values=True) if text else
             [(p.get("name", ""), p.get("value", "")) for p in post.get("params") or []])
    return [(k, v) for k, v in pairs
            if k not in SECRET_FIELDS and (k in ACTOR_FIELDS or not k.startswith("__"))]


def _host_in(host: str, domains: set[str]) -> bool:
    return any(host == domain or host.endswith("." + domain) for domain in domains)


def in_scope(url: str) -> bool:
    host = (urlsplit(url).hostname or "").lower()
    if not host:
        return not SCOPE  # no host to judge; let --scope decide the default
    if DENYLIST and _host_in(host, DENYLIST) and not (SCOPE and _host_in(host, SCOPE)):
        DENYLIST_HITS[host] += 1
        return False
    if not SCOPE:
        return True
    return _host_in(host, SCOPE)


def duplicated_params(exchange: Exchange) -> list[str]:
    """Query parameters sent more than once - the HPP signal."""
    query = exchange.endpoint.partition("?")[2]
    if not query:
        return []
    values: dict[str, set[str]] = defaultdict(set)
    for key, value in parse_qsl(query, keep_blank_values=True):
        values[key].add(value)
    return sorted(key for key, seen in values.items() if len(seen) > 1)


def build_keys(method: str, path: str, query_pairs: list[tuple[str, str]], body: str,
               form: list[tuple[str, str]] | None = None) -> tuple[str, str]:
    """Return (route_key, object_key).

    route_key  - masked shape, stable across different objects of one endpoint.
    object_key - concrete path plus sorted query pairs, identifies one object.
    """
    path = re.sub(r"/u/\d+/", "/u/0/", path)          # Google account index
    rpc = ",".join(v for k, v in query_pairs if k == "rpcids")
    # __relay_internal__pv__<FeatureName>relayprovider carries a per-build/per-
    # feature-flag suffix in the *name itself*, not just the value, so it can't
    # be listed in VOLATILE_QUERY (an exact-name set). Two otherwise-identical
    # GraphQL requests were splitting into separate groups purely because of
    # this internal flag, in both route_key and object_key.
    query_pairs = [(k, v) for k, v in query_pairs
                   if k not in VOLATILE_QUERY and not k.startswith("__relay_internal__pv__")]
    if form:
        fields = dict(form)
        operation = fields.get("fb_api_req_friendly_name") or fields.get("doc_id") or rpc
        body = json.dumps(sorted((k, v) for k, v in form if k not in ACTOR_FIELDS))
    else:
        operation = gql_operation(body) or rpc
    suffix = ""
    if operation:
        suffix = f":{operation[:64]}"
    elif body and '"query"' in body:
        # Anonymous GraphQL: distinguish by query shape instead of collapsing all.
        suffix = f":anon-{hashlib.sha1(body.encode()).hexdigest()[:8]}"

    key_names = ",".join(sorted(k for k, _ in query_pairs))
    route = f"{method}:{ID_SEGMENT.sub('/{id}', path)}:{key_names}{suffix}"
    obj = f"{method}:{path}:{'&'.join(f'{k}={v}' for k, v in sorted(query_pairs))}{suffix}{body_key(body)}"
    return route, obj


# --------------------------------------------------------------------------- #
# HAR parsing
# --------------------------------------------------------------------------- #

def build_exchange(entry: dict, side: str) -> Exchange | None:
    """Turn one HAR entry into a sanitized Exchange, or None if filtered out."""
    req = entry.get("request") or {}
    res = entry.get("response") or {}

    method = (req.get("method") or "GET").upper()
    if method in IGNORED_METHODS:
        return None

    url = req.get("url") or ""
    if not url:
        return None

    if not in_scope(url):
        return None

    path = url.split("?")[0]
    if path.lower().endswith(IGNORED_EXTENSIONS):
        return None

    real_path = urlsplit(url).path
    if NOISE_PATHS and any(noise in real_path for noise in NOISE_PATHS):
        NOISE_HITS[real_path] += 1
        return None

    form = form_fields(req)
    body = scrub("&".join(f"{k}={v}" for k, v in form)) if form else request_body(req)
    query_pairs = [(q.get("name", ""), q.get("value", "")) for q in (req.get("queryString") or [])]
    route_key, object_key = build_keys(method, path, query_pairs, body, form)

    allowed = KEPT_HEADERS | EXTRA_HEADERS
    header_lines = []
    for header in req.get("headers") or []:
        name = header.get("name", "")
        lowered = name.lower()
        if lowered in SESSION_HEADERS:
            header_lines.append(f"{name}: <SESSION_{side}>")
        elif lowered in allowed:
            header_lines.append(f"{name}: {scrub(header.get('value', ''))}")

    raw_request = neutralise(
        f"{method} {scrub(url)} HTTP/1.1\n"
        + "\n".join(header_lines)
        + (f"\n\n{body}" if body else "")
    )

    content = res.get("content") or {}
    status = res.get("status") or 0
    headers_out = [f"Content-Type: {content.get('mimeType', 'unknown')}"]
    location = res.get("redirectURL")
    if location:
        headers_out.append(f"Location: {scrub(location)}")
    snippet = scrub(decode_body(content))
    raw_response = neutralise(
        f"HTTP/1.1 {status} {res.get('statusText', '')}\n"
        + "\n".join(headers_out)
        + f"\n\n{snippet if snippet else '<EMPTY BODY>'}"
    )

    form_map = dict(form)
    endpoint = f"{method} {scrub(url)}"
    if "fb_api_req_friendly_name" in form_map:
        endpoint += f" [{form_map['fb_api_req_friendly_name']}]"

    # Harvest the caller's own id from a bearer/cookie JWT before it is masked.
    jwt_ids = jwt_identities(header.get("value", "") for header in (req.get("headers") or []))

    return Exchange(
        side=side,
        route_key=route_key,
        object_key=object_key,
        endpoint=endpoint,
        raw_request=clip(raw_request, REQUEST_CLIP),
        raw_response=clip(raw_response, RESPONSE_CLIP),
        self_ids=frozenset(jwt_ids),
    )


def parse_har(har_path: Path, side: str) -> list[Exchange]:
    """Parse a HAR file, deduplicated per object and capped per route."""
    try:
        data = json.loads(har_path.read_text(encoding="utf-8", errors="ignore"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SystemExit(f"[FATAL] Cannot read HAR '{har_path}': {exc}")

    entries = (data.get("log") or {}).get("entries") or []
    seen_objects: dict[str, int] = {}
    seen_routes: dict[str, int] = {}
    exchanges: list[Exchange] = []

    for entry in entries:
        exchange = build_exchange(entry, side)
        if exchange is None:
            continue
        if seen_objects.get(exchange.object_key, 0) >= MAX_PER_OBJECT:
            continue
        if seen_routes.get(exchange.route_key, 0) >= MAX_PER_ROUTE:
            continue
        seen_objects[exchange.object_key] = seen_objects.get(exchange.object_key, 0) + 1
        seen_routes[exchange.route_key] = seen_routes.get(exchange.route_key, 0) + 1
        exchanges.append(exchange)

    return exchanges


def _collect_ids(node: object, depth: int = 0) -> set[str]:
    """Walk two JSON levels and pick out identity-shaped scalars."""
    found: set[str] = set()
    if depth > 1:
        return found
    if isinstance(node, dict):
        for key, value in node.items():
            if isinstance(value, (str, int)) and str(key).lower() in IDENTITY_KEYS:
                found.add(str(value))
            elif isinstance(value, (dict, list)):
                found |= _collect_ids(value, depth + 1)
    elif isinstance(node, list):
        for item in node[:5]:
            found |= _collect_ids(item, depth + 1)
    return found


def harvest_self_ids(exchanges: list[Exchange]) -> None:
    """Tag each exchange with the identity of its own account.

    Only self-serving endpoints are read. The JSON walk stops after two levels
    and only accepts identity-shaped keys, so a browsed foreign object cannot
    masquerade as the caller. Truncated bodies fall back to a regex. Any ids
    already found in a JWT (set by build_exchange) are kept and merged in.
    """
    found: set[str] = set()
    for exchange in exchanges:
        found |= set(exchange.self_ids)  # JWT-derived ids, keep them
    for exchange in exchanges:
        if not SELF_RE.search(exchange.endpoint):
            continue
        try:
            data = json.loads(exchange.body)
        except (json.JSONDecodeError, TypeError):
            found |= set(re.findall(
                r'"(?:id|user_id|account_id|org_id|uuid)"\s*:\s*"?([\w-]{1,64})',
                exchange.raw_response))
            continue
        found |= _collect_ids(data)

    found = {value for value in found if 0 < len(value) <= 64}
    if not found:
        return
    frozen = frozenset(found)
    for exchange in exchanges:
        exchange.self_ids = frozen


def pair_exchanges(primary: list[Exchange], secondary: list[Exchange]) -> list[Group]:
    """Pair the same object across two accounts, then fall back to shape."""
    by_object: dict[str, deque[int]] = defaultdict(deque)
    for index, exchange in enumerate(secondary):
        by_object[exchange.object_key].append(index)

    used: set[int] = set()
    partners: dict[int, Group] = {}
    for position, exchange in enumerate(primary):
        if by_object.get(exchange.object_key):
            index = by_object[exchange.object_key].popleft()
            used.add(index)
            partners[position] = Group([exchange, secondary[index]], "object")

    by_route: dict[str, deque[int]] = defaultdict(deque)
    for index, exchange in enumerate(secondary):
        if index not in used:
            by_route[exchange.route_key].append(index)

    groups: list[Group] = []
    for position, exchange in enumerate(primary):
        if position in partners:
            groups.append(partners[position])
        elif by_route.get(exchange.route_key):
            index = by_route[exchange.route_key].popleft()
            used.add(index)
            groups.append(Group([exchange, secondary[index]], "route"))
        else:
            groups.append(Group([exchange], "single"))

    groups.extend(Group([e], "single") for i, e in enumerate(secondary) if i not in used)
    return groups


# --------------------------------------------------------------------------- #
# Deterministic signals
# --------------------------------------------------------------------------- #

def compute_signals(group: Group) -> None:
    """Measure the pair in Python and store the facts on the group."""
    if not group.paired:
        only = group.exchanges[0]
        notes = ["single exchange, nothing to compare"]
        score = 0
        repeated = duplicated_params(only)
        if repeated:
            score += 3
            notes.append(f"duplicated parameter '{', '.join(repeated)}' carries 2 distinct "
                         "values - the backend picks one, the client picks which")
        if only.self_ids:
            notes.append(f"account {only.side}'s own identifiers: {', '.join(sorted(only.self_ids)[:5])}")
        if only.method in METHOD_PRIORITY:
            notes.append("state-changing method")
            score += 1
        path_has_id = bool(ID_SEGMENT.search(urlsplit(only.endpoint.partition(" ")[2]).path))
        body_text = only.raw_request.partition("\n")[2].partition("\n\n")[2]
        body_has_id = bool(BODY_ID_RE.search(body_text))
        if not repeated and not path_has_id and not body_has_id and LIST_INDEX_RE.search(only.raw_request):
            # Only penalize when this is the lone piece of evidence - a
            # duplicated parameter (HPP) is proof regardless, and a numeric/
            # UUID id alongside the bracket field - whether in the path or in
            # the request body (e.g. a JSON "companionId": 42 next to a
            # CompanionList[0] field) - is still worth flagging at face value.
            score -= 1
            notes.append("the only client-controlled-looking field is a bracketed/array list "
                         "position (e.g. items[0], RemoveAtIndex) - this usually selects a "
                         "position in the caller's own session-scoped list, not a foreign "
                         "object id; confirm a global id exists before treating it as "
                         "IDOR-capable")
        group.signal = score
        group.notes = notes
        return

    account_a, account_b = group.exchanges[0], group.exchanges[1]
    notes = [f"match={group.match}", f"status A={account_a.status} B={account_b.status}",
             f"bytes A={len(account_a.body)} B={len(account_b.body)}"]
    score = 0

    if group.match == "object":
        score += 2
    else:
        score -= 1
        notes.append("pairing by shape only - different objects may be compared")

    if account_b.status in (401, 403):
        score -= 1
        notes.append("account B was denied")
    if account_b.status == 304 or not account_b.body.strip():
        score -= 1
        notes.append("account B returned no body")

    repeated = duplicated_params(account_b)
    if repeated:
        score += 3
        notes.append(f"duplicated parameter '{', '.join(repeated)}' carries 2 distinct values "
                     "- the backend picks one, the client picks which")

    request_line, _, rest = account_b.raw_request.partition("\n")
    target = re.sub(r"^\S+ https?://[^/]+| HTTP/1\.1$", "", request_line)
    request_body_text = rest.partition("\n\n")[2]
    shared = [sid for sid in account_a.self_ids - account_b.self_ids
              if re.search(rf"(?<![\w-]){re.escape(sid)}(?![\w-])", f"{target}\n{request_body_text}")]
    if shared:
        score += 3
        notes.append(f"account B requested identifier(s) owned by A: {', '.join(sorted(shared))}")

    leaked = sorted(value for value in personal_data(account_a.body) if value in account_b.body)
    if leaked:
        endpoint_path = urlsplit(account_a.endpoint.partition(" ")[2]).path
        path_has_id = bool(ID_SEGMENT.search(endpoint_path))
        # A public/shared resource (app config, a product list, a /.well-known
        # file) returns the SAME body to everyone, so A's "personal-looking"
        # strings trivially appear in B's identical copy. That is not proof of
        # cross-account access to A's PRIVATE object. Only treat the leak as
        # proof when there is an object dimension: the endpoint path carries an
        # id, OR B requested one of A's identifiers, OR the leaked values are
        # A's own identity markers (self_ids). Otherwise demote it: keep it on
        # the radar with a note, but do not count it as cross-account proof.
        identical_public = (account_a.body == account_b.body
                            and not path_has_id
                            and not shared
                            and not (account_a.self_ids & set(leaked)))
        if identical_public:
            notes.append("shared/public resource: account B received the same body as A, but "
                         "the endpoint carries no object id and B requested none of A's "
                         "identifiers - this is the signature of a resource served identically "
                         "to everyone (config, public list), not access to A's private object; "
                         "verify by hand whether this endpoint is meant to be public")
        else:
            score += 3
            notes.append(f"account B received data belonging to A: {', '.join(leaked[:3])}")

    if 200 <= account_b.status < 300:
        echoed = sorted(sid for sid in account_a.self_ids - account_b.self_ids
                        if re.search(rf"(?<![\w-]){re.escape(sid)}(?![\w-])", account_b.body))
        if echoed:
            score += 2
            notes.append(f"account B's response contains identifier(s) of A: {', '.join(echoed[:3])}")

    if account_a.status == 200 and account_b.status == 200 and group.match == "object":
        score += 1

    if account_a.method in METHOD_PRIORITY:
        score += 1
        notes.append("state-changing method")

    if (group.match == "object" and not account_a.self_ids and not account_b.self_ids
            and account_a.raw_request == account_b.raw_request):
        # No /me-style endpoint was harvested and --id-a/--id-b were not given,
        # so there is no per-account identifier to tell "B reached A's object"
        # apart from "B replayed the exact same test payload A did" - e.g. a
        # tester filling the same placeholder name/DOB into both accounts'
        # forms, or an enrollment-flow token that is not account-bound at all.
        # That is expected overlap, not evidence of cross-account access.
        score -= 2
        notes.append("no self-identifiers for either account (no /me endpoint, no "
                      "--id-a/--id-b) - the request bodies are byte-identical, which is "
                      "equally consistent with a reused test payload as with a real IDOR; "
                      "supply --id-a/--id-b to distinguish them")

    group.signal = score
    group.notes = notes


def derived_confidence(group: Group) -> float:
    """Calibrate from evidence, not from the model's self-report."""
    value = 0.30
    if any(note.startswith("account B requested") for note in group.notes):
        value += 0.30
    if any(note.startswith("account B received") for note in group.notes):
        value += 0.20
    if any(note.startswith("duplicated parameter") for note in group.notes):
        value += 0.25
    if group.match == "route":
        value -= 0.10
    if group.exchanges[0].method in METHOD_PRIORITY:
        value += 0.15
    if any(note == "account B returned no body" for note in group.notes):
        value -= 0.15
    if any(note == "account B was denied" for note in group.notes):
        value -= 0.10
    if any(note.startswith("no self-identifiers") for note in group.notes):
        value -= 0.20
    if any(note.startswith("the only client-controlled-looking field is a bracketed")
           for note in group.notes):
        value -= 0.15
    return round(max(0.05, min(0.95, value)), 2)


def bodies_identical(group: Group) -> bool:
    if not group.paired:
        return False
    first, second = group.exchanges
    return first.body.strip() == second.body.strip() and bool(first.body.strip())


def prioritise(groups: list[Group]) -> list[Group]:
    """Most promising first: signals, then real pairs, then writes."""
    return sorted(
        groups,
        key=lambda g: -(g.signal * 10
                        + (5 if g.match == "object" else 0)
                        + METHOD_PRIORITY.get(g.exchanges[0].method, 0)),
    )


# --------------------------------------------------------------------------- #
# Model interaction
# --------------------------------------------------------------------------- #

def preflight(base_url: str, model: str) -> None:
    """Fail before the loop if the runtime or model is missing."""
    if PROVIDER == "openai":
        if not API_KEY:
            print(f"[FATAL] --provider openai but ${API_KEY_ENV} is empty. "
                  f"Export the key first, e.g.  export {API_KEY_ENV}=sk-...", file=sys.stderr)
            raise SystemExit(2)
        print(f"[*] Backend: OpenAI-compatible API at {API_BASE} (model {model})")
        return

    try:
        response = requests.get(f"{base_url}/api/tags", timeout=10)
        response.raise_for_status()
    except Exception as exc:
        print(f"[FATAL] Ollama unreachable at {base_url}: {exc}", file=sys.stderr)
        raise SystemExit(2)

    names = {m.get("name") for m in response.json().get("models", [])}
    if model not in names and f"{model}:latest" not in names:
        print(f"[FATAL] Model '{model}' not registered. Run: ollama create {model} -f Modelfile",
              file=sys.stderr)
        raise SystemExit(2)


def build_prompt(group: Group, lang: str) -> str:
    """Assemble a grounded prompt from one exchange or an A/B pair."""
    blocks = []
    for exchange in group.exchanges:
        blocks.append(
            f"=== ACCOUNT {exchange.side} - ACTUAL HTTP REQUEST ===\n{exchange.raw_request}\n\n"
            f"=== ACCOUNT {exchange.side} - ACTUAL HTTP RESPONSE ===\n{exchange.raw_response}"
        )

    signals = "\n".join(f"- {note}" for note in group.notes) or "- single exchange, nothing to compare"

    instruction = INSTRUCTION
    if lang == "pl":
        instruction += " Write the report in Polish, keep the RISK tag in English."

    return (
        f"### Instruction:\n{instruction}\n\n{OUTPUT_CONTRACT}\n\n"
        f"### SIGNALS (measured):\n{signals}\n\n"
        f"### Input:\n" + "\n\n".join(blocks) + "\n\n### Response:\n"
    )


def call_model_ollama(base_url: str, model: str, prompt: str) -> str:
    """POST to Ollama with one retry on transient transport errors."""
    payload: dict[str, Any] = {
        "model": model,
        "prompt": prompt,
        "stream": False,
        "keep_alive": KEEP_ALIVE,
        "options": {"temperature": 0.1, "num_ctx": NUM_CTX, "num_predict": NUM_PREDICT},
    }

    last_error = ""
    for attempt in range(2):
        try:
            response = requests.post(f"{base_url}/api/generate", json=payload, timeout=180)
            response.raise_for_status()
            return (response.json().get("response") or "").strip()
        except Exception as exc:
            last_error = str(exc)
            if attempt == 0:
                time.sleep(RETRY_DELAY)
    raise RuntimeError(last_error)


def call_model_api(base_url: str, api_key: str, model: str, system: str, prompt: str) -> str:
    """POST to an OpenAI-compatible /chat/completions endpoint (OpenAI,
    OpenRouter, a local OpenAI-compatible server, ...). The baked Modelfile
    system prompt is sent as the system message instead; one retry on transient
    errors. The key is read from the environment, never logged."""
    url = base_url.rstrip("/") + "/chat/completions"
    payload: dict[str, Any] = {
        "model": model,
        "temperature": 0.1,
        "max_tokens": NUM_PREDICT,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": prompt},
        ],
    }
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    last_error = ""
    for attempt in range(2):
        try:
            response = requests.post(url, json=payload, headers=headers, timeout=180)
            response.raise_for_status()
            data = response.json()
            return (data["choices"][0]["message"]["content"] or "").strip()
        except Exception as exc:
            last_error = str(exc)
            if attempt == 0:
                time.sleep(RETRY_DELAY)
    raise RuntimeError(last_error)


def call_model(base_url: str, model: str, prompt: str) -> str:
    """Dispatch to the configured backend (module-level PROVIDER)."""
    if PROVIDER == "openai":
        return call_model_api(API_BASE or base_url, API_KEY, model, SYSTEM_PROMPT, prompt)
    return call_model_ollama(base_url, model, prompt)


PROOF_PREFIXES = ("account B requested", "account B received",
                  "account B's response contains", "duplicated parameter")


def cap_unproven_high(risk: str, group: Group) -> tuple[str, str | None]:
    """A 7B model calls HIGH on a lone exchange with no cross-account evidence.
    The Modelfile tells it not to; it does not reliably obey. Enforce it here,
    deterministically, instead of trusting the model's self-restraint."""
    if risk != "HIGH":
        return risk, None
    if any(note.startswith(PROOF_PREFIXES) for note in group.notes):
        return risk, None
    return "MEDIUM", ("downgraded from HIGH: no signal shows another account's data or "
                      "identifier was reached - this may be the account's own object")


def shared_ids(id_a: Iterable[str], id_b: Iterable[str]) -> list[str]:
    """Identifiers supplied for both accounts - they cancel out as cross-account proof."""
    return sorted(set(id_a) & set(id_b))


REPORTABLE_MIN_CONFIDENCE = 0.5
# Notes that mark a finding as not-yet-reportable (known false-positive shapes).
FP_NOTE_PREFIXES = (
    "no self-identifiers",
    "the only client-controlled-looking field",
    "account B was denied",
    "pairing by shape only",
    "account B returned no body",
    "downgraded from HIGH",
    "shared/public resource",
)


def reportability(analysis: Analysis) -> tuple[bool, list[tuple[str, bool]]]:
    """A deterministic gate before a finding is worth a human's time to submit -
    the same idea as Pentest Agent Suite's "7-Question Gate". Returns (ok, checks).
    It never auto-submits anything; it only separates "worth replaying by hand"
    from "triage noise"."""
    group = analysis.group
    proven = any(note.startswith(PROOF_PREFIXES) for note in group.notes)
    text = analysis.text or ""
    checks = [
        ("cross-account proof or HPP present", proven),
        ("real object pairing (or HPP)", group.match == "object" or proven),
        ("no known false-positive marker",
         not any(note.startswith(FP_NOTE_PREFIXES) for note in group.notes)),
        ("risk is HIGH or MEDIUM", analysis.risk in ("HIGH", "MEDIUM")),
        (f"confidence >= {REPORTABLE_MIN_CONFIDENCE}",
         (analysis.confidence or 0.0) >= REPORTABLE_MIN_CONFIDENCE),
        ("IMPACT present", "IMPACT:" in text),
        ("POC present", "POC:" in text),
    ]
    return all(ok for _, ok in checks), checks


def parse_verdict(text: str) -> tuple[str, float | None]:
    """Read the forced RISK:/CONFIDENCE: lines from the head of the answer."""
    head = "\n".join(text.splitlines()[:6])

    risk_match = RISK_RE.search(head)
    risk = risk_match.group(1) if risk_match else "UNKNOWN"

    confidence = None
    conf_match = CONFIDENCE_RE.search(head)
    if conf_match:
        try:
            confidence = max(0.0, min(1.0, float(conf_match.group(1))))
        except ValueError:
            confidence = None
    return risk, confidence


_CACHE: dict[str, str] = {}
_CACHE_LOCK = threading.Lock()


def analyze(group: Group, base_url: str, model: str, lang: str, cap: bool = True) -> Analysis:
    """Analyze one group; never raises, failures are captured on the result."""
    analysis = Analysis(group=group)
    if not group.notes:
        compute_signals(group)
    prompt = build_prompt(group, lang)
    analysis.signals_shown = list(group.notes)
    digest = hashlib.sha256(prompt.encode()).hexdigest()

    with _CACHE_LOCK:
        cached = _CACHE.get(digest)
    if cached is not None:
        analysis.text = cached
    else:
        try:
            analysis.text = call_model(base_url, model, prompt)
        except Exception as exc:
            analysis.error = str(exc)
            return analysis
        with _CACHE_LOCK:
            _CACHE[digest] = analysis.text

    if not analysis.text:
        analysis.error = "empty model response"
        return analysis

    analysis.risk, analysis.model_confidence = parse_verdict(analysis.text)
    if cap:
        analysis.risk, analysis.cap_reason = cap_unproven_high(analysis.risk, group)
    if analysis.cap_reason:
        group.notes.append(analysis.cap_reason)
        analysis.text = re.sub(r"^RISK:\s*HIGH", "RISK: MEDIUM", analysis.text, count=1, flags=re.M)
    analysis.confidence = derived_confidence(group)
    return analysis


# --------------------------------------------------------------------------- #
# Reporting
# --------------------------------------------------------------------------- #

def select_kept(analyses: list[Analysis], floor: int) -> list[Analysis]:
    """Everything reported: failures and unparsed verdicts always survive."""
    return [a for a in analyses
            if a.failed or a.risk == "UNKNOWN" or RISK_RANK.get(a.risk, 1) >= floor]


def format_exchanges(group: Group) -> str:
    parts = []
    for exchange in group.exchanges:
        parts.append(
            f"[ACCOUNT {exchange.side} REQUEST]\n{exchange.raw_request}\n\n"
            f"[ACCOUNT {exchange.side} RESPONSE]\n{exchange.raw_response}"
        )
    return "\n\n".join(parts)


def redact(text: str) -> str:
    """Programs require personal data to be redacted in report bodies."""
    text = EMAIL_RE.sub(lambda m: f"{m[0][0]}***@{m[0].split('@', 1)[1]}", text)
    return DIGITS_11.sub(lambda m: "<PESEL>" if is_pesel(m[0]) else m[0], text)


def write_markdown(path: Path, analyses: list[Analysis], args: argparse.Namespace) -> None:
    findings = [a for a in select_kept(analyses, RISK_RANK[args.min_severity]) if not a.failed]
    findings.sort(key=lambda a: (RISK_RANK.get(a.risk, 1), a.group.signal, a.confidence or 0.0),
                  reverse=True)
    failures = [a for a in analyses if a.failed]
    paired = sum(1 for a in analyses if a.group.paired)
    strong = sum(1 for a in analyses if a.group.match == "object")

    lines = [
        "# IDOR Triage Report",
        "",
        f"- Input HAR: `{args.har}`",
        f"- Compare HAR: `{args.compare}`" if args.compare else "- Compare HAR: none (single-account mode)",
        f"- Model: `{args.model}`",
        f"- Endpoints analyzed: {len(analyses)}",
        f"- Endpoints with two accounts: {paired} (same object: {strong})",
        f"- Findings (HIGH/MEDIUM): {len([a for a in findings if a.risk in ('HIGH', 'MEDIUM')])}",
        f"- Unparsed verdicts: {len([a for a in analyses if a.risk == 'UNKNOWN' and not a.failed])}",
        f"- Capped from HIGH: {len([a for a in analyses if a.cap_reason])}",
        f"- Failed analyses: {len(failures)}",
        "",
        "> Passive triage only. Reproduce by hand between your own two accounts before reporting.",
        "> If you saw another person's data: stop, do not keep it, tell the program.",
        "",
        "---",
        "",
    ]

    if not findings:
        lines += ["No candidates above LOW.", "", "---", ""]

    for index, analysis in enumerate(findings, 1):
        confidence = f"{analysis.confidence:.2f}" if analysis.confidence is not None else "n/a"
        lines += [
            f"## {index}. `{analysis.endpoint}`",
            "",
            f"**Risk:** {analysis.risk} | **Confidence:** {confidence} | "
            f"**Pairing:** {analysis.group.match} | **Signal:** {analysis.group.signal} | "
            f"**Accounts compared:** {len(analysis.group.exchanges)}",
            "",
        ]
        if analysis.cap_reason:
            lines += [f"> {analysis.cap_reason}", ""]
        lines += [
            "### Model analysis",
            "",
            redact(analysis.text),
            "",
            "### Sanitized evidence",
            "",
            "```http",
            redact(format_exchanges(analysis.group)),
            "```",
            "",
            "---",
            "",
        ]

    if failures:
        lines += ["## Failed analyses", ""]
        for analysis in failures:
            lines.append(f"- `{analysis.endpoint}` - {analysis.error}")
        lines.append("")

    path.write_text("\n".join(lines), encoding="utf-8")


def write_json(path: Path, analyses: list[Analysis]) -> None:
    payload = [
        {
            "endpoint": a.endpoint,
            "risk": a.risk,
            "confidence": a.confidence,
            "model_confidence": a.model_confidence,
            "cap_reason": a.cap_reason,
            "pairing": a.group.match,
            "signal": a.group.signal,
            "signals": a.group.notes,
            "signals_shown": a.signals_shown,
            "error": a.error,
            "analysis": a.text,
            "accounts": [e.side for e in a.group.exchanges],
        }
        for a in analyses
    ]
    path.write_text(redact(json.dumps(payload, indent=2, ensure_ascii=False)), encoding="utf-8")


def _endpoint_method_url(endpoint: str) -> tuple[str, str]:
    """('GET', 'https://host/path') from an Analysis.endpoint string."""
    method, _, rest = endpoint.partition(" ")
    return method.upper(), rest.split(" [", 1)[0]


def write_drafts(directory: Path, analyses: list[Analysis], args: argparse.Namespace) -> int:
    """One markdown draft per finding that passes the reportability gate - one
    vulnerability per file, as programs require. Never submits: the banner and
    the manual-confirmation checklist stay in every file."""
    directory.mkdir(parents=True, exist_ok=True)
    written = 0
    for index, analysis in enumerate(analyses, 1):
        if analysis.failed:
            continue
        ok, checks = reportability(analysis)
        if not ok:
            continue
        written += 1
        slug = re.sub(r"[^a-z0-9]+", "-", analysis.endpoint.lower()).strip("-")[:48]
        lines = [
            f"# Candidate {written}: {analysis.risk} - `{analysis.endpoint}`",
            "",
            "> DRAFT. This tool is passive triage. Reproduce by hand between your "
            "own two accounts, confirm the impact, then submit through the program "
            "manually. This file is never submitted for you.",
            "",
            f"- Risk: {analysis.risk} | Confidence: {analysis.confidence}",
            f"- Pairing: {analysis.group.match} | Signal: {analysis.group.signal}",
            "",
            "## Reportability gate",
            "",
        ]
        lines += [f"- [{'x' if passed else ' '}] {name}" for name, passed in checks]
        if analysis.confirmation:
            conf = analysis.confirmation
            lines += ["", "## Active confirmation (--confirm)", ""]
            if conf.get("stopped"):
                lines.append(f"- STOPPED: {conf['stopped']}")
            else:
                lines.append(f"- B -> A's object: HTTP {conf.get('status')}, "
                             f"{conf.get('bytes')} bytes, own-data overlap: "
                             f"{', '.join(conf.get('own_overlap') or []) or 'none'}")
        lines += [
            "", "## Model analysis", "", redact(analysis.text),
            "", "## Sanitized evidence", "", "```http",
            redact(format_exchanges(analysis.group)), "```", "",
        ]
        (directory / f"FIND-{written:02d}-{slug or 'finding'}.md").write_text(
            "\n".join(lines), encoding="utf-8")
    print(f"[+] Drafts: {written} reportable candidate(s) written to {directory}/ "
          "(review and submit manually).")
    return written


def run_confirmation(analyses: list[Analysis], args: argparse.Namespace) -> None:
    """Opt-in active step: one minimal GET as account B against each reportable
    candidate, rate-limited, GET only, stop on third-party PII. Confirms the
    access without dumping data; never writes and never submits."""
    import active  # lazy: keeps the passive import graph clean and dependency-free
    from ratelimit import RateLimiter

    try:
        headers = active.parse_header_args(args.confirm_header)
    except ValueError as exc:
        print(f"[FATAL] {exc}", file=sys.stderr)
        return
    if not headers:
        print("[!] --confirm needs account B's session via --confirm-header "
              "'Authorization: Bearer ...' (or 'Cookie: ...'). Skipping confirmation.",
              file=sys.stderr)
        return

    own_ids = set(args.id_a) | set(args.id_b)
    limiter = RateLimiter(args.rate)
    candidates = [a for a in analyses if not a.failed and reportability(a)[0]]
    print(f"[*] --confirm: {len(candidates)} candidate(s), GET only, <= {args.rate} req/s, "
          "stop on third-party data.")

    for analysis in candidates:
        method, url = _endpoint_method_url(analysis.endpoint)
        if method != "GET":
            analysis.confirmation = {"stopped": f"not confirmed: {method} is not a safe GET"}
            print(f"    [skip] {url[:70]} ({method}, not GET-safe)")
            continue
        try:
            result = active.confirm_candidate(url, headers, limiter, own_ids)
        except active.ForeignDataStop as stop:
            analysis.confirmation = {"stopped": str(stop)}
            print(f"    [STOP] {stop}")
            print("[!] Third-party data reached. Stopping confirmation now, per program rules.")
            break
        except Exception as exc:  # noqa: BLE001 - a transport error must not crash the run
            analysis.confirmation = {"stopped": f"request failed: {exc}"}
            print(f"    [err]  {url[:70]} -> {exc}")
            continue
        analysis.confirmation = result
        print(f"    [ok]   {url[:70]} -> HTTP {result['status']}, "
              f"own-overlap: {', '.join(result['own_overlap']) or 'none'}")


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Passive IDOR / broken-access-control triage over HAR exports.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  # basic two-account triage\n"
            "  python scanner.py --har a.har --compare b.har --scope example.com "
            "--id-a 1001 --id-b 1002 --out report.md\n\n"
            "  # stronger model via an API, one report file per finding\n"
            "  export IDOR_HUNTER_API_KEY=sk-or-...\n"
            "  python scanner.py --har a.har --compare b.har --scope example.com "
            "--provider openai \\\n"
            "      --api-base https://openrouter.ai/api/v1 --model anthropic/claude-sonnet-4 "
            "--draft drafts/\n\n"
            "  # active confirmation (only where automation is allowed), capped at 5 req/s\n"
            "  python scanner.py --har a.har --compare b.har --scope example.com "
            "--id-a 1001 --id-b 1002 \\\n"
            "      --confirm --rate 5 --confirm-header \"Authorization: Bearer <account-B-token>\"\n\n"
            "New here? See QUICKSTART.md."))
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--har", required=True, type=Path, help="Primary HAR file (account A)")
    parser.add_argument("--compare", type=Path, help="Second HAR from another account (B)")
    parser.add_argument("--out", default=Path("report.md"), type=Path, help="Markdown report path")
    parser.add_argument("--json", type=Path, help="Optional JSON output path")
    parser.add_argument("--lang", choices=["en", "pl"], default="en", help="Report language")
    parser.add_argument("--min-severity", choices=["LOW", "MEDIUM", "HIGH"], default="MEDIUM",
                        help="Lowest severity written to the report")
    parser.add_argument("--model", default=DEFAULT_MODEL,
                        help="Model name: the Ollama model, or the API model id "
                             "for --provider openai (e.g. anthropic/claude-sonnet-4, gpt-4o)")
    parser.add_argument("--ollama-url", default=DEFAULT_OLLAMA_URL, help="Ollama base URL")
    parser.add_argument("--provider", choices=["ollama", "openai"], default="ollama",
                        help="LLM backend: local Ollama (default; private, free, offline) "
                             "or an OpenAI-compatible API (stronger verdicts, per-token cost, "
                             "sanitized evidence leaves your machine)")
    parser.add_argument("--api-base", default="https://api.openai.com/v1", metavar="URL",
                        help="Base URL for --provider openai: OpenAI, OpenRouter "
                             "(https://openrouter.ai/api/v1), or a local OpenAI-compatible server")
    parser.add_argument("--api-key-env", default="IDOR_HUNTER_API_KEY", metavar="NAME",
                        help="Env var holding the API key for --provider openai "
                             "(read from the environment, never passed on the command line)")
    parser.add_argument("--workers", type=int, default=DEFAULT_WORKERS, help="Parallel analyses")
    parser.add_argument("--max-endpoints", type=int, default=500, help="Hard cap on analyzed endpoints")
    parser.add_argument("--extra-header", action="append", default=[], metavar="NAME",
                        help="Additional header to forward (repeatable)")
    parser.add_argument("--scope", action="append", default=[], metavar="DOMAIN",
                        help="Analyze only this domain and its subdomains (repeatable)")
    parser.add_argument("--id-a", action="append", default=[], help="Own account A identifier")
    parser.add_argument("--id-b", action="append", default=[], help="Own account B identifier")
    parser.add_argument("--only-different", action="store_true",
                        help="Skip pairs whose response bodies are identical")
    parser.add_argument("--no-cap", action="store_true",
                        help="Do not downgrade an unproven HIGH to MEDIUM")
    parser.add_argument("--no-denylist", action="store_true",
                        help="Do not drop known third-party analytics/ad/marketing hosts "
                             "(see DEFAULT_DENYLIST); an explicit --scope entry for such a "
                             "host already overrides the denylist without this flag")
    parser.add_argument("--no-noise-filter", action="store_true",
                        help="Do not drop known first-party telemetry paths "
                             "(see DEFAULT_NOISE_PATHS), e.g. client-event logging "
                             "endpoints that consume --max-endpoints budget without "
                             "being authorization-relevant")
    # --- Auto-scope from the HackerOne API (read-only metadata) ------------- #
    parser.add_argument("--h1-program", metavar="HANDLE",
                        help="Fill --scope from this HackerOne program's eligible "
                             "structured scope (read-only API call). Combined with "
                             "any manual --scope.")
    parser.add_argument("--h1-user", help="HackerOne API username (for --h1-program)")
    parser.add_argument("--h1-token-env", default="HACKERONE_API_TOKEN", metavar="NAME",
                        help="Env var holding the HackerOne API token (default "
                             "HACKERONE_API_TOKEN); read from the environment, never the CLI")
    # --- Reporting gate / drafts (never auto-submits) ---------------------- #
    parser.add_argument("--draft", type=Path, metavar="DIR",
                        help="Write one markdown draft per finding that passes the "
                             "reportability gate into DIR (one vulnerability per file). "
                             "You still review and submit by hand.")
    # --- Optional active confirmation (opt-in, rate-limited, GET only) ----- #
    parser.add_argument("--confirm", action="store_true",
                        help="After triage, send ONE minimal GET as account B against "
                             "each reportable candidate's URL to confirm the access. "
                             "ACTIVE: respects --rate, stops on third-party PII, never "
                             "writes/deletes, never dumps. Only on programs that allow "
                             "automated testing, and with your own two accounts.")
    parser.add_argument("--confirm-header", action="append", default=[], metavar="'Name: value'",
                        help="Header sent with --confirm requests, e.g. account B's "
                             "'Authorization: Bearer ...' or 'Cookie: ...' (repeatable)")
    parser.add_argument("--rate", type=float, default=3.0, metavar="RPS",
                        help="Max requests/second for --confirm (set to the program's "
                             "cap, e.g. 5 for Hack CERT Polska). Default 3.")
    args = parser.parse_args(argv)
    if args.rate <= 0:
        parser.error("--rate must be > 0")

    if args.compare and not args.compare.is_file():
        parser.error(f"--compare file not found: {args.compare}")
    if not args.har.is_file():
        parser.error(f"--har file not found: {args.har}")
    args.workers = max(1, min(args.workers, 16))
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    global PROVIDER, API_BASE, API_KEY, API_KEY_ENV
    PROVIDER = args.provider
    API_BASE = args.api_base
    API_KEY_ENV = args.api_key_env
    API_KEY = os.environ.get(args.api_key_env, "") if args.provider == "openai" else ""
    EXTRA_HEADERS.clear()
    EXTRA_HEADERS.update(name.lower() for name in args.extra_header)
    SCOPE.clear()
    SCOPE.update(domain.lower().lstrip("*.") for domain in args.scope)
    if args.h1_program:
        import h1_scope
        token = os.environ.get(args.h1_token_env, "")
        if not args.h1_user or not token:
            print(f"[FATAL] --h1-program needs --h1-user and ${args.h1_token_env}",
                  file=sys.stderr)
            return 1
        try:
            assets = h1_scope.fetch_scope(args.h1_program, args.h1_user, token)
        except Exception as exc:  # noqa: BLE001
            print(f"[FATAL] HackerOne scope fetch failed: {exc}", file=sys.stderr)
            return 1
        added = set()
        for asset in assets:
            host = asset if "://" in asset else "http://" + asset.lstrip("*.")
            host = (urlsplit(host).hostname or "").lower()
            if host:
                added.add(host)
        SCOPE.update(added)
        print(f"[*] HackerOne '{args.h1_program}': added {len(added)} in-scope host(s).")
    if not SCOPE:
        print("[!] No --scope given: third-party hosts from the HAR are analyzed too, apart "
              "from those in DEFAULT_DENYLIST (use --scope to restrict further, or "
              "--no-denylist to analyze absolutely everything).")
    DENYLIST.clear()
    DENYLIST_HITS.clear()
    if not args.no_denylist:
        DENYLIST.update(DEFAULT_DENYLIST)
    NOISE_PATHS.clear()
    NOISE_HITS.clear()
    if not args.no_noise_filter:
        NOISE_PATHS.update(DEFAULT_NOISE_PATHS)
    shared = shared_ids(args.id_a, args.id_b)
    if shared:
        print(f"[!] --id-a and --id-b share identifier(s) {shared}: the cross-account "
              "signal subtracts common ids, so these will never count as proof of "
              "foreign access.")
    base_url = args.ollama_url.rstrip("/")

    print(f"[*] Preflight: {base_url} / {args.model}")
    preflight(base_url, args.model)

    print(f"[*] Parsing {args.har}")
    primary = parse_har(args.har, side="A")
    harvest_self_ids(primary)
    for exchange in primary:
        exchange.self_ids |= frozenset(args.id_a)

    if args.compare:
        print(f"[*] Parsing {args.compare} as account B")
        secondary = parse_har(args.compare, side="B")
        harvest_self_ids(secondary)
        for exchange in secondary:
            exchange.self_ids |= frozenset(args.id_b)
        groups = pair_exchanges(primary, secondary)
    else:
        groups = [Group([exchange], "single") for exchange in primary]

    if not groups:
        if DENYLIST_HITS:
            print("[!] No analyzable endpoints after filtering - every request matched "
                  "DENYLIST. Use --scope to include a specific host, or --no-denylist.")
        else:
            print("[!] No analyzable endpoints after filtering.")
        return 0

    if DENYLIST_HITS:
        top = sorted(DENYLIST_HITS.items(), key=lambda item: -item[1])[:8]
        summary = ", ".join(f"{host} x{count}" for host, count in top)
        print(f"[*] Denylist dropped {sum(DENYLIST_HITS.values())} request(s) to known "
              f"third-party hosts (top: {summary}). Use --scope to pull one back in, or "
              "--no-denylist to disable this filter.")

    if NOISE_HITS:
        top = sorted(NOISE_HITS.items(), key=lambda item: -item[1])[:8]
        summary = ", ".join(f"{path} x{count}" for path, count in top)
        print(f"[*] Noise filter dropped {sum(NOISE_HITS.values())} first-party telemetry "
              f"request(s) (top: {summary}). Use --no-noise-filter to disable this.")

    if args.only_different:
        before = len(groups)
        groups = [g for g in groups if not bodies_identical(g)]
        print(f"[*] --only-different dropped {before - len(groups)} identical pair(s).")

    for group in groups:
        compute_signals(group)
    groups = prioritise(groups)
    if len(groups) > args.max_endpoints:
        print(f"[!] Capping at {args.max_endpoints} of {len(groups)} endpoint group(s), best first.")
        groups = groups[: args.max_endpoints]

    strong = sum(1 for g in groups if g.match == "object")
    print(f"[+] Analyzing {len(groups)} group(s) with {args.workers} worker(s); "
          f"{strong} pair(s) target the same object.")

    analyses: list[Analysis] = []
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = [pool.submit(analyze, group, base_url, args.model, args.lang, not args.no_cap)
                   for group in groups]
        for index, future in enumerate(futures, 1):
            analysis = future.result()
            analyses.append(analysis)
            label = "[ERR] " + (analysis.error or "") if analysis.failed else analysis.risk
            print(f"[{index}/{len(futures)}] {analysis.endpoint[:70]} -> {label}")

    if args.confirm:
        run_confirmation(analyses, args)

    write_markdown(args.out, analyses, args)
    if args.json:
        write_json(args.json, analyses)
    if args.draft:
        write_drafts(args.draft, analyses, args)

    high_medium = sum(1 for a in analyses if a.risk in ("HIGH", "MEDIUM"))
    reportable = sum(1 for a in analyses if not a.failed and reportability(a)[0])
    failed = sum(1 for a in analyses if a.failed)
    print(f"\n[+] Done. Findings HIGH/MEDIUM: {high_medium}. Reportable (gate): {reportable}. "
          f"Failed: {failed}. Report: {args.out}")

    if analyses and failed == len(analyses):
        print("[FATAL] Every analysis failed - the report is empty of verdicts.")
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
