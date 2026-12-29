#!/usr/bin/env python3
"""Generate a labeled IDOR triage dataset that mirrors the scanner prompt.

Differences from the first version:
  * Paired families: the same object is requested by account A and account B.
    That comparison is the scanner's core behaviour and the model has to learn it.
  * Every sample carries an ACTUAL server response, not just a request, so the
    model learns to reason from evidence instead of pattern-matching the URL.
  * Every sample has a `label` and a `family`, and the label is asserted against
    the risk written into the answer, so a copy-paste cannot desync them.
  * Families - not rows - are split into train/val, stratified by risk class and
    with a floor per class, so templates never leak across the boundary and val
    keeps every class.
  * Answers follow the scanner contract (RISK/CONFIDENCE/PARAMETER/MECHANISM/
    IMPACT/POC) and the prompt carries that contract too.
  * Family names encode shape and label: `pair_*` for A/B pairs, `single_*` for
    one-exchange families, `low_*`/`medium_*`/`hpp` by risk. No name lies.
  * The SIGNALS block mirrors scanner.compute_signals note for note, including
    the duplicated-parameter wording the cap recognises as proof.
  * Hard negatives are first-class: signed URLs, /me, public reads, static
    assets, pagination params, empty bodies, 403s, slugs, and a correctly scoped
    pair where both accounts get their own object.

Usage:
  python generate_dataset.py --out-dir dataset --iterations 40 --split 0.2
  python generate_dataset.py --format sharegpt
"""

from __future__ import annotations

import argparse
import base64
import json
import random
import re
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

HOSTS = ("api.example.com", "app.example.com", "internal.example.org", "example.net")

STATUS_TEXT = {200: "OK", 201: "Created", 204: "No Content", 302: "Found",
               304: "Not Modified", 400: "Bad Request", 401: "Unauthorized",
               403: "Forbidden", 404: "Not Found", 500: "Internal Server Error"}

INSTRUCTION = (
    "You are a bug bounty hunter specialised in access control and IDOR. "
    "Analyze the ACTUAL HTTP exchange(s) below. Reason only from the evidence given - "
    "do not invent responses, headers or server behaviour. "
    "If two exchanges are shown they come from two different authenticated accounts "
    "(A and B) and target the SAME OBJECT; compare which object identifier reaches the server "
    "and whether the server re-checks ownership. A deterministic signal block is provided - "
    "treat it as measured fact, not as a verdict."
)

CONTRACT = (
    "Answer in this exact shape, nothing before the first line:\n"
    "RISK: HIGH|MEDIUM|LOW\n"
    "CONFIDENCE: <0.0-1.0>\n"
    "PARAMETER: <identifier that is client-controlled, or NONE>\n"
    "MECHANISM: <why authorization can fail here, 1-3 sentences>\n"
    "IMPACT: <what exactly leaks or changes for the victim>\n"
    "POC: <numbered manual verification steps using account B against account A's object>"
)

HPP_NOTE = ("duplicated parameter '{}' carries 2 distinct values - the backend picks one, "
            "the client picks which")

Sample = tuple[str, str, str, str]  # request, response, signals, answer


@dataclass
class Ids:
    """Randomized identifiers, regenerated for every sample."""

    rng: random.Random

    def num(self) -> int:
        return self.rng.randint(1000, 99999)

    def big(self) -> int:
        return self.rng.randint(100000, 999999)

    def uuid(self) -> str:
        return str(uuid.UUID(int=self.rng.getrandbits(128)))

    def slug(self) -> str:
        return self.rng.choice(["annual-report", "q3-invoices", "draft-prd", "board-minutes"])

    def relay(self, kind: str) -> str:
        return base64.b64encode(f"{kind}:{self.num()}".encode()).decode()

    def tenant(self) -> str:
        return f"tenant_{self.num()}"


@dataclass
class Family:
    """One scenario template."""

    name: str
    label: str
    build: Callable[[Ids], Sample]


def exchange(method: str, path: str, host: str, headers: dict[str, str] | None = None,
             body: str | None = None, side: str = "A") -> str:
    lines = [f"{method} {path} HTTP/1.1", f"Host: {host}"]
    for name, value in (headers or {}).items():
        lines.append(f"{name}: {value}")
    request = "\n".join(lines) + (f"\n\n{body}" if body else "")
    return f"=== ACCOUNT {side} - ACTUAL HTTP REQUEST ===\n{request}"


def response(status: int, content_type: str, body: str, side: str = "A",
             location: str | None = None) -> str:
    head = f"HTTP/1.1 {status} {STATUS_TEXT.get(status, 'Unknown')}\nContent-Type: {content_type}"
    if location:
        head += f"\nLocation: {location}"
    return f"=== ACCOUNT {side} - ACTUAL HTTP RESPONSE ===\n{head}\n\n{body}"


def signals(*notes: str) -> str:
    if not notes:
        return "### SIGNALS (measured):\n- single exchange, nothing to compare"
    return "### SIGNALS (measured):\n" + "\n".join(f"- {note}" for note in notes)


def answer(risk: str, confidence: float, parameter: str, mechanism: str, impact: str, poc: str) -> str:
    return (
        f"RISK: {risk}\nCONFIDENCE: {confidence:.2f}\nPARAMETER: {parameter}\n"
        f"MECHANISM: {mechanism}\nIMPACT: {impact}\nPOC: {poc}"
    )


# --------------------------------------------------------------------------- #
# HIGH - paired (the real signal)
# --------------------------------------------------------------------------- #

def pair_read(ids: Ids) -> Sample:
    host, user = ids.rng.choice(HOSTS), ids.num()
    email = "victim@example.com"
    body = json.dumps({"id": user, "email": email, "balance": "88.00"})
    path = f"/api/v1/users/{user}"
    return (
        exchange("GET", path, host, {"Authorization": "<SESSION_A>"}),
        response(200, "application/json", body)
        + "\n\n"
        + exchange("GET", path, host, {"Authorization": "<SESSION_B>"}, side="B")
        + "\n\n"
        + response(200, "application/json", body, side="B"),
        signals("match=object", "status A=200 B=200",
                f"account B requested identifier(s) owned by A: {user}",
                f"account B received data belonging to A: {email}"),
        answer("HIGH", 0.9, "numeric user id in the path",
               "Account B requested an object owned by account A and the server answered with the "
               "same body, including A's email and balance. The session identity did not narrow the "
               "result, so the path id is the only selector.",
               "A's email address, balance and profile fields are readable by any authenticated user.",
               "1) Log in as account B. 2) Request the same path. 3) Compare with the response A got "
               "- identical private data means no ownership check."),
    )


def pair_write(ids: Ids) -> Sample:
    host, org, member = ids.rng.choice(HOSTS), ids.num(), ids.big()
    path = f"/api/v1/orgs/{org}/members/{member}"
    body = json.dumps({"role": "OWNER"})
    headers = {"Content-Type": "application/json"}
    return (
        exchange("PATCH", path, host, {**headers, "Authorization": "<SESSION_A>"}, body),
        response(200, "application/json", json.dumps({"member": member, "role": "OWNER"}))
        + "\n\n"
        + exchange("PATCH", path, host, {**headers, "Authorization": "<SESSION_B>"}, body, side="B")
        + "\n\n"
        + response(200, "application/json", json.dumps({"member": member, "role": "OWNER"}), side="B"),
        signals("match=object", "status A=200 B=200",
                f"account B requested identifier(s) owned by A: {org}, {member}",
                "state-changing method"),
    ) + (
        answer("HIGH", 0.85, "org id and member id in the path",
               "A role mutation succeeded for a member of an organisation account B does not belong "
               "to. Both identifiers come from the path and the response confirms the new role.",
               "Privilege escalation: any authenticated user can promote a member of a foreign "
               "organisation to OWNER.",
               "1) As B, PATCH the same path with role=OWNER. 2) Read the member from an A session. "
               "3) Try a member id outside the org to check whether scoping is enforced at all. "
               "4) Repeat with role=OWNER on your own member id to prove the field is honoured."),
    )


def pair_notfound(ids: Ids) -> Sample:
    host, doc = ids.rng.choice(HOSTS), ids.big()
    return (
        exchange("GET", f"/api/v2/documents/{doc}/download", host, {"Authorization": "<SESSION_A>"}),
        response(200, "application/pdf", "<BINARY 20480 bytes>")
        + "\n\n"
        + exchange("GET", f"/api/v2/documents/{doc}/download", host, {"Authorization": "<SESSION_B>"},
                   side="B")
        + "\n\n"
        + response(404, "application/json", json.dumps({"error": "not found"}), side="B"),
        signals("match=object", "status A=200 B=404",
                f"account B requested identifier(s) owned by A: {doc}"),
    ) + (
        answer("MEDIUM", 0.55, "document id in the path",
               "Account B got 404 on a document that exists for account A. A bare 404 instead of 403 "
               "is a common sign that the lookup is scoped to the caller before authorization runs.",
               "Low on its own - no data leaks, but a 404/403 differential maps which ids exist.",
               "1) Confirm A still gets 200 for the same id. 2) Retry B without the /download suffix. "
               "3) Compare 404 bodies for existing vs random ids to detect an existence oracle. "
               "4) Test whether a shared/public flag makes B succeed."),
    )


def pair_403(ids: Ids) -> Sample:
    host, inv = ids.rng.choice(HOSTS), ids.num()
    return (
        exchange("GET", f"/api/v1/invoices/{inv}", host, {"Authorization": "<SESSION_A>"}),
        response(200, "application/json", json.dumps({"id": inv, "total": "240.00"}))
        + "\n\n"
        + exchange("GET", f"/api/v1/invoices/{inv}", host, {"Authorization": "<SESSION_B>"}, side="B")
        + "\n\n"
        + response(403, "application/json", json.dumps({"error": "forbidden"}), side="B"),
        signals("match=object", "status A=200 B=403",
                f"account B requested identifier(s) owned by A: {inv}",
                "account B was denied"),
    ) + (
        answer("LOW", 0.8, "invoice id in the path",
               "Authorization is enforced correctly for this object: B is rejected on A's invoice. "
               "Nothing to report unless a variant bypasses the check.",
               "None as-is; the endpoint is a good control sample and a base for bypass attempts.",
               "1) Retry as B with .json appended. 2) Try ?id= and header overrides. 3) Check the 403 "
               "body for the invoice total - a leak inside the error is still a finding."),
    )


def pair_public(ids: Ids) -> Sample:
    host, item = ids.rng.choice(HOSTS), ids.num()
    body = json.dumps({"id": item, "name": "Desk lamp", "price": "19.00"})
    path = f"/api/v1/products/{item}"
    return (
        exchange("GET", path, host, {"Authorization": "<SESSION_A>"}),
        response(200, "application/json", body)
        + "\n\n"
        + exchange("GET", path, host, {"Authorization": "<SESSION_B>"}, side="B")
        + "\n\n"
        + response(200, "application/json", body, side="B"),
        signals("match=object", "status A=200 B=200"),
        answer("LOW", 0.8, "product id in the path",
               "Both accounts get the same body because a product listing is public. Nothing in it "
               "is private to account A.",
               "None.",
               "1) Request the same URL without a session and confirm the same public fields."),
    )


def pair_scoped(ids: Ids) -> Sample:
    """Both accounts get their own object: same route, different ids, different bodies."""
    host = ids.rng.choice(HOSTS)
    mine, theirs = ids.num(), ids.big()
    return (
        exchange("GET", f"/api/v1/users/{mine}", host, {"Authorization": "<SESSION_A>"}),
        response(200, "application/json",
                 json.dumps({"id": mine, "email": "me@example.com", "balance": "12.00"}))
        + "\n\n"
        + exchange("GET", f"/api/v1/users/{theirs}", host, {"Authorization": "<SESSION_B>"}, side="B")
        + "\n\n"
        + response(200, "application/json",
                   json.dumps({"id": theirs, "email": "other@example.com", "balance": "31.00"}), side="B"),
        signals("match=route", "status A=200 B=200"),
        answer("LOW", 0.5, "numeric user id in the path",
               "Same route, different ids, and each account got its own record back. The bodies differ, "
               "which is what correct scoping looks like - but both accounts requested their own id, "
               "so nothing here proves B can reach A's.",
               "None on this evidence. Re-capture with B requesting A's id to test the real question.",
               "1) Note A's id. 2) As B, request that exact id. 3) Compare with B's own record - a "
               "switch to A's data is the finding."),
    )


# --------------------------------------------------------------------------- #
# HIGH - single account, in-request proof
# --------------------------------------------------------------------------- #

def hpp(ids: Ids) -> Sample:
    host, own, foreign = ids.rng.choice(HOSTS), ids.num(), ids.big()
    return (
        exchange("GET", f"/api/v2/account/statements?user_id={own}&user_id={foreign}", host,
                 {"Authorization": "<SESSION_A>"}),
        response(200, "application/json",
                 json.dumps({"statements": [{"id": "st_1", "amount": "142.00", "owner": str(foreign)}]})),
        signals("single exchange, nothing to compare",
                HPP_NOTE.format("user_id"),
                f"account A's own identifiers: {own}"),
    ) + (
        answer("HIGH", 0.85, "duplicated user_id query parameter",
               "The response belongs to the second id while the session is account A, so the backend "
               "resolved the trailing occurrence. Middleware likely validated the first occurrence "
               "only, which is the whole HPP split - the proof is inside one request.",
               "Bank statements of an arbitrary user id.",
               "1) Keep account B's id first and append account A's id. 2) Confirm the owner switches. "
               "3) Swap the order and compare. 4) Repeat the same pollution against a write endpoint."),
    )


# --------------------------------------------------------------------------- #
# MEDIUM - single account
# --------------------------------------------------------------------------- #

def single_path_numeric(ids: Ids) -> Sample:
    host, org = ids.rng.choice(HOSTS), ids.num()
    return (
        exchange("DELETE", f"/api/v3/organizations/{org}/api-keys/key_{ids.num()}", host,
                 {"Authorization": "<SESSION_A>"}),
        response(204, "application/json", "<EMPTY BODY>"),
        signals("single exchange, nothing to compare", "state-changing method"),
    ) + (
        answer("MEDIUM", 0.5, "organization id and key id in the path",
               "A state-changing DELETE reads both ids from the path. Only account A's own request is "
               "visible, so whether the server binds the org id to the session is untested.",
               "If unchecked, deletion of another tenant's API key.",
               "1) As A, create a disposable test key. 2) Send DELETE for that key with B's token. "
               "3) As A, check whether the key still exists. Use only keys you created."),
    )


def single_graphql_actor(ids: Ids) -> Sample:
    host, actor = ids.rng.choice(HOSTS), ids.num()
    body = json.dumps({"operationName": "UpdatePrivacySettings",
                       "variables": {"input": {"actor_id": str(actor), "profile_visibility": "PUBLIC"}}})
    return (
        exchange("POST", "/graphql", host,
                 {"Content-Type": "application/json", "Authorization": "<SESSION_A>"}, body),
        response(200, "application/json",
                 json.dumps({"data": {"updatePrivacySettings": {"actor_id": str(actor)}}})),
        signals("single exchange, nothing to compare", "state-changing method"),
    ) + (
        answer("MEDIUM", 0.5, "actor_id inside the GraphQL input object",
               "The mutation accepts actor_id from the client instead of resolving it from the "
               "session, and echoes it back. A visibility write to a foreign actor is plausible.",
               "Forcing another user's profile from private to public.",
               "1) Authenticate as B. 2) Send the mutation with A's actor_id. 3) Confirm the echo. "
               "4) Re-fetch A's profile from a third session to verify the flip."),
    )


def single_graphql_relay(ids: Ids) -> Sample:
    host, node = ids.rng.choice(HOSTS), ids.relay("PrivateOrder")
    body = json.dumps({"operationName": "FetchPrivateNode", "variables": {"node_id": node},
                       "query": "query FetchPrivateNode($node_id: ID!) { node(id: $node_id) { ... on PrivateOrder { invoiceUrl totalAmount } } }"})
    return (
        exchange("POST", "/api/graphql", host,
                 {"Content-Type": "application/json", "Authorization": "<SESSION_A>"}, body),
        response(200, "application/json",
                 json.dumps({"data": {"node": {"invoiceUrl": "https://cdn/inv.pdf", "totalAmount": "240.00"}}})),
        signals("single exchange, nothing to compare"),
    ) + (
        answer("MEDIUM", 0.5, "node_id containing a Base64 Relay global id",
               "Relay node() resolves objects globally and the Base64 payload carries the type and "
               "raw id, so the identifier is fully client-controlled.",
               "Invoice PDF and amount of any order whose global id is known.",
               "1) Decode the Base64. 2) Substitute A's raw id. 3) Re-encode and replay as B. "
               "4) Confirm the invoice URL is served."),
    )


def single_tenant_header(ids: Ids) -> Sample:
    host, tenant = ids.rng.choice(HOSTS), ids.tenant()
    return (
        exchange("GET", "/api/v1/billing/invoices", host,
                 {"Authorization": "<SESSION_A>", "X-Tenant-Id": tenant}),
        response(200, "application/json",
                 json.dumps({"invoices": [{"id": "inv_881", "total": "240.00"}], "tenant": tenant})),
        signals("single exchange, nothing to compare"),
    ) + (
        answer("MEDIUM", 0.5, "X-Tenant-Id header",
               "Tenant routing comes from a client-supplied header and the response confirms which "
               "tenant was served, so the header is trusted for scoping.",
               "Full billing history of another tenant.",
               "1) Note the tenant while authenticated as B. 2) Swap in a foreign tenant id. "
               "3) If invoices return, test membership enforcement. 4) Repeat on a POST."),
    )


def single_array_wrap(ids: Ids) -> Sample:
    host, project = ids.rng.choice(HOSTS), ids.num()
    return (
        exchange("POST", "/api/v1/projects/export", host,
                 {"Content-Type": "application/json", "Authorization": "<SESSION_A>"},
                 json.dumps({"project_id": [str(project)], "format": "zip"})),
        response(200, "application/zip", "<BINARY 5120 bytes>"),
        signals("single exchange, nothing to compare", "state-changing method"),
    ) + (
        answer("MEDIUM", 0.5, "project_id as a single-element array",
               "The id arrives array-wrapped, a common bypass past scalar ownership checks while the "
               "ORM still unwraps it. The binary body hides the project name.",
               "Full export archive of a foreign project.",
               "1) Send A's id as a scalar from B. 2) Resend wrapped. 3) Unzip and inspect. "
               "4) Try a two-element array to see which wins."),
    )


def single_format_suffix(ids: Ids) -> Sample:
    host, user = ids.rng.choice(HOSTS), ids.num()
    return (
        exchange("GET", f"/api/v1/users/{user}.json", host, {"Authorization": "<SESSION_A>"}),
        response(200, "application/json",
                 json.dumps({"id": user, "email": "a@example.com", "balance": "88.00"})),
        signals("single exchange, nothing to compare"),
    ) + (
        answer("MEDIUM", 0.5, "numeric user id in the path with a .json suffix",
               "The id is directly in the path and the JSON representation leaks email and balance. "
               "The suffix form often bypasses middleware that only matches the bare path.",
               "PII and balance of any user id.",
               "1) Request the same path as B. 2) Drop the suffix and compare. 3) Try the suffix on a "
               "sibling route that normally 403s."),
    )


def single_put_body(ids: Ids) -> Sample:
    host, account = ids.rng.choice(HOSTS), ids.num()
    payload = json.dumps({"account_id": account, "display_name": "pwned"})
    return (
        exchange("PUT", "/api/v2/accounts/update", host,
                 {"Content-Type": "application/json", "Authorization": "<SESSION_A>"}, payload),
        response(200, "application/json", json.dumps({"account_id": account, "display_name": "pwned"})),
        signals("single exchange, nothing to compare", "state-changing method"),
    ) + (
        answer("MEDIUM", 0.5, "account_id in the JSON body",
               "A state-changing PUT takes the target account from the body and echoes it. Nothing "
               "in the response ties the write to the session identity.",
               "Renaming or overwriting fields on a foreign account.",
               "1) As B, PUT with A's account_id. 2) Confirm the echo. 3) Read A's profile from a "
               "third session. 4) Repeat with a missing account_id to see the default."),
    )


def single_method_override(ids: Ids) -> Sample:
    host, user = ids.rng.choice(HOSTS), ids.num()
    return (
        exchange("POST", f"/api/v1/users/{user}", host,
                 {"Content-Type": "application/json", "Authorization": "<SESSION_A>",
                  "X-HTTP-Method-Override": "DELETE"}),
        response(200, "application/json", json.dumps({"deleted": user})),
        signals("single exchange, nothing to compare", "state-changing method"),
    ) + (
        answer("MEDIUM", 0.5, "user id in the path with a method override header",
               "The verb is carried in a header, so routing and authorization middleware can disagree "
               "about which handler and which permission set applies.",
               "Deletion of a foreign user object through a path that is normally read-only.",
               "1) Confirm plain DELETE is rejected for B. 2) Send POST + override with A's id. "
               "3) Verify deletion from an A session. 4) Try override on a PUT-only route."),
    )


def single_array_bracket(ids: Ids) -> Sample:
    host, user = ids.rng.choice(HOSTS), ids.num()
    return (
        exchange("GET", f"/api/v1/users?id[]={user}", host, {"Authorization": "<SESSION_A>"}),
        response(200, "application/json",
                 json.dumps({"users": [{"id": user, "email": "a@example.com"}]})),
        signals("single exchange, nothing to compare"),
    ) + (
        answer("MEDIUM", 0.5, "id as a bracketed array parameter",
               "PHP-style array syntax changes how the parameter is bound. A scalar check on id can "
               "pass an array through to the ORM unfiltered.",
               "Bulk read of user records by id.",
               "1) Compare ?id= against ?id[]=. 2) Send two ids in the array. 3) Try id[0]= and "
               "id[key]= shapes. 4) Confirm from B against A's id."),
    )


def medium_ambiguous_scope(ids: Ids) -> Sample:
    host, post = ids.rng.choice(HOSTS), ids.num()
    return (
        exchange("GET", f"/api/v1/posts/{post}/comments?limit=20", host, {"Authorization": "<SESSION_A>"}),
        response(200, "application/json",
                 json.dumps({"comments": [{"id": 1, "author": "mkowalski", "email": "m@example.com"}]})),
        signals("single exchange, nothing to compare"),
    ) + (
        answer("MEDIUM", 0.55, "post id in the path",
               "The id is client-controlled and the body exposes author emails, but comments may "
               "legitimately be readable for any post, so scope is unclear.",
               "Author email addresses on drafts, if drafts are covered by the same route.",
               "1) Fetch comments for a post owned by A as B. 2) Compare against an anonymous call. "
               "3) Check whether draft posts behave differently."),
    )


def medium_empty_body(ids: Ids) -> Sample:
    host, doc = ids.rng.choice(HOSTS), ids.uuid()
    return (
        exchange("GET", f"/api/v2/documents/{doc}", host, {"Authorization": "<SESSION_A>"}),
        response(200, "application/json", "{}"),
        signals("single exchange, nothing to compare"),
    ) + (
        answer("MEDIUM", 0.45, "UUID in the path",
               "A UUID is client-controlled but the empty body gives no scope evidence. UUIDs feel "
               "unguessable yet are routinely exposed in links and list endpoints.",
               "Unknown until the body is populated; likely document metadata.",
               "1) Collect A's document UUID from a list endpoint as B. 2) Request it directly. "
               "3) Distinguish 403 from 200 with an empty body."),
    )


def medium_slug(ids: Ids) -> Sample:
    host, slug = ids.rng.choice(HOSTS), ids.slug()
    return (
        exchange("GET", f"/api/v1/reports/{slug}", host, {"Authorization": "<SESSION_A>"}),
        response(200, "application/json", json.dumps({"slug": slug, "revenue": "142000"})),
        signals("single exchange, nothing to compare"),
    ) + (
        answer("MEDIUM", 0.5, "slug in the path",
               "A human-readable slug is enumerable and the body carries financial data. Whether the "
               "slug is bound to an owner is not visible.",
               "Revenue figures of another team's report.",
               "1) List slugs as B from the index endpoint. 2) Request A's slug. 3) Test a guessed "
               "slug variant (q3-invoices-2)."),
    )


def medium_redirect(ids: Ids) -> Sample:
    host, inv = ids.rng.choice(HOSTS), ids.num()
    return (
        exchange("GET", f"/invoice/{inv}/download", host, {"Authorization": "<SESSION_A>"}),
        response(302, "text/html", "<EMPTY BODY>",
                 location="https://cdn.example.com/inv_881.pdf?X-Amz-Signature=abc123"),
        signals("single exchange, nothing to compare"),
    ) + (
        answer("MEDIUM", 0.4, "invoice id in the path",
               "The body is empty and the payload sits behind a redirect. The signature in the target "
               "may be per-request, which would mean the object is bound to a grant, not a session.",
               "Invoice PDF, if the signed URL is reusable.",
               "1) Follow the redirect as B with A's id. 2) Check whether the target is signed. "
               "3) Re-fetch the signed URL without cookies. 4) If unsigned and re-fetchable, escalate."),
    )


def medium_forbidden(ids: Ids) -> Sample:
    host, admin = ids.rng.choice(HOSTS), ids.num()
    return (
        exchange("GET", f"/api/v1/admin/users/{admin}/audit", host, {"Authorization": "<SESSION_A>"}),
        response(403, "application/json", json.dumps({"error": "forbidden"})),
        signals("single exchange, nothing to compare"),
    ) + (
        answer("MEDIUM", 0.5, "user id in an admin path",
               "The call is rejected, so it is not confirmed, but 403 on an id-bearing admin route "
               "often flips with a header, method or suffix change.",
               "Audit trail of another user's administrative actions.",
               "1) Retry as B with A's id. 2) Add .json. 3) Try X-Original-URL and method override. "
               "4) Compare 403 messages for existing vs missing ids."),
    )


def medium_pagination(ids: Ids) -> Sample:
    host = ids.rng.choice(HOSTS)
    return (
        exchange("GET", "/api/v1/activity?page=2&per_page=100", host, {"Authorization": "<SESSION_A>"}),
        response(200, "application/json",
                 json.dumps({"items": [{"actor": "other_user", "action": "export"}], "page": 2})),
        signals("single exchange, nothing to compare"),
    ) + (
        answer("MEDIUM", 0.4, "pagination parameters only",
               "No object id, but per_page and page shape what comes back and the items mention "
               "another actor, hinting the feed may not be session-scoped.",
               "Activity records of other users in the same workspace.",
               "1) Raise per_page to 1000. 2) Compare item actors across accounts. 3) Try page=0 and "
               "negative values."),
    )


def medium_path_traversal(ids: Ids) -> Sample:
    host, first, second = ids.rng.choice(HOSTS), ids.num(), ids.big()
    return (
        exchange("GET", f"/api/v1/orgs/{first}/../orgs/{second}/members", host,
                 {"Authorization": "<SESSION_A>"}),
        response(200, "application/json", json.dumps({"org": second, "members": ["a@example.com"]})),
        signals("single exchange, nothing to compare"),
    ) + (
        answer("MEDIUM", 0.45, "org id before and after a traversal segment",
               "Two ids appear in one path. A router that authorizes on the first and serves the "
               "second is a classic confusion, but the response is too small to prove it.",
               "Member list of the org after the traversal segment.",
               f"1) Compare with the canonical path for org {second}. 2) Try as B with A's first id. "
               "3) Test a non-existent first segment. 4) Try encoded %2e%2e%2f."),
    )


# --------------------------------------------------------------------------- #
# LOW
# --------------------------------------------------------------------------- #

def low_graphql_introspection(ids: Ids) -> Sample:
    host = ids.rng.choice(HOSTS)
    body = json.dumps({"query": "{ __schema { types { name } } }"})
    return (
        exchange("POST", "/graphql", host, {"Content-Type": "application/json"}, body),
        response(200, "application/json", json.dumps({"data": {"__schema": {"types": [{"name": "User"}]}}})),
        signals("single exchange, nothing to compare"),
    ) + (
        answer("LOW", 0.6, "NONE",
               "Introspection is enabled but carries no object identifier and needs no session.",
               "Schema surface only: it reveals mutation names and argument shapes.",
               "1) Dump the full schema. 2) Look for mutations taking an explicit owner id. "
               "3) Use it to find id-bearing fields, then test them."),
    )


def low_signed_url(ids: Ids) -> Sample:
    host, user = ids.rng.choice(HOSTS), ids.num()
    signature = ids.uuid().replace("-", "")
    return (
        exchange("GET", f"/exports/user_{user}/report.pdf?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature={signature}", host),
        response(200, "application/pdf", "<BINARY 20480 bytes>"),
        signals("single exchange, nothing to compare"),
    ) + (
        answer("LOW", 0.9, "NONE",
               "The path carries an id but the query carries an HMAC signature, so the object is bound "
               "to a pre-signed grant rather than to a session.",
               "None while the signature is valid; the grant is the authorization.",
               "1) Change the id, keep the signature, expect 403. 2) Wait out the TTL. 3) Escalate "
               "only if an unsigned sibling path serves the same object."),
    )


def low_me(ids: Ids) -> Sample:
    host = ids.rng.choice(HOSTS)
    return (
        exchange("PATCH", "/api/v2/users/me/preferences", host,
                 {"Content-Type": "application/json", "Authorization": "<SESSION_A>"},
                 json.dumps({"theme": "dark"})),
        response(200, "application/json", json.dumps({"theme": "dark"})),
        signals("single exchange, nothing to compare"),
    ) + (
        answer("LOW", 0.9, "NONE",
               "No identifier in path, headers or body. Identity resolves from the session token, so "
               "there is nothing to tamper with.",
               "None on this route.",
               "1) Send without a token, expect 401. 2) Confirm no id is echoed. 3) Pivot to a "
               "/users/{id} sibling if one exists."),
    )


def low_public(ids: Ids) -> Sample:
    host, post = ids.rng.choice(HOSTS), ids.num()
    return (
        exchange("GET", f"/api/v1/public/posts/{post}", host),
        response(200, "application/json", json.dumps({"title": "release notes", "body": "..."})),
        signals("single exchange, nothing to compare"),
    ) + (
        answer("LOW", 0.85, "NONE",
               "The /public/ namespace serves read-only data with no credentials and only already "
               "public fields.",
               "None; content is public by design.",
               "1) Call anonymously, expect 200. 2) Only escalate if the body gains author email, "
               "IP or draft state."),
    )


def low_static(ids: Ids) -> Sample:
    host = ids.rng.choice(HOSTS)
    return (
        exchange("GET", "/static/app.4f2a91.js", host),
        response(200, "application/javascript", "<BINARY 88120 bytes>"),
        signals("single exchange, nothing to compare"),
    ) + (
        answer("LOW", 0.95, "NONE",
               "A hashed static asset with no identity or authorization involvement.",
               "None.",
               "1) Skip it. 2) Only revisit to mine endpoints from the bundle."),
    )


def low_etag(ids: Ids) -> Sample:
    host, doc = ids.rng.choice(HOSTS), ids.num()
    return (
        exchange("GET", f"/api/v1/docs/{doc}/meta", host,
                 {"Authorization": "<SESSION_A>", "If-None-Match": '"a91f"'}),
        response(304, "application/json", "<EMPTY BODY>"),
        signals("single exchange, nothing to compare"),
    ) + (
        answer("LOW", 0.5, "document id in the path",
               "A conditional request returns 304, so the body is absent and the id is the only "
               "signal. Scope cannot be judged from a 304.",
               "Unknown until the body is returned.",
               "1) Drop If-None-Match. 2) Re-request as B with A's id. 3) Compare the ETag."),
    )


def low_health(ids: Ids) -> Sample:
    host = ids.rng.choice(HOSTS)
    return (
        exchange("GET", "/api/health", host),
        response(200, "application/json", json.dumps({"status": "ok", "version": "3.14.2"})),
        signals("single exchange, nothing to compare"),
    ) + (
        answer("LOW", 0.95, "NONE",
               "A liveness probe with no object identifier and no credentials.",
               "Version string only, useful for CVE matching.",
               "1) Note the version. 2) Map known CVEs for it. 3) Move on."),
    )


FAMILIES: tuple[Family, ...] = (
    Family("pair_read", "HIGH", pair_read),
    Family("pair_write", "HIGH", pair_write),
    Family("hpp", "HIGH", hpp),
    Family("pair_notfound", "MEDIUM", pair_notfound),
    Family("pair_403", "LOW", pair_403),
    Family("pair_public", "LOW", pair_public),
    Family("pair_scoped", "LOW", pair_scoped),
    Family("single_path_numeric", "MEDIUM", single_path_numeric),
    Family("single_graphql_actor", "MEDIUM", single_graphql_actor),
    Family("single_graphql_relay", "MEDIUM", single_graphql_relay),
    Family("single_tenant_header", "MEDIUM", single_tenant_header),
    Family("single_array_wrap", "MEDIUM", single_array_wrap),
    Family("single_format_suffix", "MEDIUM", single_format_suffix),
    Family("single_put_body", "MEDIUM", single_put_body),
    Family("single_method_override", "MEDIUM", single_method_override),
    Family("single_array_bracket", "MEDIUM", single_array_bracket),
    Family("medium_ambiguous_scope", "MEDIUM", medium_ambiguous_scope),
    Family("medium_empty_body", "MEDIUM", medium_empty_body),
    Family("medium_slug", "MEDIUM", medium_slug),
    Family("medium_redirect", "MEDIUM", medium_redirect),
    Family("medium_forbidden", "MEDIUM", medium_forbidden),
    Family("medium_pagination", "MEDIUM", medium_pagination),
    Family("medium_path_traversal", "MEDIUM", medium_path_traversal),
    Family("low_graphql_introspection", "LOW", low_graphql_introspection),
    Family("low_signed_url", "LOW", low_signed_url),
    Family("low_me", "LOW", low_me),
    Family("low_public", "LOW", low_public),
    Family("low_static", "LOW", low_static),
    Family("low_etag", "LOW", low_etag),
    Family("low_health", "LOW", low_health),
)


def render_prompt(request: str, response_block: str, signal_block: str) -> str:
    """Mirror scanner.build_prompt so training input matches inference input."""
    return (
        f"### Instruction:\n{INSTRUCTION}\n\n{CONTRACT}\n\n"
        f"{signal_block}\n\n### Input:\n{request}\n\n{response_block}\n\n### Response:\n"
    )


def split_families(rng: random.Random, ratio: float,
                   val_min: int) -> tuple[list[Family], list[Family]]:
    """Split by family, stratified so every risk class survives in val."""
    by_label: dict[str, list[Family]] = {}
    for family in FAMILIES:
        by_label.setdefault(family.label, []).append(family)

    train: list[Family] = []
    val: list[Family] = []
    for label, families in by_label.items():
        shuffled = list(families)
        rng.shuffle(shuffled)
        if len(shuffled) == 1:
            take = 0
        else:
            take = min(max(val_min, round(len(shuffled) * ratio)), len(shuffled) - 1)
        val.extend(shuffled[:take])
        train.extend(shuffled[take:])
    rng.shuffle(train)
    rng.shuffle(val)
    return train, val


def _body_after(block: str) -> str:
    """Body of the response that follows the marker in this block."""
    _, _, tail = block.partition("ACTUAL HTTP RESPONSE ===\n")
    return tail.split("\n\n", 1)[-1]


def add_sizes(signal_block: str, response_block: str) -> str:
    """Add the body-size line the scanner emits for pairs."""
    parts = response_block.split("=== ACCOUNT B - ACTUAL HTTP REQUEST ===")
    if len(parts) < 2:
        return signal_block
    sizes = f"- bytes A={len(_body_after(parts[0]))} B={len(_body_after(parts[1]))}"
    return re.sub(r"(- status A=\d+ B=\d+)", lambda m: f"{m.group(1)}\n{sizes}", signal_block)


def build_rows(families: list[Family], iterations: int, rng: random.Random) -> list[dict]:
    rows = []
    ids = Ids(rng)
    for family in families:
        for _ in range(iterations):
            request, response_block, signal_block, output = family.build(ids)
            signal_block = add_sizes(signal_block, response_block)
            written = output.splitlines()[0]
            if written != f"RISK: {family.label}":
                raise SystemExit(
                    f"[FATAL] {family.name}: label {family.label} != answer line '{written}'"
                )
            rows.append({
                "family": family.name,
                "label": family.label,
                "prompt": render_prompt(request, response_block, signal_block),
                "output": output,
            })
    rng.shuffle(rows)
    return rows


def to_instruction(row: dict) -> dict:
    """Alpaca shape. The contract must travel with the instruction."""
    payload = row["prompt"].split(CONTRACT + "\n\n", 1)[1].rsplit("\n\n### Response:\n", 1)[0]
    return {
        "instruction": f"{INSTRUCTION}\n\n{CONTRACT}",
        "input": payload,
        "output": row["output"],
        "label": row["label"],
    }


def to_sharegpt(row: dict) -> dict:
    return {"conversations": [
        {"from": "human", "value": row["prompt"]},
        {"from": "gpt", "value": row["output"]},
    ]}


FORMATS = {"jsonl": to_instruction, "sharegpt": to_sharegpt}


def write_split(path: Path, rows: list[dict], renderer: Callable[[dict], dict]) -> None:
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(renderer(row), ensure_ascii=False) + "\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="Build a labeled IDOR triage dataset.")
    parser.add_argument("--out-dir", type=Path, default=Path("dataset"))
    parser.add_argument("--iterations", type=int, default=40, help="Samples per family")
    parser.add_argument("--split", type=float, default=0.2, help="Validation family ratio")
    parser.add_argument("--val-min-per-class", type=int, default=1,
                        help="Minimum validation families per risk class")
    parser.add_argument("--format", choices=sorted(FORMATS), default="jsonl")
    parser.add_argument("--seed", type=int, default=1337)
    args = parser.parse_args()

    rng = random.Random(args.seed)
    train_families, val_families = split_families(rng, args.split, args.val_min_per_class)

    if not val_families or not train_families:
        raise SystemExit("[FATAL] Split produced an empty side - adjust --split")

    args.out_dir.mkdir(parents=True, exist_ok=True)
    renderer = FORMATS[args.format]

    train_rows = build_rows(train_families, args.iterations, rng)
    val_rows = build_rows(val_families, args.iterations, rng)

    write_split(args.out_dir / "train.jsonl", train_rows, renderer)
    write_split(args.out_dir / "val.jsonl", val_rows, renderer)

    def distribution(rows: list[dict]) -> dict[str, int]:
        counts: dict[str, int] = {}
        for row in rows:
            counts[row["label"]] = counts.get(row["label"], 0) + 1
        return counts

    val_high = len([f for f in val_families if f.label == "HIGH"])
    longest = max(len(row["prompt"]) for row in train_rows + val_rows)
    stats = {
        "format": args.format,
        "seed": args.seed,
        "train_samples": len(train_rows),
        "val_samples": len(val_rows),
        "train_families": [f.name for f in train_families],
        "val_families": [f.name for f in val_families],
        "train_distribution": distribution(train_rows),
        "val_distribution": distribution(val_rows),
        "leak_check": sorted({f.name for f in train_families} & {f.name for f in val_families}),
        "val_high_families": val_high,
        "val_high_thin": val_high < 2,
        "longest_prompt_chars": longest,
        "longest_prompt_tokens_est": round(longest / 4),
        "over_ctx_6144": round(longest / 4) > 6144,
    }
    (args.out_dir / "stats.json").write_text(json.dumps(stats, indent=2), encoding="utf-8")

    print(f"[+] train: {len(train_rows)} rows / {len(train_families)} families")
    print(f"[+] val:   {len(val_rows)} rows / {len(val_families)} families")
    print(f"[+] label distribution: {stats['train_distribution']} (train), "
          f"{stats['val_distribution']} (val)")
    print(f"[+] family overlap (should be empty): {stats['leak_check']}")
    print(f"[+] longest prompt: {longest} chars (~{stats['longest_prompt_tokens_est']} tok), "
          f"over ctx: {stats['over_ctx_6144']}")
    if stats["val_high_thin"]:
        print(f"[!] Only {val_high} HIGH family in validation - results on it are noisy. "
              "Raise --val-min-per-class.")


if __name__ == "__main__":
    main()
