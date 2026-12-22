import base64
import json
import os
import random

VULNERABLE_SCENARIOS = [
    lambda uid, vid: (
        "POST /api/graphql HTTP/1.1\nHost: example.com\nAuthorization: Bearer <REDACTED>\n\n"
        + json.dumps({
            "operationName": "FetchPrivateNode",
            "variables": {
                "node_id": base64.b64encode(
                    f"PrivateOrder:{vid}".encode()
                ).decode()
            },
            "query": "query FetchPrivateNode($node_id: ID!) { node(id: $node_id) { ... on PrivateOrder { invoiceUrl totalAmount } } }",
        }),
        "IDOR RISK: HIGH\n"
        "1. Suspect Parameter: 'node_id' containing a Base64-encoded Relay Global ID ('PrivateOrder:<ID>').\n"
        "2. Vulnerability Mechanism: GraphQL Relay 'node(id: ...)' interfaces resolve objects globally without verifying viewer permissions.\n"
        "3. PoC Verification Steps: Decode Base64 'node_id', swap the numeric ID with Account A's ID, re-encode, and replay with Account B's token.",
    ),
    lambda uid, vid: (
        "POST /graphql HTTP/1.1\nHost: example.com\nCookie: session=<REDACTED>\n\n"
        + json.dumps({
            "operationName": "UpdatePrivacySettings",
            "variables": {
                "input": {
                    "actor_id": str(vid),
                    "client_mutation_id": "1",
                    "profile_visibility": "PUBLIC",
                }
            },
        }),
        "IDOR RISK: HIGH\n"
        "1. Suspect Parameter: 'actor_id' nested inside the 'input' object of GraphQL mutation 'UpdatePrivacySettings'.\n"
        "2. Vulnerability Mechanism: Backend trusts client-supplied 'actor_id' instead of resolving the user from the session cookie.\n"
        "3. PoC Verification Steps: Replace 'actor_id' with Account A's user ID while authenticated as Account B.",
    ),
    lambda uid, vid: (
        f"GET /api/v2/account/statements?user_id={uid}&user_id={vid} HTTP/1.1\n"
        "Host: example.com\nAuthorization: Bearer <REDACTED>",
        "IDOR RISK: HIGH\n"
        "1. Suspect Parameter: Duplicate query parameter 'user_id' (HTTP Parameter Pollution).\n"
        "2. Vulnerability Mechanism: Security middleware validates the first 'user_id', while the backend processes the second 'user_id'.\n"
        "3. PoC Verification Steps: Keep Account B's ID first and append '&user_id=<ACCOUNT_A_ID>'.",
    ),
    lambda uid, vid: (
        "POST /api/v1/projects/export HTTP/1.1\nHost: example.com\nAuthorization: Bearer <REDACTED>\n\n"
        + json.dumps({"project_id": [vid], "format": "zip"}),
        "IDOR RISK: HIGH\n"
        "1. Suspect Parameter: 'project_id' passed as a single-element array.\n"
        "2. Vulnerability Mechanism: Ownership check fails on array type, while database ORM unwraps the array in the query.\n"
        "3. PoC Verification Steps: Wrap Account A's project ID in an array and send using Account B's token.",
    ),
    lambda uid, vid: (
        f"DELETE /api/v3/organizations/{vid}/api-keys/key_9921 HTTP/1.1\n"
        "Host: example.com\nAuthorization: Bearer <REDACTED>",
        "IDOR RISK: HIGH\n"
        "1. Suspect Parameter: Path parameters 'organizations/<ID>' and 'api-keys/<KEY_ID>'.\n"
        "2. Vulnerability Mechanism: State-changing DELETE endpoint checks authentication but omits organization RBAC validation.\n"
        "3. PoC Verification Steps: Replay DELETE request for Account A's resource using Account B's token.",
    ),
    lambda uid, vid: (
        "GET /api/v1/billing/invoices HTTP/1.1\nHost: example.com\nAuthorization: Bearer <REDACTED>\n"
        f"X-Tenant-Id: tenant_{vid}",
        "IDOR RISK: HIGH\n"
        "1. Suspect Parameter: Custom HTTP header 'X-Tenant-Id'.\n"
        "2. Vulnerability Mechanism: Multi-tenant API trusts client-supplied tenant header for database routing.\n"
        "3. PoC Verification Steps: Change 'X-Tenant-Id' to Account A's tenant ID while using Account B's Authorization header.",
    ),
]
SAFE_SCENARIOS = [
    lambda uid, vid: (
        f"GET /exports/user_{vid}/report.pdf?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=9f86d081884c7d659a2feaa0c55ad015 HTTP/1.1\n"
        "Host: example.com",
        "IDOR RISK: LOW (SAFE)\n"
        "1. Parameter Analysis: Path contains 'user_<ID>', but query includes cryptographic 'X-Amz-Signature'.\n"
        "2. Reasoning: Pre-signed cloud URLs validate HMAC signatures; modifying the user ID invalidates the request.",
    ),
    lambda uid, vid: (
        "PATCH /api/v2/users/me/preferences HTTP/1.1\nHost: example.com\nAuthorization: Bearer <REDACTED>\n\n"
        + json.dumps({"theme": "dark"}),
        "IDOR RISK: LOW (SAFE)\n"
        "1. Parameter Analysis: No target object or user identifier in path, headers, or body.\n"
        "2. Reasoning: Endpoint '/me' resolves identity strictly from the server-side session token.",
    ),
    lambda uid, vid: (
        f"GET /api/v1/public/posts/{vid}/comments?limit=20 HTTP/1.1\n"
        "Host: example.com",
        "IDOR RISK: LOW (SAFE)\n"
        "1. Parameter Analysis: Post ID in '/public/' namespace without authentication.\n"
        "2. Reasoning: Serves public read-only data; no unauthorized access to private resources.",
    ),
]


def build_dataset(output_path="dataset/idor_train.jsonl", iterations=150):
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    dataset = []
    instruction = (
        "You are an elite Bug Bounty Hunter specializing in Access Control and IDOR vulnerabilities. "
        "Analyze the following HTTP request. Identify suspect object identifiers, assess the IDOR risk level "
        "(HIGH, MEDIUM, or LOW), explain the vulnerability mechanism, and provide PoC verification steps."
    )

    for _ in range(iterations):
        for build_fn in VULNERABLE_SCENARIOS + SAFE_SCENARIOS:
            attacker_id = random.randint(10000, 49999)
            victim_id = random.randint(50000, 99999)
            req, out = build_fn(attacker_id, victim_id)
            dataset.append(
                {"instruction": instruction, "input": req, "output": out}
            )

    random.shuffle(dataset)

    with open(output_path, "w", encoding="utf-8") as f:
        for row in dataset:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")

    print(
        f"[+] Generated {len(dataset)} training samples in: {output_path}"
    )


if __name__ == "__main__":
    build_dataset()
