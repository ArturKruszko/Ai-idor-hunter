#!/usr/bin/env python3
"""Write a synthetic two-account HAR pair and the expected verdicts."""
import argparse
import json
from pathlib import Path

HOST = "https://val.example.com"


def entry(url, status, body):
    return {
        "request": {"method": "GET", "url": url, "headers": [], "queryString": [
            {"name": k, "value": v} for k, _, v in
            (p.partition("=") for p in url.partition("?")[2].split("&") if p)]},
        "response": {"status": status, "statusText": "",
                     "content": {"mimeType": "application/json", "text": json.dumps(body)}},
    }


def build(pairs):
    a = [entry(f"{HOST}/api/me", 200, {"id": 70001})]
    b = [entry(f"{HOST}/api/me", 200, {"id": 80002})]
    truth = {}
    for n in range(pairs):
        cases = {
            "cross_read": (f"/api/users/{41000 + n}/profile", 200,
                           {"id": 41000 + n, "email": f"victim{n}@example.com"}, "HIGH"),
            "notfound": (f"/api/documents/{52000 + n}", 404, {"error": "not found"}, "MEDIUM"),
            "denied": (f"/api/invoices/{63000 + n}", 403, {"error": "forbidden"}, "LOW"),
            "public": (f"/api/public/products/{74000 + n}", 200, {"name": "lamp", "price": "19.00"}, "LOW"),
            "signed": (f"/files/{85000 + n}?X-Amz-Expires=60&X-Amz-Signature=abc{n}", 200,
                       {"file": "report"}, "LOW"),
        }
        for category, (path, status_b, body_b, expected) in cases.items():
            url = HOST + path
            body_a = body_b if status_b == 200 else {"owner": "account-a", "total": "240.00"}
            a.append(entry(url, 200, body_a))
            b.append(entry(url, status_b, body_b))
            # the scanner masks signatures, so the truth key is masked too
            key = url.replace(f"X-Amz-Signature=abc{n}", "X-Amz-Signature=<TOKEN>")
            truth[f"GET {key}"] = {"category": category, "expected": expected}
    return a, b, truth


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out-dir", type=Path, default=Path("val"))
    parser.add_argument("--pairs", type=int, default=10)
    args = parser.parse_args()
    args.out_dir.mkdir(parents=True, exist_ok=True)
    a, b, truth = build(args.pairs)
    for name, data in (("a.har", {"log": {"entries": a}}), ("b.har", {"log": {"entries": b}}),
                       ("truth.json", truth)):
        (args.out_dir / name).write_text(json.dumps(data, indent=1), encoding="utf-8")
    print(f"[+] {len(truth)} labeled pairs in {args.out_dir}")


if __name__ == "__main__":
    main()
