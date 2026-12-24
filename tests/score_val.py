#!/usr/bin/env python3
"""Score a scanner --json run against truth.json."""
import argparse
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--truth", type=Path, required=True)
    parser.add_argument("--run", type=Path, required=True)
    parser.add_argument("--min-precision", type=float, default=0.6)
    args = parser.parse_args()
    truth = json.loads(args.truth.read_text(encoding="utf-8"))
    run = {r["endpoint"]: r for r in json.loads(args.run.read_text(encoding="utf-8"))}

    table = defaultdict(Counter)
    highs, broken, unknown = [], 0, 0
    for endpoint, case in truth.items():
        row = run.get(endpoint)
        if row is None:
            table[case["category"]]["MISSING"] += 1
            continue
        table[case["category"]][row["risk"]] += 1
        unknown += row["risk"] == "UNKNOWN"
        broken += "IMPACT:" not in row["analysis"] or "POC:" not in row["analysis"]
        if row["risk"] == "HIGH":
            highs.append(case["category"])

    for category, counts in table.items():
        print(f"{category:12} {dict(counts)}")
    scored = sum(sum(c.values()) - c["MISSING"] for c in table.values())
    precision = highs.count("cross_read") / len(highs) if highs else 0.0
    print(f"UNKNOWN rate: {unknown / max(scored, 1):.2f}")
    print(f"HIGH precision: {precision:.2f}")
    print(f"contract break rate: {broken / max(scored, 1):.2f}")
    return 0 if precision >= args.min_precision and scored == len(truth) else 1


if __name__ == "__main__":
    sys.exit(main())
