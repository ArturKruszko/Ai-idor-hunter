#!/usr/bin/env python3
"""One-command live test on a local lab (default: OWASP Juice Shop).

Runs the whole active pipeline end to end and prints a verdict:

    1. login_once for account A, then account B  (you log in by hand in the
       window that opens - this tool never types your password; open the basket
       once so the app assigns its session ids, then press Enter).
    2. capture.py                                 (headless two-account capture)
    3. passive detection                          (no model needed) + verdict

Usage (Windows):   py live_test.py
Override target:   py live_test.py --start http://localhost:3000 --scope localhost --rate 5

Nothing here submits anything; capture is GET-only, in-scope, rate-limited.
"""
from __future__ import annotations

import argparse
import pathlib
import subprocess
import sys


def run(cmd: list[str]) -> None:
    print(f"\n>>> {' '.join(cmd)}", flush=True)
    subprocess.run(cmd, check=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="One-command live IDOR test on a local lab.")
    parser.add_argument("--start", default="http://localhost:3000", help="App start URL")
    parser.add_argument("--scope", default="localhost", help="In-scope domain")
    parser.add_argument("--rate", default="5", help="Max requests/second (program cap)")
    parser.add_argument("--auth-a", default="a.state.json")
    parser.add_argument("--auth-b", default="b.state.json")
    parser.add_argument("--out-a", default="account_a.har")
    parser.add_argument("--out-b", default="account_b.har")
    parser.add_argument("--skip-login", action="store_true",
                        help="Reuse existing *.state.json / *.session.json, don't log in again")
    args = parser.parse_args(argv)

    py = sys.executable  # the interpreter running this script (works under the Windows `py` launcher)

    if not args.skip_login:
        print("=" * 70)
        print("STEP 1/3  Log in as ACCOUNT A. In the browser window: sign in, open")
        print("          'Your Basket' once, then come back and press Enter.")
        print("=" * 70)
        run([py, "login_once.py", "--url", args.start, "--out", args.auth_a])
        print("=" * 70)
        print("STEP 1/3  Now ACCOUNT B. Same thing: sign in as the OTHER account,")
        print("          open the basket once, press Enter.")
        print("=" * 70)
        run([py, "login_once.py", "--url", args.start, "--out", args.auth_b])

    print("\n" + "=" * 70)
    print("STEP 2/3  Headless capture of both accounts (request-replay, GET-only)")
    print("=" * 70)
    run([py, "capture.py", "--start", args.start, "--scope", args.scope,
         "--auth-a", args.auth_a, "--auth-b", args.auth_b,
         "--out-a", args.out_a, "--out-b", args.out_b, "--rate", str(args.rate)])

    print("\n" + "=" * 70)
    print("STEP 3/3  Passive detection + verdict")
    print("=" * 70)
    import scanner  # local import so steps 1-2 run even if a syntax error is being edited

    a = scanner.parse_har(pathlib.Path(args.out_a), "A")
    b = scanner.parse_har(pathlib.Path(args.out_b), "B")
    scanner.harvest_self_ids(a)
    scanner.harvest_self_ids(b)
    groups = scanner.pair_exchanges(a, b)
    for group in groups:
        scanner.compute_signals(group)

    proof = [g for g in groups if any(n.startswith(scanner.PROOF_PREFIXES) for n in g.notes)]
    objpairs = sum(1 for g in groups if g.match == "object")
    print(f"\nexchanges A={len(a)} B={len(b)} | groups={len(groups)} | "
          f"object-pairs={objpairs} | CROSS-ACCOUNT PROOF={len(proof)}")

    for g in sorted(proof, key=lambda z: -z.signal)[:10]:
        print(f"\n  [signal {g.signal}] {g.endpoint[:90]}")
        for note in g.notes:
            if note.startswith(scanner.PROOF_PREFIXES):
                print(f"      - {note[:120]}")

    print("\n" + "=" * 70)
    if proof:
        print(f"[+] {len(proof)} IDOR candidate(s) with cross-account proof. These are")
        print("    TRIAGE leads - replay each by hand (or `scanner.py --confirm`) before")
        print("    you report anything. Nothing here was submitted.")
    else:
        print("[!] No cross-account proof found. Sanity-check the capture:")
        print("    - capture log said 'bearer token found' for account B?")
        print("    - account B replay returned some <400 responses?")
        print("    - a.state.json.session.json contains 'bid' (not NaN basket)?")
        print("    If any of those is off, fix it and re-run with --skip-login.")
    print("=" * 70)
    return 0


if __name__ == "__main__":
    sys.exit(main())
