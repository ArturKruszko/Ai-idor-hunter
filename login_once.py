#!/usr/bin/env python3
"""Save a Playwright storageState after you log in by hand.

capture.py needs one auth file per account. This opens a real browser window,
you log in yourself (this tool never sees or types your password), and it saves
the session to a JSON file. Do it once per account.

    pip install -r requirements-active.txt && python -m playwright install chromium
    python login_once.py --url http://localhost:3000 --out a.state.json
    python login_once.py --url http://localhost:3000 --out b.state.json

As well as <out> (Playwright storageState: cookies + localStorage), this writes
<out>.session.json holding the page's sessionStorage. Playwright's storageState
does NOT persist sessionStorage, yet some SPAs keep per-session object ids there
(OWASP Juice Shop stores the basket id `bid` in sessionStorage) - without it a
replayed basket request comes out as /rest/basket/NaN. capture.py restores it.

Both files hold a live session - keep them secret and never commit them
(.gitignore already excludes *.state.json and *.session.json).
"""
from __future__ import annotations

import argparse
import json
import sys


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Save a Playwright storageState (log in by hand).")
    parser.add_argument("--url", required=True, help="Login/start URL to open")
    parser.add_argument("--out", required=True, help="Where to write the storageState JSON")
    args = parser.parse_args(argv)

    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        raise SystemExit("[FATAL] Playwright not installed. Run:\n"
                         "  pip install -r requirements-active.txt\n"
                         "  python -m playwright install chromium")

    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=False)
        context = browser.new_context()
        page = context.new_page()
        page.goto(args.url)
        print(f"[*] A browser opened at {args.url}")
        print("[*] Log in as the account you want to save. Do whatever sets up your")
        print("    session (e.g. open your basket once so the app assigns its ids),")
        print("    then come back here and")
        try:
            input("    press Enter to save the session... ")
        except (EOFError, KeyboardInterrupt):
            print("\n[!] Cancelled - nothing saved.", file=sys.stderr)
            browser.close()
            return 1

        # Let any in-flight login/basket requests settle so the token and the
        # app's session ids are actually present before we snapshot.
        try:
            page.wait_for_load_state("networkidle", timeout=10000)
        except Exception:  # noqa: BLE001
            pass

        context.storage_state(path=args.out)

        # Snapshot sessionStorage separately - storageState never captures it,
        # but SPAs (e.g. Juice Shop's basket id `bid`) keep object ids there.
        session_path = args.out + ".session.json"
        try:
            origin = page.evaluate("() => location.origin")
            raw = page.evaluate("() => JSON.stringify(sessionStorage)")
            session = {"origin": origin, "sessionStorage": json.loads(raw)}
            with open(session_path, "w", encoding="utf-8") as fh:
                json.dump(session, fh)
            print(f"[+] Saved {session_path} "
                  f"({len(session['sessionStorage'])} sessionStorage key(s)).")
        except Exception as exc:  # noqa: BLE001
            print(f"[!] Could not snapshot sessionStorage: {exc}", file=sys.stderr)

        browser.close()

    print(f"[+] Saved {args.out}. Keep it (and the .session.json) secret - they hold "
          "a live session - and never commit them.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
