# Quick start

Passive IDOR/BAC triage. You feed it **two HAR files** (your traffic as account
A and as account B); it ranks the endpoints worth looking at. Nothing here is a
confirmed bug until you replay it by hand - and only on targets you are
authorized to test.

New here? Do steps 1-4. Everything else is optional.

---

## 1. Install (passive core - one dependency)

```bash
pip install -r requirements.txt
# or, for the `idor-hunter` command on your PATH:
pip install -e .
```

You also need a local model for the verdict step (or use an API, step 5):

```bash
# https://ollama.com - then:
ollama pull qwen2.5-coder:7b
ollama create idor-hunter -f Modelfile
```

## 2. Verify it works (30 seconds, no model, no target)

```bash
python -m unittest discover -s tests
```

Expect **`Ran 59 tests ... OK`**. If that passes, the pipeline is sound on your
machine. (`python scanner.py --version` should print `0.4.0`.)

## 3. Get two HAR files

Pick **one**:

**A) By hand (works anywhere, no extra install).** In your browser's DevTools →
Network tab: log in as account A, browse an object (note its id), export HAR.
Log out, log in as account B, **re-request the same URLs from history** (not via
the UI - the UI substitutes B's own ids), export HAR. See "Capture discipline"
in `README.md`.

**B) Automated (active, needs Playwright).** One-time setup, then two commands:

```bash
pip install -r requirements-active.txt && python -m playwright install chromium
python login_once.py --url https://app.example.com/login --out a.state.json   # log in as A
python login_once.py --url https://app.example.com/login --out b.state.json   # log in as B
python capture.py --start https://app.example.com --scope example.com \
    --auth-a a.state.json --auth-b b.state.json --rate 5
```

`capture.py` is GET-only, in-scope-only and rate-limited. Use it only where the
program allows automated testing, and set `--rate` to its cap.

## 4. Triage

```bash
python scanner.py --har account_a.har --compare account_b.har \
    --scope example.com --id-a 1001 --id-b 1002 --out report.md
```

Open `report.md`. Findings are sorted by evidence. Each one shows **Pairing**,
**Signal** and **Confidence** - read those three before the model's prose.
`--id-a/--id-b` are your own two accounts' ids; on a JWT/OIDC app (bearer or
cookie token) they are harvested automatically, so you can usually omit them.

---

## 5. Options worth knowing

| I want to... | Add |
| --- | --- |
| Use a stronger model (Claude/GPT) instead of local Ollama | `--provider openai --api-base https://openrouter.ai/api/v1 --model anthropic/claude-sonnet-4` (key in `$IDOR_HUNTER_API_KEY`) |
| Fill `--scope` from a HackerOne program | `--h1-program HANDLE --h1-user YOU` (token in `$HACKERONE_API_TOKEN`) |
| Get one report file per finding (ready to review) | `--draft drafts/` |
| Actively confirm candidates (GET-only, rate-limited) | `--confirm --rate 5 --confirm-header "Authorization: Bearer <B-token>"` |
| See everything | `python scanner.py --help` |

## 6. The rules this tool keeps you inside

Passive by default. Every **active** path (`capture.py`, `--confirm`) is
GET-only, rate-limited (`--rate`, set it to the program's cap - e.g. **5 req/s**
on Hack CERT Polska), scoped, uses **your own two accounts only**, **stops the
instant it sees a third party's data**, and **never submits a report** - that
step is always yours. Read the program's policy first; it decides whether
automated testing is allowed at all.

---

Full detail, limitations and the design rationale live in `README.md`.
Version history in `CHANGELOG.md`.
