# Ai-idor-hunter

**Version: 0.4.0 (pre-release)** - see CHANGELOG.md. Validated against a synthetic two-account harness (`tests/make_val_har.py`), one PortSwigger lab run, ~243 MB of live two-account traffic from the Meta Bug Bounty program, a 500-endpoint airline VDP run on HackerOne, and an end-to-end active-capture run on a local OWASP Juice Shop (basket IDOR captured, detected and manually confirmed). Expect behavior to change before `1.0.0`.

Passive HAR analyzer for IDOR and broken access control triage.

> **New here? Start with [QUICKSTART.md](QUICKSTART.md)** - install, verify, and
> your first triage in four steps. This README is the full reference.

Two exported HAR files in, a ranked triage report out. No proxy, no replay, no
traffic to the target. Every prompt pairs the request with the real server
response that came back, and the measurable part of the comparison is computed
in Python before the model sees anything.

> Triage only. Nothing this prints is a confirmed finding until you replay it
> yourself with a second account, and only on targets and accounts you are
> authorized to test.

---

## Architecture

The project is three layers that never blur into each other. The analyzer is the
only layer that touches real data; the generator and the Modelfile exist so the
analyzer's model behaves predictably.

```
        account A.har            account B.har
              |                        |
              +-----------+------------+
                          |
                  [1] PARSER  (scanner.py)
              sanitize - filter - clip - key
                          |
                  [2] PAIRING  (scanner.py)
          same object first, same shape as fallback
                          |
                  [3] SIGNALS  (scanner.py)
        status, sizes, id overlap, data overlap, method, HPP
                          |
                  [4] PROMPT  (scanner.py)
        instruction + contract + measured facts + evidence
                          |
                  [5] MODEL  (Ollama, Modelfile)
                  verdict from evidence only
                          |
                  [5b] CAP  (scanner.py)
          unproven HIGH with no cross-account signal -> MEDIUM
                          |
                  [6] REPORT  (scanner.py)
        ranked markdown, JSON with the signal breakdown, PII redacted
```

**Layer split.** Steps 1-3, 5b and 6 are deterministic Python. Step 5 is the only
non-deterministic part, and it is fed the output of step 3 so it interprets
instead of measuring. If a finding looks wrong, the question is always "which
signal was wrong", never "what did the model feel".

**The cap.** A 7B calls HIGH on a lone exchange with no cross-account evidence.
The system prompt says not to; it does not reliably obey. Step 5b enforces it in
code: a HIGH survives only when a signal line shows another account's identifier
or data was reached, or when a duplicated parameter carries a foreign value. The
downgrade is written into the report and counted in the header, so it is never
silent. `--no-cap` disables it.

**Why a local model at all.** A parser can tell you that B got 200 on A's
identifier. It cannot tell you whether that is a scoping bug or a public object,
and a rule engine that tries gets unreadable fast. The model writes the mechanism
and the POC; the signals keep it honest.

---

## Components

| Path | Layer | Role |
| --- | --- | --- |
| `scanner.py` | runtime | Parser, pairing, signals, prompt, model call, cap, report. The whole pipeline. |
| `Modelfile` | model | System prompt, decision rules, output contract, eight few-shot exchanges. Wraps `qwen2.5-coder:7b`. |
| `generate_dataset.py` | training data | Emits labeled samples that mirror the scanner prompt, for a later fine-tune. |
| `tests/make_val_har.py` | validation | Builds a two-account HAR with known ground truth for model comparison. |
| `tests/score_val.py` | validation | Scores a scanner JSON run against that ground truth. |
| `tests/test_scanner.py` | verification | Regression tests for parser, pairing, signals and verdict parsing. No model required. |
| `requirements.txt` | runtime | `requests`. Nothing else. |

`scanner.py` and `Modelfile` must agree on the prompt shape and the output
contract. Change one, change the other, or the parser stops reading verdicts.

---

## Pipeline stages

| Stage | Deterministic | What it does |
| --- | --- | --- |
| Parse | yes | Drops static assets and `OPTIONS`/`HEAD`, applies `DEFAULT_DENYLIST` (known analytics/ad/marketing hosts, on unless `--no-denylist`) then `--scope`, masks bearer tokens, JWTs, session cookies and `password=`/`client_secret=`-style form fields, forwards an allowlist of headers, decodes base64 bodies, rebuilds form posts, keeps `Location`. |
| Key | yes | Builds a masked `route_key` and a concrete `object_key` per exchange. Recognizes Meta's form-encoded GraphQL (`fb_api_req_friendly_name`, `doc_id`) and Google's `batchexecute` (`rpcids`), stripping volatile fields (`fb_dtsg`, `_reqid`, `f.sid`, ...) first. |
| Pair | yes | Matches the same object across accounts (all exact matches resolved first). Falls back to the same shape, flagged as weaker. |
| Signal | yes | Counts status, body size, whether B used A's identifier, whether B's response contains A's identifier or data, whether the method writes, whether a parameter is duplicated. |
| Prompt | yes | Instruction, contract, signal block, sanitized evidence. Clipped and marker-neutralised. |
| Model | no | Returns `RISK`, `CONFIDENCE`, `PARAMETER`, `MECHANISM`, `IMPACT`, `POC`. |
| Cap | yes | An unproven `HIGH` with no cross-account signal is downgraded to `MEDIUM`, visibly. |
| Report | yes | Sorts by evidence, writes markdown and optional JSON, redacts personal data in the bodies, keeps failures and unparsed verdicts visible. |

`--max-endpoints` cuts after signals are computed and groups are ranked, so it
drops the least promising groups, never the best evidence.

---

## Setup

```bash
pip install -r requirements.txt

ollama pull qwen2.5-coder:7b
ollama create idor-hunter -f Modelfile
```

Verify what got baked in:

```bash
ollama show idor-hunter --modelfile
```

The model is a prompt-engineered 7B, not a fine-tune. `num_ctx` is 6144 and
`num_predict` 550; both live in `scanner.py` as `NUM_CTX` and `NUM_PREDICT` and
must match the Modelfile.

## Run

```bash
python scanner.py --har account_a.har --compare account_b.har --scope example.com \
    --id-a 1001 --id-b 1002 --out report.md
```

| Flag | Effect |
| --- | --- |
| `--compare FILE` | Second account. Without it every group is a single exchange. |
| `--scope DOMAIN` | Analyze only this domain and its subdomains, repeatable. Applied to both HARs before pairing, after `DEFAULT_DENYLIST`. An explicit `--scope` entry for an otherwise-denylisted host overrides the denylist for that host. If it excludes everything, the run ends with `0` and a message. |
| `--no-denylist` | Disable `DEFAULT_DENYLIST` (known third-party analytics/ad/marketing hosts). Without this flag those hosts are dropped even if `--scope` is not given at all - see "Capture discipline" below for why that matters. |
| `--id-a`, `--id-b` | Your own account identifiers, repeatable. Needed where the target has no `/me`-style endpoint. Use values of at least three characters; a bare `1` will also match unrelated path segments. Giving the same value to both prints a warning: shared ids cancel out and can never count as cross-account proof. |
| `--only-different` | Skip pairs whose bodies are identical. |
| `--min-severity LOW` | Keep hard negatives in the report too. |
| `--no-cap` | Keep unproven HIGHs at HIGH. Costs precision, buys recall on opaque bodies. |
| `--extra-header NAME` | Forward an additional header, repeatable. |
| `--json FILE` | Machine-readable output including the signal breakdown. |
| `--lang pl` | Polish report body, English `RISK` tags. |
| `--max-endpoints N` | Hard cap, applied after ranking. |
| `--h1-program HANDLE` | Fill `--scope` from a HackerOne program's eligible structured scope (read-only API). Needs `--h1-user` and `$HACKERONE_API_TOKEN` (or `--h1-token-env`). |
| `--draft DIR` | Write one markdown draft per finding that passes the reportability gate (one vulnerability per file). You still review and submit by hand. |
| `--confirm` | **ACTIVE.** One minimal GET as account B against each reportable candidate's URL. Rate-limited, GET-only, stops on third-party PII, never dumps, never submits. Only on programs that allow automated testing, with your own two accounts. |
| `--confirm-header 'Name: value'` | Account B's session header for `--confirm` (e.g. `'Authorization: Bearer ...'`), repeatable. |
| `--rate RPS` | Max requests/second for `--confirm` (and `capture.py`). Set it to the program's cap, e.g. `5` for Hack CERT Polska. Default `3`. |
| `--provider ollama\|openai` | LLM backend. `ollama` (default): local, private, free, offline. `openai`: any OpenAI-compatible API (OpenAI, OpenRouter, a local server). See "Model backend" below. |
| `--api-base URL` | Base URL for `--provider openai`, e.g. `https://openrouter.ai/api/v1`. Default is OpenAI. |
| `--api-key-env NAME` | Env var holding the API key for `--provider openai` (default `IDOR_HUNTER_API_KEY`). Read from the environment, **never** passed on the command line. |
| `--model`, `--ollama-url`, `--workers` | Runtime options. `--model` is the Ollama model, or the API model id for `--provider openai`. |
| `--version` | Print the installed version and exit. |

Exit codes: `0` finished, `1` usage or input, `2` backend or model missing,
`3` every analysis failed.

---

## Model backend

The verdict layer is the one non-deterministic step, and on a 7B it is also the
weakest (see "Model size" below). Two backends share the exact same prompt and
output contract:

**`--provider ollama` (default).** Local, private, free, offline. Evidence never
leaves your machine - the right default for anything you have not cleared for a
third party. Setup as above (`ollama create idor-hunter -f Modelfile`).

**`--provider openai`.** Any OpenAI-compatible `/chat/completions` endpoint. The
same system prompt that the Modelfile bakes into the local model is sent as the
system message, read straight from the Modelfile so the two stay in step. Use
this when the 7B's `UNKNOWN` rate or contract breaks cost you more than the
trade-offs: a frontier model reads the second A/B block reliably, follows the
contract, and writes a usable `MECHANISM`/`POC`.

```bash
# OpenRouter: one key, many models (Claude, GPT, ...). Mirrors Decepticon's
# multi-provider idea with zero extra dependencies - still just `requests`.
export IDOR_HUNTER_API_KEY=sk-or-...
python scanner.py --har a.har --compare b.har --scope example.com \
    --provider openai --api-base https://openrouter.ai/api/v1 \
    --model anthropic/claude-sonnet-4 --id-a 1001 --id-b 1002 --out report.md
```

**The trade-off that matters for bug bounty.** With `--provider openai` the
sanitized evidence (secrets and PII already masked) is sent to a third party.
That is fine for a lab or a program that allows it, and wrong for traffic you
have not cleared to leave your machine. The key is read from the environment,
never the command line, so it does not land in your shell history. Local Ollama
stays the default precisely so the private path is the path of least resistance.

The decision layer is unaffected either way: statuses, id/data overlap and HPP
are measured in Python before any model runs, and the deterministic cap still
downgrades an unproven `HIGH`. A stronger model writes a better `MECHANISM` and
`POC`; it does not get a vote the signals did not already earn.

---

## Capture discipline

The tool is only as good as the pair it gets. A HAR without overlapping URLs
produces `single` groups and guesses.

1. Log in as **account A**. Request the profile endpoint (`/api/v1/me` or
   equivalent) once, so A's own identifiers get harvested — or pass `--id-a`.
2. Browse A's objects and copy the URLs out of the network tab as you go.
3. Log out. Log in as **account B**. Request B's profile endpoint once, or pass
   `--id-b`.
4. Request the **same URLs from history**, not through the UI. The UI
   substitutes B's own ids and destroys the comparison.
5. Export both HARs and run the scanner.

These replays are live requests against the target: stay in scope and only
change or delete objects you created yourself. Never commit HARs — they carry
live session cookies. The scanner masks secrets in the report, but the source
files stay raw, which is why `.gitignore` excludes `*.har`/`*.HAR`.

**Always pass `--scope`.** A browser HAR from a logged-in SPA is mostly
third-party noise - tag managers, ad pixels, session-replay and CDP vendors -
and `DEFAULT_DENYLIST` only catches the common ones. `--scope
yourtarget.com` is still the real scope boundary; forgetting it is how a
500-endpoint HAR turns into a report where 10 of 12 "findings" are Google Ads
and Oracle Infinity instead of the target.

**Harvest or supply real identifiers.** The scanner reads the caller's own id
on its own from three places: a `/me`-style endpoint (now including
`whoami`/`userinfo`/`account`/`profile`), **and the payload of a bearer or
cookie JWT** (decoded before the token is masked - the token itself is never
stored), so a JWT/OIDC app like Juice Shop usually needs no manual ids. If none
of those is present, pass `--id-a`/`--id-b` with your own two accounts' actual
ids. Without either, two accounts filling the same
placeholder test data (same first/last name, same DOB) into the same form
pair up as `match=object` with identical bodies - which looks like a finding
but only proves the tester typed the same thing twice. The report calls this
out explicitly (`no self-identifiers for either account ...`); treat it as
"re-run with real ids", not as "informative but real".

---

## Program rules

Built around the rules of the programs it targets. Read the live policy of your
target first — it overrides this summary.

- [Meta Bug Bounty](https://bugbounty.meta.com/terms/): your own or test
  accounts. If you reach someone else's data, stop, notify Meta, delete it.
  No automated scraping.
- [Google VRP](https://bughunters.google.com/about/rules/google-friends/google-and-alphabet-vulnerability-reward-program-vrp-rules):
  only ever target your own accounts.
- [Hack CERT Polska](https://hack.cert.pl/programs): read the rules (§7) of the
  current edition before relying on anything below. The three points this
  section relies on (own non-domain or test accounts, max 5 req/s, scanner
  output rejected without manual verification) come from a third-party summary
  of the November 2026 edition, not from the current one — verify independently.

---

## Reading the report

Every finding carries `Pairing`, `Signal` and `Confidence`.

- `Pairing: object` - both accounts hit the identical URL. This is the real
  comparison.
- `Pairing: route` - same endpoint, different ids. The model is told to discount
  it.
- `Signal` - measured evidence. Above 4 means B used A's identifier or received
  A's data.
- `Confidence` - derived from the signals, not from the model. The model's own
  number is kept in JSON as `model_confidence` for debugging.

Failures and unparsed verdicts are always reported. They are never folded into
"safe". A `RISK: HIGH` with no supporting signal is never reported as HIGH
either: it is downgraded with a visible `>` line under the heading, and the
header counts how many were capped.

HPP is the one case where a single exchange can legitimately be HIGH: the
duplicated parameter carries the proof inside the request, and the signal block
says so.

A note reading `no self-identifiers for either account (no /me endpoint, no
--id-a/--id-b) - the request bodies are byte-identical ...` means the
`object` pairing and the identical bodies are the *only* evidence - there is
no harvested identifier proving B reached something of A's rather than
reusing the same test input. Confidence is lowered accordingly. Re-run with
`--id-a`/`--id-b` before trusting it either way.

A note reading `the only client-controlled-looking field is a bracketed/array
list position (...)` means the single exchange's sole "identifier" is
something like `items[0]` or `RemoveAtIndex=0` - a position inside the
caller's *own* session-scoped list, not an object id someone else's account
could be substituted into. It is not dismissed automatically (a backend
could still resolve that position against the wrong account), but confidence
is lowered and the report says so explicitly instead of treating the bracket
syntax as if it were a foreign id. This check looks for a real id both in the
path and in the request body (`"companionId": 42`, `CompanionId=8842`) - a
bracket field sitting next to an actual id in either place still counts at
face value, since the discount only applies when the bracket is the *sole*
evidence.

**Redaction.** E-mail addresses become `v***@domain`, validated PESEL numbers
become `<PESEL>`, and this applies to the report body and to the JSON. Endpoint
headings stay raw so the URL is still pasteable into Burp. There is no opt-out
flag yet.

---

## Real bug bounty workflow

**Where it fits.** A 3000-entry HAR after a long manual session, and you want the
40 worth looking at without configuring Autorize.

**Where it does not.** Confirmation. If you can replay by hand or run Autorize,
do that - it answers the question directly instead of ranking hypotheses.

**What pays:** a 200 carrying another user's data on a read, a cross-tenant
write, PII or billing exposure. **What does not:** a 403 that stays 403, public
catalogs, signed S3 URLs, activity feeds scoped by session.

**Before reporting**, confirm manually and include both account ids, the exact
request pair, what the victim loses, and the fact that the tool was passive so
you verified by hand. "200 vs 200, maybe" gets triaged as informative at best.

**Usual false positives:** 404 instead of 403 (existence oracle, not access),
objects public by design, signed URLs with a TTL, feeds returning other users'
activity but only inside your workspace, a single exchange with no second account
(capped to MEDIUM), a pair where both accounts requested their own id
(`Pairing: route`, nothing proven), third-party analytics/ad/marketing hosts
that were never in the program's own scope (`DEFAULT_DENYLIST` drops the
common ones; `--scope` is still the real boundary), two accounts
submitting byte-identical test data to the same form with no harvested
self-ids (`no self-identifiers for either account ...` - supply `--id-a`/`--id-b`),
and a single-account write whose only "identifier" is a bracketed list
position (`items[0]`, `RemoveAtIndex=0`) rather than a global object id.

---

## Why passive by default

Automatic replay would turn this into an ordinary active scanner. That matters
for scope, not taste:

- Under Safe Harbor clauses (Google VRP, Meta Bug Bounty and similar), passive
  analysis of traffic you already generated is uncontroversial. Automated
  re-issuing is a grey zone some programs want declared.
- No replay means no rate limits, no load, no risk of a destructive `DELETE`
  landing twice.
- Two HAR files are the entire input. Nothing to whitelist, nothing to explain.

Replay stays opt-in. Confirmation stays your job.

---

## Active modes (opt-in)

Passive stays the default and the base. The active layer exists so the one
tedious part - capturing two accounts' traffic, then confirming a candidate -
can be automated **without leaving the rules**. Every active path shares the
same backbone: a global rate limiter (`ratelimit.py`), GET-only, in-scope-only,
your own two accounts only, stop on a third party's data, and no auto-submit.
The ceiling is set by the program, not the tool: use these only where the policy
allows automated testing, and set `--rate` to its cap.

**Rate limit.** `--rate RPS` (and `capture.py --rate`) throttle the *combined*
request rate across all workers through a per-host token bucket. Set it to the
program's number - e.g. Hack CERT Polska allows automated tools at **5 req/s**,
so `--rate 5`. Without an explicit cap it defaults to a conservative `3`.

**Auto-capture** (`capture.py`, Playwright). Loads account A from a saved
`storageState`, crawls same-origin in-scope pages **GET-only** while recording
the real object **requests** A's browser issues, then re-requests those exact
URLs as account B (via `fetch` inside B's page, carrying B's own bearer +
cookies) - producing `account_a.har` / `account_b.har`. Replaying A's actual
request URLs (not A's page URLs) is deliberate: on a bearer-token SPA, re-opening
the same *pages* as B makes B's app fetch B's *own* ids, which destroys the
cross-account comparison. A per-request route guard aborts every non-GET,
off-scope or heavy-subresource request and rate-limits the rest. It never types a
password (you supply storageState files), and never submits.

Generate the two auth files once with `login_once.py` (you log in by hand; it
never sees your password). It also snapshots `sessionStorage` into a companion
`<out>.session.json`, because Playwright's `storageState` does not persist it and
some SPAs keep per-session object ids there (Juice Shop's basket id `bid`);
`capture.py` restores it so A's basket request carries a real id instead of
`/rest/basket/NaN`. Both files hold a live session and are git-ignored.

```bash
pip install -r requirements-active.txt && python -m playwright install chromium
# one-time, per account (log in by hand in the window that opens):
python login_once.py --url https://app.example.com --out a.state.json
python login_once.py --url https://app.example.com --out b.state.json
# then capture both accounts headless:
python capture.py --start https://app.example.com --scope example.com \
    --auth-a a.state.json --auth-b b.state.json --rate 5 \
    --out-a account_a.har --out-b account_b.har
```

**Confirm** (`scanner.py --confirm`). After triage, one minimal GET as account B
against each *reportable* candidate, rate-limited, GET-only, redirects off. It
raises `ForeignDataStop` and halts the instant a response carries PII that
belongs to neither of your two accounts - the program rule "if you reach someone
else's data, stop" turned into code. It keeps the overlap proof, never the body.

```bash
python scanner.py --har a.har --compare b.har --scope example.com \
    --id-a 1001 --id-b 1002 --draft drafts/ \
    --confirm --rate 5 --confirm-header "Authorization: Bearer <account-B-token>"
```

**Auto-scope.** `--h1-program HANDLE --h1-user YOU` (token in
`$HACKERONE_API_TOKEN`) fills `--scope` from the program's eligible structured
scope. Read-only metadata; it does not decide whether automation is allowed -
that is still yours to read in the policy.

**Reportability gate + drafts.** `reportability()` is a deterministic 7-check
gate (cross-account proof, real pairing, no false-positive marker, HIGH/MEDIUM,
confidence, IMPACT, POC) - the same idea as a "7-Question Gate". `--draft DIR`
writes one markdown file per passing candidate (one vulnerability per report)
with the checklist, any confirmation result, and a "review and submit by hand"
banner. **Nothing here ever submits a report** - that step stays human, which is
also what HackerOne's own policy on automated tooling requires.

---

## Validation harness

`tests/make_val_har.py` writes a synthetic two-account HAR pair plus a
`truth.json` of expected verdicts. It exists so model changes can be judged on
numbers instead of impressions, and so the pipeline can be exercised without a
live target.

```bash
python tests/make_val_har.py --out-dir val --pairs 10
```

Five categories, ten pairs each by default:

| Category | Shape | Expected |
| --- | --- | --- |
| `cross_read` | A 200 with the victim's email, B 200 with the same body | HIGH |
| `notfound` | A 200, B 404 | MEDIUM |
| `denied` | A 200, B 403 | LOW |
| `public` | Both 200, public fields only, no credentials | LOW |
| `signed` | Pre-signed URL with a TTL, both 200 | LOW |

Each HAR also carries one `/me` request per account, so the identifier-overlap
signal actually fires. Without that the set is not representative and every
`cross_read` scores like a plain 200/200.

Score a run against the truth file:

```bash
python scanner.py --har val/a.har --compare val/b.har --json val/run.json
python tests/score_val.py --truth val/truth.json --run val/run.json
```

The scorer reports, per category, how many pairs landed in each verdict bucket,
plus three headline numbers: `UNKNOWN` rate, HIGH precision (of the HIGHs, how
many were `cross_read`) and contract break rate (answers missing `IMPACT` or
`POC`). It exits `1` when precision drops below `--min-precision` (default 0.6),
so it can gate a model swap in CI.

**HIGH precision here is partly structural.** The cap strips unsupported HIGHs
before scoring, so this number mostly measures the signal layer, not the model.
Read `cross_read` recall at HIGH alongside it: that is what the cap can cost you,
and it is the number `--no-cap` exists to probe.

Treat the harness as a floor, not a benchmark. It proves the pipeline and the
prompt still hold together; it does not measure how good you are at finding bugs
on a real target. Last recorded run, `--pairs 2`: `cross_read` → `HIGH` ×2,
`notfound` → `MEDIUM` ×2, `denied`/`public`/`signed` → `LOW` ×2 each,
`UNKNOWN rate: 0.00`, `HIGH precision: 1.00`, `contract break rate: 0.00`. Two
samples per category is a smoke test, not evidence — re-run with `--pairs 10`
before trusting a model swap.

---

## Differences from the original version

| Area | Original | Now | Why |
| --- | --- | --- | --- |
| Pairing key | query parameter *names* | concrete path + query values | different objects were paired as the same one |
| Dedup cap | 2 per shape, during parse | 2 per object, 40 per route, cap after pairing | the cap dropped the partner |
| Measurement | none, model guessed | status, size, id, data and HPP overlap in Python | a 7B cannot measure reliably |
| Confidence | model self-report | derived from signals | calibration |
| Unknown verdicts | filtered out at MEDIUM | always reported | parse failures vanished |
| Headers | every `x-*` forwarded | allowlist plus `--extra-header` | noise ate the budget |
| Redirects | 302 with no `Location` | `Location` preserved | 302 was unreadable |
| Form bodies | `postData.text` only | `params` rebuilt | Chrome exports forms as params |
| Base64 | no validation | `validate=True` | garbage accepted silently |
| Prompt markers in bodies | could break the template | neutralised | prompt injection |
| Exit codes | documented 2, returned 1 | 2 and 3 implemented | CI could not gate |
| Model lifetime | reloaded between calls | `keep_alive 10m` | speed |
| Repeat runs | every pair re-sent | in-process prompt cache | speed |
| Contract | no impact field | `IMPACT` added | triagers need impact |
| Ordering | HAR order | signal, pairing, method | the tail of the session was cut |
| Unproven HIGH | model's own restraint | capped to MEDIUM in code, visibly | a 7B doesn't reliably self-limit |
| PII in reports | none | e-mail and PESEL redaction in body and JSON | required for Hack CERT, good practice generally |
| Meta/Google traffic | generic GraphQL/JSON assumed | form-GraphQL and `batchexecute` handled explicitly | validated on 243 MB live Meta GraphQL/REST traffic (`Failed: 0`); `batchexecute` tested on synthetic fixtures so far | 
| Third-party noise | `--scope` only | `DEFAULT_DENYLIST` applied before `--scope` (`--no-denylist` opt-out) | forgetting `--scope` flooded reports with analytics/ad vendors |
| Identical A/B payloads | treated as `object` match (`+2` signal) | `SelfIdGap` penalty (`-2` signal, `-0.20` confidence) when no self-ids exist | two accounts submitting identical test data inflated false MEDIUMs |
| Bracketed list positions | scored as a client-controlled identifier like any other | `-1` signal, `-0.15` confidence when it is the *only* evidence on a single exchange | `items[0]`/`RemoveAtIndex=0` select a position in the caller's own list, not a foreign object id |
| First-party telemetry | analyzed like any other first-party endpoint | `DEFAULT_NOISE_PATHS` path filter (`--no-noise-filter` opt-out) | `/logging_client_events`, `/ajax/bz` ate `--max-endpoints` budget without being authorization-relevant |
| Relay internal pv flags | each distinct flag name/value split the group | stripped from `route_key`/`object_key` before pairing | `__relay_internal__pv__*` varies per build/session, not per object |


## Field validation (live traffic)

Validated passively against ~243 MB of live two-account traffic (`--har` + `--compare --only-different`) captured from dedicated test accounts in the **Meta Bug Bounty** program (Instagram web client, mixed REST and Relay/GraphQL endpoints):

- **Stability & throughput:** Parsed and triaged the top 80 endpoint groups across 243 MB of real SPA noise with `0` parser or inference failures (`Failed: 0`).
- **False-positive & privacy controls:** Confirmed that the deterministic cap (`cap_unproven_high`) and secret redaction hold up on live session cookies and GraphQL payloads without leaking credentials into the Markdown report.
- **Concrete takeaways, fixed in 0.3.4:** Live traffic exposed two high-volume noise patterns in large React/Relay apps — client telemetry endpoints (`/logging_client_events`, `/ajax/bz`) consuming `--max-endpoints` budget, now dropped by `DEFAULT_NOISE_PATHS`; and internal Relay feature flags (`__relay_internal__pv__*`) splitting identical GraphQL queries into separate groups, now stripped before pairing.
- **Airline VDP validation (HackerOne):** Filtered a 500-endpoint HAR down to 10 first-party endpoints (`DEFAULT_DENYLIST` dropped 59 third-party analytics/ad requests even without `--scope`), eliminating false `MEDIUM` findings on identical two-account form submissions via `SelfIdGap` and on the single-account variant of the same form (a bracketed list position with no second account to compare against) via `ListIndexOnly`.
- **PortSwigger Web Security Academy validation:** Ran against a captured HAR from the "User ID controlled by request parameter" access-control lab (two accounts, `wiener` and `admin`, browser-driven through the lab's own web UI), confirming correct parsing and pairing of a straightforward path/query-parameter IDOR case end to end, independent of the two live bug bounty data sources above. A sanitized exchange from this run is in [`sample_report.md`](sample_report.md).
- **OWASP Juice Shop — active chain, end to end:** Drove the *active* path on a local Juice Shop (two seeded accounts, `alice` = JWT id `26` and `bob` = JWT id `27`). `login_once.py` → `capture.py` (request-replay, GET-only, rate-limited) → passive detection yielded `CROSS-ACCOUNT PROOF = 1`: `GET /rest/basket/6` (signal 5, *"account B's response contains identifier(s) of A: 26"*). Manual confirmation — one GET to `/rest/basket/6` with bob's bearer — returned HTTP 200 and a basket owned by `UserId: 26`, i.e. bob reading alice's basket. This is the first run where the whole `capture → detect → confirm` chain was exercised against a bearer-token SPA; the fixes it drove (request-replay, sessionStorage restore, shared-resource FP demotion) are in CHANGELOG 0.4.0. Juice Shop is an intentionally vulnerable lab, so this validates the toolchain rather than being a submittable finding. Reproduce with `python live_test.py`.

A full changelog of this release against the previous one lives in
[CHANGELOG.md](CHANGELOG.md).

---

## Tests

```bash
python -m unittest discover -s tests -v
```

No model needed (65 tests). The suite pins down pairing, key building,
filtering, sanitization, decoding, signal scoring, verdict parsing, exit codes,
the cap (`cap_unproven_high`, including that HPP survives it), `--scope`,
manually supplied `--id-a`/`--id-b`, the redaction helpers, Meta/Google
field handling, `DEFAULT_DENYLIST`, `SelfIdGap`, the bracketed/array
list-position discount (`ListIndexOnly`, including its body-id check),
`DEFAULT_NOISE_PATHS`, and the `__relay_internal__pv__*` key stripping.
It also locks the Modelfile few-shots against the real prompt
shape: `test_modelfile_few_shots_match_prompt_shape` fails if a few-shot's
contract block drifts from `scanner.OUTPUT_CONTRACT`, and
`test_modelfile_token_budget` fails if the few-shot history grows enough to
threaten `num_ctx`. Run the suite after every change to the parser, the
pairing logic, or the Modelfile.

The validation harness is the model-facing counterpart: unit tests prove the
pipeline, the harness proves the prompt.

**Current gap:** `--no-cap` and `--only-different` have no dedicated unit test
yet (both are exercised manually in the CHANGELOG's verification notes, not
in `tests/`).

---

## Known limitations

- `DEFAULT_DENYLIST` is a fixed list of common vendors, not a general
  solution: a program-specific third-party integration you don't recognize
  will still get analyzed, same as before. `--scope` remains the real
  boundary; the denylist is defense in depth for the case where it was
  forgotten or under-specified.
- The `no self-identifiers` signal only fires on byte-identical A/B request
  bodies. A tester who varies the placeholder data slightly between accounts
  (different fake first name, say) defeats the heuristic and gets the old
  behavior - this is a floor, not a guarantee.
- The bracketed/array list-position discount (`LIST_INDEX_RE`) recognizes
  `name[N].field` and `RemoveAtIndex=N` shapes specifically. A backend that
  uses a different array convention (e.g. `name.N.field`, or a plain integer
  query param for the same concept) is not covered and still scores like a
  real identifier.
- `BODY_ID_RE` (the body-id check feeding that same discount) matches a key
  literally containing `id`/`Id`/`ID` next to a numeric or UUID-shaped value.
  A field named something else entirely for the same concept (`companionRef`,
  `targetPk`) is not recognized, and the discount still applies even though a
  real identifier may be present under an unrecognized name.
- `DEFAULT_NOISE_PATHS` is a short, fixed list (two paths observed on one
  SPA), the same philosophy and the same limitation as `DEFAULT_DENYLIST`: a
  program-specific telemetry endpoint you don't recognize still gets
  analyzed. `--no-noise-filter` exists for the inverse case - disabling it
  entirely if it ever drops something you wanted to see.
- Pairing by shape is a fallback, not a substitute for real object overlap.
- `harvest_self_ids` reads identity keys from two JSON levels of `/me`-style
  responses, with a regex fallback for truncated bodies. Deeply nested tenants
  need a wider walk.
- Response bodies clip at 900 characters, requests at 1500, `num_ctx` is 6144.
  Very long POC sections can still hit the `num_predict` cap.
- The synthetic harness cannot reproduce a real target's quirks. A model that
  passes it can still be useless on a live program.
- PII redaction recognizes e-mail addresses, date-validated PESEL numbers, and
  nothing else. An 11-digit object id can occasionally pass the checksum and get
  replaced by `<PESEL>` in a body. There is no `--no-redact` yet.
- Redaction leaves endpoint headings raw by design, so a shared report still
  exposes every tested URL and identifier.
- Meta field handling (`form_fields` / Relay GraphQL) has been validated on live two-account traffic, while Google's `batchexecute` parser has been tested against self-authored synthetic fixtures only.
- The model layer is the weak one. See below for how it fails and when to size
  up.

---

## Model size: what the 7B gets wrong, and when to move to 14B

`qwen2.5-coder:7b` is the default because it fits an 8 GB card next to a 6k
context. It is also the layer most likely to produce a plausible wrong answer.
This section is about recognising that and sizing up at the right moment, not
about the signals - those are deterministic and do not care which model runs.

### How the 7B fails

| Symptom | What it looks like | Cause |
| --- | --- | --- |
| Verdict drift | Same exchange, different `RISK` on two runs | Temperature 0.1 is not zero; a 7B flips on thin evidence |
| Second-block blindness | `MECHANISM` describes only account A | Context attention degrades past ~3k tokens |
| Contract breaks | Answer starts with prose, `RISK:` line missing | Instruction following collapses on long prompts |
| Invented headers | `MECHANISM` cites a header absent from the evidence | Pattern completion from the few-shots |
| Unproven HIGH | `RISK: HIGH` on a single exchange with no second account | Model does not reliably follow the "no proof = MEDIUM at most" rule; caught by the cap, not left to the prompt |
| Confidence inflation | `0.9` on a single exchange with an empty body | Model self-report is uncalibrated, which is why the report ignores it |
| Truncated POC | Last numbered step cut mid-word | Hit `num_predict` |
| POC that cannot work | Steps reference a UI element or endpoint that is not there | Hallucinated procedure |

The first four show up as `UNKNOWN` or as findings you cannot reproduce. The
report keeps `UNKNOWN` visible for exactly this reason: a rising count is the
signal that the model, not the target, is the problem. The unproven-HIGH case was
confirmed on a real lab run (own-account request scored HIGH with zero
cross-account evidence) — it is why the cap exists in code rather than only in
the prompt.

### When the 7B is enough

- Single-account triage on a short HAR, where you re-check everything anyway.
- Uniform REST APIs with numeric or UUID identifiers and no nesting.
- English reports.
- You are triaging to decide what to open in Burp, not to write from the output.

### When to move to 14B

- `UNKNOWN` above roughly 10% of analyses on a HAR you know is clean.
- Findings you keep discarding after manual replay - precision, not recall.
- Long GraphQL bodies or deeply nested REST paths, where the 7B loses the
  second block.
- Polish output. Polish tokenises worse and the 7B drops contract lines more
  often.
- You paste the `MECHANISM` or `POC` into a report without rewriting it.

### What 14B costs

| VRAM | Realistic setup |
| --- | --- |
| 8 GB | 7B q4, `num_ctx` 6144. No room for 14B. |
| 12 GB | 14B q4 fits, but `num_ctx` must drop to ~4096 to leave KV room, which starts clipping the A/B pair. |
| 16 GB | 14B q4 at 6144, comfortable. This is the first size where the upgrade is free. |
| 24 GB | 14B q6/q8, or 32B q4. |

Latency roughly doubles to quadruples on a GPU-resident 14B; partial CPU offload
on a 12 GB card is worse than staying on the 7B. Measure before committing.

### How to measure the switch honestly

Do not switch on vibes. Build the harness and run both models against it:

```bash
python tests/make_val_har.py --out-dir val --pairs 10

python scanner.py --har val/a.har --compare val/b.har --json val/seven.json
python scanner.py --har val/a.har --compare val/b.har --json val/fourteen.json \
    --model idor-hunter-14b

python tests/score_val.py --truth val/truth.json --run val/seven.json
python tests/score_val.py --truth val/truth.json --run val/fourteen.json
```

Read the three numbers in this order: `UNKNOWN` rate, `cross_read` recall at
HIGH, HIGH precision, contract break rate. Recall before precision, because the
cap already props precision up. Switch when 14B moves recall or precision without
a matching `UNKNOWN` spike.

### Migration steps

1. `ollama pull qwen2.5-coder:14b`
2. Copy the Modelfile, change `FROM`, keep every `PARAMETER` line identical.
3. `ollama create idor-hunter-14b -f Modelfile.14b`
4. Raise `NUM_CTX` only as far as VRAM allows, keep `NUM_PREDICT` at 550.
5. `python -m unittest discover -s tests -v` - the tests are model-agnostic and
   must stay green.
6. Re-run the harness and compare the numbers above.

Keep both models registered. The 7B stays the fallback for laptops and for
batches where you only want a first pass.

### What does not fix a 7B

- Raising temperature - the failure is attention, not randomness.
- Adding few-shots - every example eats the same context the pair needs.
- A longer system prompt - past a point the 7B starts skipping rules instead of
  following more of them.

---

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| Every group is `single` | HARs do not share URLs | Re-capture following the discipline section. |
| Every group is `route` | Each account only browsed its own ids | Re-request A's URLs while logged in as B. |
| All findings `UNKNOWN` | Model ignores the contract | `ollama show idor-hunter --modelfile`, recreate if the system prompt is missing. |
| `ollama` not found in PowerShell right after install | Terminal's PATH was cached before the installer updated it | Open a new terminal, or refresh `$env:Path` from Machine+User scope in the current session. |
| `python` not found in VS Code's Run button, but Python is installed | The Windows Store Python execution alias is shadowing the real install | Use `py scanner.py ...` (the Python Launcher) instead of `python scanner.py ...`. |
| Exit code 2 | Ollama down or model absent | Start Ollama, run `ollama create`. Note Ollama reports the model as `idor-hunter:latest`; the scanner checks for both forms. |
| Report empty, no findings | Everything scored LOW | Re-run with `--min-severity LOW`. |
| Everything capped to MEDIUM | No signal proves foreign access | Supply `--id-a`/`--id-b`, or use `--no-cap` to see what the model alone said. |
| POC cut mid-sentence | `num_predict` too low for the language | Raise `NUM_PREDICT` and the Modelfile value together. |
| Harness precision low on a known-good model | Truth file and HARs out of sync | Regenerate both with `make_val_har.py`, never edit one alone. |
| Report is mostly Google/Bing/Oracle/Sitecore/analytics findings | `--scope` was not given, and/or `--no-denylist` was passed | Re-run with `--scope yourtarget.com` (repeatable for multiple domains). Check the console for the `[*] Denylist dropped N request(s) ...` line. |
| Endpoint budget burned on telemetry/logging calls | `--no-noise-filter` was passed, or the SPA uses a telemetry path not in `DEFAULT_NOISE_PATHS` | Check the console for the `[*] Noise filter dropped N ...` line; if it's absent and `--max-endpoints` fills with `/logging`-style calls, that path isn't in the fixed list yet. |
| Findings say `no self-identifiers for either account ...` | No `/me`-style endpoint was harvested and `--id-a`/`--id-b` were not supplied | Re-run with `--id-a`/`--id-b` set to your two real test accounts' ids, so the scanner can tell "B reached A's object" from "both accounts got the same test payload". |
| Findings say `the only client-controlled-looking field is a bracketed/array list position ...` | The single-exchange evidence is a `name[0]`/`RemoveAtIndex=0`-style position, not a path id or duplicated parameter | Confirm whether the endpoint has a global id for the item at all; if so, re-test with that id across two accounts instead of relying on this exchange alone. |
## License

MIT - see [LICENSE](LICENSE). Use this tool only against targets you are explicitly authorized to test.
