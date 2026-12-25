# Ai-idor-hunter

Passive HAR analyzer for IDOR and broken access control triage.

Two exported HAR files in, a ranked triage report out. No proxy, no replay, no
traffic to the target. Every prompt pairs the request with the real server
response that came back, and the measurable part of the comparison is computed
in Python before the model sees anything.

> Triage only. Nothing this prints is a confirmed finding until you replay it
> yourself with a second account.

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
        status, sizes, id overlap, email overlap, method
                          |
                  [4] PROMPT  (scanner.py)
        instruction + contract + measured facts + evidence
                          |
                  [5] MODEL  (Ollama, Modelfile)
                  verdict from evidence only
                          |
                  [6] REPORT  (scanner.py)
        ranked markdown, JSON with the signal breakdown
```

**Layer split.** Steps 1-3 and 6 are deterministic Python. Step 5 is the only
non-deterministic part, and it is fed the output of step 3 so it interprets
instead of measuring. If a finding looks wrong, the question is always "which
signal was wrong", never "what did the model feel".

**Why a local model at all.** A parser can tell you that B got 200 on A's
identifier. It cannot tell you whether that is a scoping bug or a public object,
and a rule engine that tries gets unreadable fast. The model writes the
mechanism and the POC; the signals keep it honest.

---

## Components

| Path | Layer | Role |
| --- | --- | --- |
| `scanner.py` | runtime | Parser, pairing, signals, prompt, model call, report. The whole pipeline. |
| `Modelfile` | model | System prompt, decision rules, output contract, six few-shot exchanges. Wraps `qwen2.5-coder:7b`. |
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
| Parse | yes | Drops static assets and `OPTIONS`/`HEAD`, masks bearer tokens, JWTs and session cookies, forwards an allowlist of headers, decodes base64 bodies, rebuilds form posts, keeps `Location`. |
| Key | yes | Builds a masked `route_key` and a concrete `object_key` per exchange. |
| Pair | yes | Matches the same object across accounts. Falls back to the same shape, flagged as weaker. |
| Signal | yes | Counts status, body size, whether B used A's identifier, whether B received A's data, whether the method writes. |
| Prompt | yes | Instruction, contract, signal block, sanitized evidence. Clipped and marker-neutralised. |
| Model | no | Returns `RISK`, `CONFIDENCE`, `PARAMETER`, `MECHANISM`, `IMPACT`, `POC`. |
| Report | yes | Sorts by evidence, writes markdown and optional JSON, keeps failures and unparsed verdicts visible. |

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
python scanner.py --har account_a.har --compare account_b.har --out report.md
```

| Flag | Effect |
| --- | --- |
| `--compare FILE` | Second account. Without it every group is a single exchange. |
| `--only-different` | Skip pairs whose bodies are identical. |
| `--min-severity LOW` | Keep hard negatives in the report too. |
| `--extra-header NAME` | Forward an additional header, repeatable. |
| `--json FILE` | Machine-readable output including the signal breakdown. |
| `--lang pl` | Polish report body, English `RISK` tags. |
| `--max-endpoints N` | Hard cap, applied after ranking. |

Exit codes: `0` finished, `1` usage or input, `2` Ollama or model missing,
`3` every analysis failed.

---

## Capture discipline

The tool is only as good as the pair it gets. A HAR without overlapping URLs
produces `single` groups and guesses.

1. Log in as **account A**. Request the profile endpoint (`/api/v1/me` or
   equivalent) once, so A's own identifiers get harvested.
2. Browse A's objects and copy the URLs out of the network tab as you go.
3. Log out. Log in as **account B**. Request B's profile endpoint once.
4. Request the **same URLs from history**, not through the UI. The UI
   substitutes B's own ids and destroys the comparison.
5. Export both HARs and run the scanner.

Never commit HARs. They carry live session cookies. The scanner masks them in
the report, but the source files stay raw, which is why `.gitignore` excludes
`*.har`.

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
"safe".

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
activity but only inside your workspace.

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

Treat the harness as a floor, not a benchmark. It proves the pipeline and the
prompt still hold together; it does not measure how good you are at finding
bugs on a real target.

---

## Differences from the original version

| Area | Original | Now | Why |
| --- | --- | --- | --- |
| Pairing key | query parameter *names* | concrete path + query values | different objects were paired as the same one |
| Dedup cap | 2 per shape, during parse | 2 per object, 40 per route, cap after pairing | the cap dropped the partner |
| Measurement | none, model guessed | status, size, id and email overlap in Python | a 7B cannot measure reliably |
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

---

## Tests

```bash
python -m unittest discover -s tests -v
```

No model needed. The suite pins down pairing, key building, filtering,
sanitization, decoding, signal scoring, verdict parsing and exit codes. Run it
after every change to the parser or the pairing logic.

The validation harness is the model-facing counterpart: unit tests prove the
pipeline, the harness proves the prompt.

---

## Known limitations

- Pairing by shape is a fallback, not a substitute for real object overlap.
- `harvest_self_ids` reads identity keys from two JSON levels of `/me`-style
  responses. Deeply nested tenants need a wider walk.
- Response bodies clip at 900 characters, requests at 1500, `num_ctx` is 6144.
  Very long POC sections can still hit the `num_predict` cap.
- The synthetic harness cannot reproduce a real target's quirks. A model that
  passes it can still be useless on a live program.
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
| Confidence inflation | `0.9` on a single exchange with an empty body | Model self-report is uncalibrated, which is why the report ignores it |
| Truncated POC | Last numbered step cut mid-word | Hit `num_predict` |
| POC that cannot work | Steps reference a UI element or endpoint that is not there | Hallucinated procedure |

The first four show up as `UNKNOWN` or as findings you cannot reproduce. The
report keeps `UNKNOWN` visible for exactly this reason: a rising count is the
signal that the model, not the target, is the problem.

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

Read the three numbers in this order: `UNKNOWN` rate, HIGH precision, contract
break rate. Recall is the least interesting - a model that labels everything
HIGH has perfect recall and no value. Switch when 14B moves precision without a
matching `UNKNOWN` spike.

### Migration steps

1. `ollama pull qwen2.5-coder:14b`
2. Copy the Modelfile, change `FROM`, keep every `PARAMETER` line identical.
3. `ollama create idor-hunter-14b -f Modelfile.14b`
4. Raise `NUM_CTX` only as far as VRAM allows, keep `NUM_PREDICT` at 550.
5. `python -m unittest discover -s tests -v` - the tests are model-agnostic and
   must stay green.
6. Re-run the harness and compare the three numbers above.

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
| All findings `UNKNOWN` | Model ignores the contract | `ollama show idor-hunter --modelfile`, recreate if the system prompt is missing. |
| Exit code 2 | Ollama down or model absent | Start Ollama, run `ollama create`. |
| Report empty, no findings | Everything scored LOW | Re-run with `--min-severity LOW`. |
| POC cut mid-sentence | `num_predict` too low for the language | Raise `NUM_PREDICT` and the Modelfile value together. |
| Harness precision low on a known-good model | Truth file and HARs out of sync | Regenerate both with `make_val_har.py`, never edit one alone. |