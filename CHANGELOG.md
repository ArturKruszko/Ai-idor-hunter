# Changelog

## [0.3.4] - 2026-12-25

Prompted by the earlier live-traffic validation against the Meta Bug Bounty
program: two high-volume noise patterns in large React/Relay SPAs were
observed and documented, but never actually fixed in code. Also closes a gap
found while reviewing 0.3.3: the bracket/array-index discount only looked
for a real object id in the URL path, not in the request body, where plenty
of modern APIs put it instead.

### Added

- `scanner.py`: `DEFAULT_NOISE_PATHS` plus a path-based filter in
  `build_exchange()` - drops first-party client-telemetry endpoints
  (`/logging_client_events`, `/ajax/bz`) that were consuming
  `--max-endpoints` budget without being authorization-relevant. Unlike
  `DEFAULT_DENYLIST` (a host-based rule) this matches on path, since
  telemetry endpoints live on the target's own domain and no host rule can
  reach them. `NOISE_HITS` counts drops and `main()` prints a one-line
  summary, same shape as the denylist one; `--no-noise-filter` disables it.
- `scanner.py`: `build_keys()` now strips any query parameter whose *name*
  starts with `__relay_internal__pv__` before computing `route_key` and
  `object_key`. These internal Relay feature flags carry a per-build,
  per-feature suffix in the name itself (not just the value), so they
  couldn't be listed in `VOLATILE_QUERY` (an exact-name set); left alone,
  they split otherwise-identical GraphQL queries into separate groups.
- `scanner.py`: `BODY_ID_RE` - a numeric/UUID value under an id-looking key
  in a JSON or form-encoded request body (`"companionId": 42`,
  `CompanionId=8842`). The bracket/array-index discount (`LIST_INDEX_RE`,
  0.3.3) only checked the URL path for a real object id; a request with the
  bracket field *and* a real id in the body was still getting discounted as
  if the bracket were the only evidence. The check now looks at both.
- `tests/test_scanner.py`: 6 new tests - `NoiseFilter` (default-on, hit
  counting, doesn't touch the real target, off-by-default module state),
  one `Pairing` test for the Relay-flag fix, one `ListIndexOnly` test for
  the body-id fix. 38 tests total, up from 32 in 0.3.3.

## [0.3.3] - 2026-12-25

A follow-up to 0.3.2, prompted by a closer look at the same VDP run: the
profile companion form has a single-account variant of the finding
`SelfIdGap` already covers, where the only "identifier" in the request is a
bracketed list position rather than anything self-id-based can catch.

### Added

- `scanner.py`: `LIST_INDEX_RE` plus a `compute_signals` check for
  single-exchange groups - when the *only* client-controlled-looking field is
  a bracketed/array list position (`items[0].field`, `RemoveAtIndex=0`) and
  no numeric/UUID id is present anywhere else in the path, that is a position
  inside the caller's own session-scoped list, not a global object id. A lone
  POST with no second account to compare against was being scored MEDIUM
  purely because of the bracket syntax. `-1` signal, `-0.15` confidence, and
  an explicit note instead of silence. A duplicated parameter (HPP) or a real
  path id next to the bracket field still counts at face value - this only
  discounts the case where the bracket is the *sole* evidence.
- `tests/test_scanner.py`: 4 new tests (`ListIndexOnly`: bracket-only field is
  flagged and discounted, the note is absent with a real path id or without
  bracket syntax, HPP still wins over it). 32 tests total, up from 28 in 0.3.2.

## [0.3.2] - 2026-12-25

Prompted by a real run against a public airline VDP on HackerOne:
a 500-endpoint HAR produced 12 MEDIUM findings, of which only 2 touched
first-party infrastructure at all, and both of those turned out to share one
root cause below. The other 10 were third-party analytics/ad vendors that
were never in the program's scope to begin with.

### Added

- `scanner.py`: `DEFAULT_DENYLIST`, a built-in list of common third-party
  analytics/marketing/ad hosts (Google tag manager/analytics/ads, Bing ads,
  Meta, TikTok, LinkedIn, Pinterest, Criteo, Oracle Infinity, Decibel
  Insight, Sitecore Cloud, Hotjar/Clarity/FullStory/Mouseflow, and a few
  more). Applied in `in_scope()` *before* `--scope`, so it works even when a
  researcher forgets `--scope` entirely - which is what happened in the
  VDP test run: `--scope` was never passed, and 10 of the 12 "findings" were
  Google/Bing/Oracle/Decibel/Sitecore traffic the scanner should never have
  analyzed as a target. An explicit `--scope` entry for a denylisted host
  still overrides the denylist (the researcher said so on purpose); `--no-denylist`
  disables it outright. `DENYLIST_HITS` counts what got dropped and `main()`
  prints a one-line summary (top hosts, with counts) instead of staying silent.
- `scanner.py`: a new `compute_signals` note, `no self-identifiers for either
  account (...)`, fires when a pair is matched as `object` purely because
  **both accounts sent byte-identical request bodies**, with no `/me`-style
  self-id harvested and no `--id-a`/`--id-b` supplied. This is exactly what
  the VDP's two form endpoints (an OTP request and a profile companion form)
  looked like: a tester fills the same placeholder name/DOB into both accounts'
  forms (or an enrollment-flow token is not account-bound at all), so the two
  requests are identical for a reason that has nothing to do with authorization.
  The object match alone used to be enough to earn `+2` signal and feed into the
  `match == "object"` cap-bypass path indirectly via score; it is now also
  `-2` signal and `-0.20` confidence, and the gap is surfaced in the report
  instead of silently inflating a MEDIUM. Supplying real `--id-a`/`--id-b`
  (or a `/me`-style endpoint) removes the note, because then the scanner can
  actually tell "B requested A's object" from "both typed the same test data".
- `tests/test_scanner.py`: 8 new tests (`Denylist`: default-on, hit counting,
  `--scope` override, doesn't touch the real target, off-by-default module
  state for tests that bypass `main()`; `SelfIdGap`: note fires on identical
  payload with no self_ids, is absent once self_ids or differing payloads are
  present).

### Why this, not a fine-tune or a bigger model

The model layer was not the problem here - it was told exactly what it was
given (identical bodies, no ownership signal) and said so in its own
`MECHANISM` text for the OTP endpoint finding. The signal layer was silent about
the gap, and the parser was never told about the third-party hosts at all.
Both are deterministic-layer fixes, consistent with the project's existing
design split (`scanner.py` measures, the model interprets).

## [0.3.0] - 2026-12-24

This release is a correctness pass over `0.2.0`, found by re-reading and
re-running the pipeline end-to-end (fake-Ollama harness plus the full unit
suite), not by adding new scanner behavior beyond one safety warning.

### Added

- `tests/test_scanner.py`: 8 new tests. `Cap` covers `cap_unproven_high`
  directly (downgrades an unproven HIGH, keeps a proven one, keeps HPP,
  leaves non-HIGH alone). `ManualIds` covers `--id-a`/`--id-b` being OR'd
  onto `self_ids` before pairing, and the new `shared_ids()` helper.
  `Contract` gained `test_modelfile_few_shots_match_prompt_shape` and
  `test_modelfile_token_budget` (see Fixed, below) - the previous
  `[Unreleased]` note claiming no coverage for `--scope`, redaction or
  Meta/Google key building was wrong: those already had tests
  (`test_scope`, `test_report_redacts_*`, `test_meta_form_graphql`,
  `test_google_batchexecute`); only the cap, `--no-cap`'s underlying
  function, and `--id-a`/`--id-b` were actually missing coverage.
- `scanner.py`: `shared_ids()` plus a startup warning when `--id-a` and
  `--id-b` share a value - shared ids cancel out in the cross-account
  signal and would otherwise silently prevent a true positive from ever
  scoring as proof.

### Fixed

- **Prompt-shape mismatch between the Modelfile few-shots and the real
  inference prompt.** `scanner.build_prompt()` always sends
  `instruction + OUTPUT_CONTRACT + SIGNALS`, in that order, but all eight
  few-shots went straight from a one-line instruction to `### SIGNALS`
  with no contract block in between - the model had never seen, in
  context, the exact shape of input it gets at inference time. Every
  few-shot now carries the literal `OUTPUT_CONTRACT` text in that
  position. The instruction line itself stays short on purpose (the full
  wording and decision rules already live in the SYSTEM prompt); this is
  now a documented trade-off, checked by
  `test_modelfile_few_shots_match_prompt_shape`, not an unmarked gap.
  Verified this does not blow the context budget:
  `test_modelfile_token_budget` asserts system+history stays under
  `NUM_CTX - NUM_PREDICT - 1500` (measured ~3850 of 6144 tokens after the
  fix, versus ~3120 before).
- `Modelfile`: header comment said "Three of the few-shots are A/B pairs";
  counted them - it's four (`pair_read`, `pair_403`, `pair_notfound`,
  `pair_public`). Comment corrected.
- `README.md`: the Tests section's "Current gap" note was stale and
  overclaimed a lack of coverage for `--scope`, redaction and Meta/Google
  handling that already existed, while actually missing coverage for the
  cap and `--id-a`/`--id-b` went unmentioned. Corrected to match what
  `tests/test_scanner.py` actually covers.

## [0.2.0] - 2026-12-23

Baseline for this release is the project as it stood on GitHub (`0.1.0`,
first public upload). That version did not fully run: the dataset generator
crashed on import, and the scanner's own preflight check failed against a
correctly registered Ollama model. `0.2.0` is the first version that runs
end-to-end and has been validated against a ground-truth test harness.

### Added

- `tests/test_scanner.py`: unit tests covering pairing, key building,
  filtering, sanitization, decoding, signal scoring, verdict parsing and exit
  codes. No Ollama required. Meta/Google field handling is not covered yet.
- `tests/make_val_har.py` + `tests/score_val.py`: a synthetic two-account
  HAR + ground-truth harness (`cross_read`, `notfound`, `denied`, `public`,
  `signed`) that scores a real scanner run for UNKNOWN rate, HIGH precision
  and contract-break rate.
- `__version__` in `scanner.py` and a `--version` flag.
- `--no-cap` to keep unproven HIGHs at HIGH, for recall on opaque bodies.
- `cap_reason` on every capped finding: a `>` line under the report heading, a
  counter in the header, and a field in the JSON. The downgrade is never silent.
- `pair_scoped` dataset family: same route, different ids, different bodies,
  correctly scoped. Teaches that different bodies alone are not a finding.
- `--val-min-per-class` for the generator, plus `val_high_families` and
  `val_high_thin` in `stats.json` with a console warning.

### Changed

- `scanner.py`: added `--scope DOMAIN` (repeatable) to restrict analysis to
  given domains/subdomains, applied to both HARs before pairing, and
  `--id-a`/`--id-b` (repeatable) so account identifiers can be supplied
  manually where a service has no `/me`-style endpoint.
- `scanner.py`: added handling for two real-world API shapes instead of
  generic GraphQL/JSON assumptions — Meta's form-encoded GraphQL
  (`fb_api_req_friendly_name`, `doc_id`) and Google's `batchexecute`
  (`rpcids`), with secret/volatile fields (`fb_dtsg`, `_reqid`, `f.sid`, ...)
  stripped before pairing and Google's `/u/<n>/` account-index segment
  normalized so the same user on a different "slot" still pairs.
- `scanner.py`: `harvest_self_ids()` walks two JSON levels and accepts only
  identity-shaped keys, with a regex fallback for truncated bodies. A browsed
  foreign object can no longer masquerade as the caller's own identity.
- `scanner.py`: duplicated query parameters are now a first-class signal
  (`duplicated_params()`), because the proof travels inside a single request.
  `duplicated parameter` is accepted as a cap proof prefix.
- `scanner.py`: `is_pesel()` validates month range and day before the
  checksum, so ordinary 11-digit ids survive redaction.
- `scanner.py`: redaction now applies to the model text and the evidence
  blocks only. Endpoint headings stay raw so URLs remain pasteable.
- `Modelfile`: HIGH decision rule now requires actual cross-account evidence,
  not just "a client-controlled identifier reached an authenticated endpoint".
  A single exchange with an identifier and no proof of foreign ownership is
  capped at MEDIUM. HPP is the documented exception.
- `Modelfile`: few-shot set grown from six to eight. Added a signed-URL example
  with `PARAMETER: NONE`, an empty-`{}`-body example, and a paired
  identical-but-public object → LOW example to balance the earlier bias toward
  reading identical bodies as HIGH. HPP moved last, closest to the output.
- `Modelfile`: signal blocks in the few-shots now carry the `bytes` line and
  the `duplicated parameter` wording the scanner actually emits.
- `generate_dataset.py`: 9 single-exchange HIGH families downgraded to MEDIUM
  to match the Modelfile rule above, and family names realigned to shape and
  label (`pair_*`, `single_*`, `low_*`, `medium_*`, `hpp`). This changes the
  label distribution significantly (HIGH drops from the majority class to a
  small minority) — review before using this data for fine-tuning.
- `generate_dataset.py`: `add_sizes()` measures the response body per side
  instead of the whole block, so the `bytes` line means what it says.

### Fixed

- `scanner.py`
  - `preflight()` rejected a valid model because Ollama reports it as
    `idor-hunter:latest`; now checks both the tagged and bare name.
  - `pair_exchanges()` could double-use or mis-pair exchanges because exact
    `object_key` matches were not all resolved before falling back to the
    weaker shape-based (`route_key`) match. Rewritten to match all exact
    pairs first, using index tracking so a B exchange is used at most once.
  - Signals were computed *after* `--max-endpoints` truncation, so capping
    could discard the highest-signal endpoints before they were scored.
    Signal computation now runs before ranking/capping.
  - Single (unpaired) exchanges never got signal notes computed at all.
  - "Owned identifier" matching had a false-positive: short numeric IDs like
    `"1"` could match substrings inside unrelated text (e.g. `HTTP/1.1`).
    Matching is now scoped to the B request's path/query/body only, and
    excludes IDs both accounts share.
  - `parse_verdict()` guessed a risk level from prose if no `RISK:` line was
    found, so phrases like "this is not HIGH" could be misread as HIGH.
    Now only an exact `RISK:` line is trusted; anything else is `UNKNOWN`.
  - `ID_SEGMENT` matching treated long hyphenated words (e.g.
    `notification-settings`) as object identifiers. Long segments now
    require a digit unless they are numeric or UUID-shaped.
  - `--min-severity LOW` was silently ignored; `write_markdown()` always
    dropped LOW-risk findings regardless of the flag.
  - `EXTRA_HEADERS` was never cleared between `main()` calls, leaking headers
    from a previous run.
  - The cap downgraded the verdict but left the model's own `RISK: HIGH` line
    in the report body, and logged the reason somewhere the reader could not
    see it.
- `generate_dataset.py`
  - Crashed on every run (`ValueError: too many values to unpack`) because
    family-builder functions returned 4-tuples while `build_rows()` expected
    3-tuples; `high_pair_read` additionally mixed signal text into the
    model's answer. Standardized all families on a 4-tuple `Sample` type.
  - Prompt template had no slot for the `SIGNALS` block the real scanner
    always sends; `render_prompt()` now mirrors `scanner.build_prompt()`.
  - `to_instruction()` split the prompt on the wrong anchor once the
    `SIGNALS` block was added, corrupting every exported instruction/input
    pair. Fixed to split on the shared `CONTRACT` text.
  - Several single-exchange families referenced "account B ..." in their
    signals despite having no B exchange.
  - The HPP family was labelled HIGH with a signal wording the cap did not
    recognize, so training data taught a verdict production would override.
- `Modelfile`
  - The pasted file had trailing chat/explanation text appended after the
    last few-shot example, which breaks `ollama create`. Removed.
  - The DELETE few-shot was labelled HIGH while the answer said MEDIUM.
  - `num_predict` did not match the scanner's request. Both are 550 now.

### Security

- Response bodies are scrubbed for tokens and credentials, not just requests.
- `password=`-style and `client_secret=`-style form fields are masked.
- The final report and the JSON pass through `redact()`, which masks e-mail
  addresses and checksum-validated PESEL numbers.
- `.gitignore`: HAR exports are excluded because they carry live session
  cookies.

### Known limitations

- Leak detection only recognizes e-mail addresses, PESEL numbers, and IDs
  supplied via `--id-a`/`--id-b`.
- Redaction leaves endpoint headings raw, so a shared report still exposes
  every tested URL and identifier. There is no `--no-redact` yet.
- Meta and Google field handling has been tested against self-authored
  synthetic requests only, not real traffic from those services.
- No real bug bounty program traffic has been tested end-to-end yet.
- Secret masking is pattern-based; review a report before sharing it.

## [0.1.0] - 2026-12-20

First public version. Established the overall design (passive HAR parsing,
two-account pairing, deterministic signals, local LLM via Ollama, dataset
generator for future fine-tuning) but did not run end-to-end: the dataset
generator raised an exception on import, and the scanner's preflight check
could not recognize a correctly registered model.
