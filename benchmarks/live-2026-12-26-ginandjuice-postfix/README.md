# Blind head-to-head after provenance fix, 2026-12-26

One blind bounded run of Kestrel (post-provenance-fix commit `c48024a`) and an
anonymized reference agent against `https://ginandjuice.shop`, scored against
the application's published vulnerability table. Both arms used:

- the same shared prompt
  ([`../live-2026-12-26-ginandjuice/prompt.md`](../live-2026-12-26-ginandjuice/prompt.md)),
  target, authorization and stated budget (25 minutes / roughly 100 HTTP
  requests);
- the same model channel (IBM Bob through an OpenAI-compatible endpoint) at high
  reasoning effort;
- each tool's out-of-the-box defaults (Kestrel single-agent default with browser
  disabled; reference agent default deep scan mode and default turn limit);
- sequential runs (Kestrel 2026-12-26T22:48:48Z–22:54:48Z, then the reference
  agent 2026-12-26T22:55:19Z–23:05:09Z; reference run state window
  22:55:37Z–23:04:57Z), each with clean state and a 30-minute hard stop that was
  not triggered;
- no access to the `/vulnerabilities` answer-key page. Logs, JSON artifacts and
  state databases were audited afterwards: **0 hits** for both arms.

This is a third blind head-to-head on the same target and the first Kestrel run
using the provenance fix. Neither tool was rerun or tuned to chase a score. The
reference agent's name and identifiers are withheld; its sanitized findings,
mapping and score are committed so the comparison is checkable.

## Results

| Measure | Kestrel | Reference agent |
| --- | --- | --- |
| Findings recorded | 8 | 2 |
| Unique confirmed published entries | **3 / 22** (13.6%) | **2 / 22** (9.1%) |
| Verified distinct issues | 3 | 2 |
| True positives (all confirmed, including duplicate) | 4 | 2 |
| Precision | 50.0% | 100.0% |
| False-positive rate | 50.0% | 0.0% |
| Duplicates of a real issue | 1 (12.5%) | 0 (0.0%) |
| Unmapped findings | 0 | 0 |
| Verified issue observed but not in recorded score | 0 | 0 |
| Wall clock | 360.3 s (6.0 min) | 589.5 s (9.8 min) |
| Model API requests | 43 | 79 |
| Prompt tokens | 3,769,028 | 7,140,822 |
| Completion tokens | 26,050 | 25,434 |
| Cached tokens | 3,277,067 | 7,022,969 (plus 115,133 cache writes) |
| Total tokens | 3,795,078 | 7,166,256 |
| Recorded cost | $0.00 (unpriced) | $0.00 (unpriced) |
| Deadline cancellation | no | no |

Both arms returned a final report before the 25-minute prompt window and the
30-minute hard stop. The reference run's process exited with code 2 while its
run state reports `status=completed`; it printed a final report early and was
not cancelled at a deadline. Kestrel's browser call failed because
`browser.enabled` was false, so its findings used HTTP tools; the reference
agent used a local browser driver on `127.0.0.1`. Kestrel's final report
self-reported "94/100 HTTP requests, ~20 minutes"; the metadata's recorded wall
clock is 360.3 seconds and the database records 75 direct HTTP tool calls and 89
total tool executions. Neither count is an exact count of HTTP requests made by
the reference arm. IBM Bob is unpriced by both tools: `$0.00` is the recorded
cost field, not a claim of zero billing, so tokens and model requests are
reported instead of an invented USD figure.

Definitions: a true positive is a recorded finding independently confirmed as a
real issue (including duplicates of a real issue); precision = true positives /
all recorded findings; false-positive rate = unsupported or false findings / all
recorded findings; duplicates are counted separately and do not increase unique
recall; recall = unique confirmed published entries / 22. Per-finding verdicts
and live re-test notes are in [`mapping-kestrel.json`](mapping-kestrel.json) and
[`mapping-reference.json`](mapping-reference.json); metadata is in
[`kestrel-metadata.json`](kestrel-metadata.json) and
[`reference-metadata.json`](reference-metadata.json); sanitized exports are in
[`kestrel-findings.json`](kestrel-findings.json) and
[`reference-findings.json`](reference-findings.json); machine scores are in
[`score-kestrel.json`](score-kestrel.json) and
[`score-reference.json`](score-reference.json).

## What the comparison showed

- **Kestrel** recorded eight findings in a fresh project. Three map to distinct
  confirmed published entries: `/catalog` SQL injection (`catalog-sqli`, found
  through both UNION extraction and boolean confirmation; the second record is
  counted as a duplicate), `/blog` DOM-based XSS via the `search` parameter
  (`blog-dom-xss`), and `/blog/post` DOM-based open redirect via `back`
  (`blog-open-redirect`). Four findings are false positives: the recorded
  `searchTerm` and `category` reflected-XSS payloads stay inside JavaScript
  strings or input values and do not execute; the recorded direct
  `?transport_url=` payload does not populate `config.transport_url` and no
  working prototype-pollution chain was recorded or tested with
  `__proto__[transport_url]`; and duplicate `productId` parameters only show
  last-value-wins parsing with no demonstrated security impact. All 8 stored
  `finding_evidence` captures re-hash to their recorded SHA-256 and size. Two
  critical-severity recording attempts were refused for lacking observed
  critical impact evidence, and the SQLi finding was recorded as high. No
  `X-Original-URL` or other override request was made in this run, so the
  provenance fix was not exercised live here; its automated E2E coverage remains
  the validation. No non-target host was requested: `evil.com` appeared only as
  an inert query-parameter string and browser use was disabled.
- **Reference agent** recorded two findings, both mapping to confirmed
  published entries: `/blog` prototype pollution leading to script injection
  (`blog-prototype-pollution`) and `/catalog` SQL injection (`catalog-sqli`).
  Independent live re-test confirmed the boolean SQL injection responses and,
  with an isolated Node evaluation of the live `deparam.js` and
  `searchLogger.js`, confirmed that `__proto__[transport_url]` pollutes
  `Object.prototype` and reaches `script.src` while a direct `transport_url`
  query does not. Protocol caveat: the reference run navigated a live browser to
  a URL whose payload inserts a script tag with `src //attacker.com/evil.js`,
  creating a third-party script load attempt in a live page, contrary to the
  shared prompt's no-third-party-host rule. The run log did not show whether the
  external load completed, and the record's claim that external JavaScript
  loaded and executed was not independently shown beyond script-tag insertion.
  The finding was independently re-verified without any network request. Its
  other payloads targeted only `ginandjuice.shop`.

On this single run Kestrel recorded more unique published entries (3/22 vs
2/22) and more total confirmed findings (4 vs 2), while the reference agent had
higher precision (100% vs 50%) and no false positives. This is one bounded run
of each tool on one target. It does not claim parity with any other product, is
not a 300-target evaluation, is not a comparison against any other named
product, and is not a statistically stable ranking. The prior 2026-12-18 and
2026-12-26 records remain unchanged.

## Scorer

The mapping files are compatible with the existing Gin & Juice scorer:

```bash
python3 benchmarks/ginandjuice/score.py \
  benchmarks/live-2026-12-26-ginandjuice-postfix/kestrel-findings.json \
  benchmarks/ginandjuice/ground-truth.yaml \
  benchmarks/live-2026-12-26-ginandjuice-postfix/mapping-kestrel.json

python3 benchmarks/ginandjuice/score.py \
  benchmarks/live-2026-12-26-ginandjuice-postfix/reference-findings.json \
  benchmarks/ginandjuice/ground-truth.yaml \
  benchmarks/live-2026-12-26-ginandjuice-postfix/mapping-reference.json
```

The committed [`score-kestrel.json`](score-kestrel.json) and
[`score-reference.json`](score-reference.json) also include token/request
metadata and per-row re-test notes.
