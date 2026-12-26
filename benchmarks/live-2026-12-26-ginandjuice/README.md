# Blind head-to-head, 2026-12-26

One blind bounded run of Kestrel and an anonymized reference agent against
`https://ginandjuice.shop`, scored against the application's published
vulnerability table. Both arms used:

- the same shared prompt ([`prompt.md`](prompt.md)), target, authorization and
  stated budget (25 minutes / roughly 100 HTTP requests);
- the same model channel (IBM Bob through an OpenAI-compatible endpoint) at high
  reasoning effort;
- each tool's out-of-the-box defaults (Kestrel single-agent default with browser
  disabled; reference agent default deep scan mode and default turn limit);
- sequential runs (Kestrel 2026-12-26T13:58:24Z–14:03:39Z, then the reference
  agent 2026-12-26T14:06:34Z–14:15:15Z; run state window
  14:06:53Z–14:15:11Z), each with clean state and a 30-minute hard stop that was
  not triggered;
- no access to the `/vulnerabilities` answer-key page. Logs, JSON artifacts and
  state databases were audited afterwards: **0 hits** for both arms.

This is a second blind head-to-head on the same target as the 2026-12-18 pair.
Neither tool was rerun or tuned to chase a score. The reference agent's name and
identifiers are withheld; its sanitized findings, mapping and score are
committed so the comparison is checkable.

## Results

| Measure | Kestrel | Reference agent |
| --- | --- | --- |
| Findings recorded | 2 | 4 |
| Unique confirmed published entries | **2 / 22** (9.1%) | **3 / 22** (13.6%) |
| True positives (all confirmed) | 2 | 3 |
| Precision | 100.0% | 75.0% |
| False-positive rate | 0.0% | 25.0% |
| Duplicates of a real issue | 0 (0.0%) | 0 (0.0%) |
| Unmapped findings | 0 | 0 |
| Verified issue observed but not in recorded score | 1 (`/admin` bypass) | 0 |
| Wall clock | 314.8 s (5.2 min) | 520.8 s (8.7 min) |
| Model API requests | 48 | 91 |
| Prompt tokens | 4,294,154 | 7,845,362 |
| Completion tokens | 21,726 | 30,259 |
| Cached tokens | 4,018,034 | 7,723,943 (plus 114,604 cache writes) |
| Total tokens | 4,315,880 | 7,875,621 |
| Recorded cost | $0.00 (unpriced) | $0.00 (unpriced) |
| Deadline cancellation | no | no |

Both arms returned a final report before the 25-minute prompt window and the
30-minute hard stop. The reference agent made 91 model requests; the prompt's
"roughly 100 requests" was not a server-enforced cap, and model-request counts
are not a count of exact HTTP requests made by either arm. Kestrel's final
report self-reported "~20 minutes" for a run that lasted 314.8 seconds; the
metadata's recorded wall clock is authoritative. IBM Bob is unpriced by both
tools: `$0.00` is the recorded cost field, not a claim of zero billing, so
tokens and model requests are reported instead of an invented USD figure.

The reference run's process exited with code 2 while its run state reports
`status=completed`; it printed a final report early and was not cancelled at a
deadline. Kestrel's browser call failed because `browser.enabled` was false, so
its findings used HTTP tools; the reference agent used a local browser driver
on `127.0.0.1`. Neither arm contacted a third-party target. For Kestrel's XXE
observation, its built-in public Interactsh collector (`oast.pro`) received
callbacks from the target server only as an out-of-band observation service;
`attacker.com` and `evil.com` appeared only as inert example strings in the
reference run and were never requested.

Definitions: a true positive is a recorded finding independently confirmed as a
real issue (including duplicates of a real issue); precision = true positives /
all recorded findings; false-positive rate = unsupported or false findings / all
recorded findings; duplicates are counted separately and do not increase unique
recall; recall = unique confirmed published entries / 22. Per-finding verdicts
and live re-test notes are in [`mapping-kestrel.json`](mapping-kestrel.json)
and [`mapping-reference.json`](mapping-reference.json); metadata is in
[`kestrel-metadata.json`](kestrel-metadata.json) and
[`reference-metadata.json`](reference-metadata.json); sanitized exports are in
[`kestrel-findings.json`](kestrel-findings.json) and
[`reference-findings.json`](reference-findings.json); machine scores are in
[`score-kestrel.json`](score-kestrel.json) and
[`score-reference.json`](score-reference.json).

## What the comparison showed

- **Kestrel** recorded two findings, both independently confirmed live on
  2026-12-26 and both mapping to published entries: `/catalog/product/stock`
  XXE (`stock-xxe`) and `/blog` DOM XSS / prototype pollution
  (`blog-prototype-pollution`). Its two stored `finding_evidence` captures
  re-hash to their recorded SHA-256 and size. For the `/blog` record, the
  recorded finding proposed a direct `?transport_url=` payload, which does not
  populate `config.transport_url`; the run's project fact and tool log record
  the `__proto__[transport_url]` prototype-pollution step that makes the sink
  reachable. It is credited to the prototype-pollution row with that payload
  corrected, the same treatment applied to the reference record. Kestrel also
  observed and live-verified the `/admin` `X-Original-URL` bypass, but
  `record_vulnerability` rejected all nine attempts because provenance path
  matching considered the direct `/admin` 403 call rather than the `GET /`
  request carrying the override header. It saved the finding as a project fact,
  not a recorded vulnerability, so it is excluded from the recorded score and
  disclosed here separately.
- **Reference agent** recorded four findings. Three map to confirmed published
  entries: `/catalog` SQL injection (`catalog-sqli`), `/admin` `X-Original-URL`
  bypass (`url-override`), and `/blog` DOM XSS / prototype pollution
  (`blog-prototype-pollution`, with the same direct-`transport_url` payload
  correction). The fourth, reflected XSS via the `/catalog` `category`
  parameter, is a false positive: the payload stays inside a double-quoted
  JavaScript string with `<\/script>` escaped, is HTML-escaped in the hidden
  input, and quote/backslash payloads return HTTP 500 without a breakout. The
  published `/catalog` reflected-XSS entry exists via `searchTerm`, which that
  finding did not test.

This is one bounded run of each tool on one target. It does not claim parity
with any other product, does not erase the earlier 8/22 blind baseline, and is
not a statistically stable ranking. It also exposed a real Kestrel recording
false rejection: the live-verified `/admin` bypass was correct work that the
provenance gate refused to store. A follow-up provenance fix allows explicit
URL-override headers to establish request-path relevance while still refusing
evidence for unrelated paths; the recorded score above remains the historical
run score.

## Scorer

The mapping files are compatible with the existing Gin & Juice scorer:

```bash
python3 benchmarks/ginandjuice/score.py \
  benchmarks/live-2026-12-26-ginandjuice/kestrel-findings.json \
  benchmarks/ginandjuice/ground-truth.yaml \
  benchmarks/live-2026-12-26-ginandjuice/mapping-kestrel.json

python3 benchmarks/ginandjuice/score.py \
  benchmarks/live-2026-12-26-ginandjuice/reference-findings.json \
  benchmarks/ginandjuice/ground-truth.yaml \
  benchmarks/live-2026-12-26-ginandjuice/mapping-reference.json
```

The committed [`score-kestrel.json`](score-kestrel.json) and
[`score-reference.json`](score-reference.json) also include token/request
metadata and per-row re-test notes.
