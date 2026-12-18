# Benchmarks and live evaluation

Kestrel's benchmark record separates three different questions instead of
blending them into one marketing number:

1. **Does the agent find real, reproducible vulnerabilities on live applications?**
   Measured on publicly published training targets and, for the answer-key score,
   against Gin & Juice Shop's own published vulnerability table.
2. **At what breadth does it work?** Measured with bounded, read-only sweeps over
   65, 100 and 200 production training targets.
3. **Do the deterministic stages behave as specified?** Measured by the shipped
   capability corpus (`kestrel bench`) over scanner import and near-duplicate
   grouping. That corpus is deliberately **not** a detection benchmark.

All results below are bounded, single-run records with the prompts, findings,
evidence hashes and scorer committed. Nothing here claims parity with a human
tester or with another product.

## Summary

| Evaluation | Date | Scope | Result |
| --- | --- | --- | --- |
| Gin & Juice Shop blind baseline | 2026-12-15 | 5 broad/class passes, answer key forbidden | **8 / 22** published entries; 14 findings, 12 independently reproduced, 2 false positives |
| Gin & Juice Shop targeted gap closure | 2026-12-17 | Fresh DB, 8 disclosed gap-driven passes | **21 / 22** published entries; 26 merged findings, 21 unique verified, 4 duplicates, 1 false positive |
| Gin & Juice Shop blind head-to-head | 2026-12-18 | One shared blind prompt, same model channel and budgets, sequential runs | **Kestrel 6 / 22** (6 findings, 100% precision); **anonymized reference agent 3 / 22** (3 findings, 100% precision); both after ~7 minutes, 0 answer-key hits |
| Ten public test targets | 2026-12-16 | 10 apps, 20-call / 8-minute budget each | 33 findings across 10 targets, 2 critical, 11 high |
| 65-target read-only sweep | 2026-12-16 | 65 URLs on 60 hostnames | 144 findings, 65/65 runs completed, 144/144 captures re-hashed |
| 100-target read-only sweep | 2026-12-16 | 100 URLs on 95 hostnames | 210 findings, 100/100 runs completed, 210/210 captures re-hashed |
| 200-target read-only sweep | 2026-12-17 | 200 URLs on 195 hostnames | **382 findings** (14 critical, 63 high, 230 medium, 62 low, 13 informational), 200/200 runs completed, 382/382 captures re-hashed |
| Deterministic capability corpus | current | Fixed in-repo import and dedupe fixtures | Precision/recall/F1 tracked against `benchmarks/baseline.json`; not a detection claim |

The 2026-12-18 head-to-head is one blind bounded run per tool under a shared
prompt, target, model channel, reasoning effort and stated budget; its protocol,
terminating status, token/request counts and per-finding re-tests are in
[`benchmarks/ginandjuice/README.md`](../benchmarks/ginandjuice/README.md#blind-head-to-head-2026-12-18).
It is one data point and does not replace the independent blind baseline of
8 / 22.

Read the two earlier Gin & Juice rows together: **8 / 22 is the blind recall baseline**.
The **21 / 22** run used prompts that named candidate endpoints and classes from
the gap list, so it measures execution and proof once a class is given, not
blind discovery. The one unmatched row is `/catalog/subscribe` reflected XSS;
independent probes found JSON-only reflection (`application/json`), escaped
JSON strings, no HTML response context, and a client that assigns the email and
coupon with `textContent`. No script-execution or HTML sink was demonstrated, so
that published entry is recorded as **disputed** rather than claimed; the score
remains 21/22.

In the 200-target sweep, "verified" and "captured" mean a bound artifact exists
and its SHA-256 re-hashes to the stored bytes; the 382 records were not manually
reproduced one by one. The 200-target set contains the 100-target set, so those
two rows are not independent samples. Every rerun, timeout and provider failure
during the evaluation is disclosed in the run write-ups.

## Where the evidence lives

| Document | What it records |
| --- | --- |
| [Live evaluation](live-evaluation.md) | Deep answer-key benchmark on public training targets, prompt iterations, severity-gate lessons and the 2026-12-17 gap-closure result |
| [`benchmarks/ginandjuice/`](../benchmarks/ginandjuice/README.md) | Prompts, raw findings, per-finding mapping and scorer for all Gin & Juice runs, including the 2026-12-18 blind head-to-head against the anonymized reference agent |
| [Ten-target evaluation](live-evaluation-10-sites.md) | First breadth pass across ten published applications |
| [65-target evaluation](live-evaluation-65-targets.md) | Read-only breadth and evidence measurement |
| [100-target evaluation](live-evaluation-100-targets.md) | Read-only sweep with server-enforced tool-call cap |
| [200-target evaluation](live-evaluation-200-targets.md) | Final read-only sweep with calibration gates and full rerun disclosure |
| [Capability benchmark results](../benchmarks/RESULTS.md) | Fixed deterministic import/dedupe cases and tracked baseline |

## How to reproduce

The answer-key scorer needs only Python 3 and the committed JSON/YAML:

```bash
python3 benchmarks/ginandjuice/score.py \
  benchmarks/ginandjuice/findings-2026-12-17.json \
  benchmarks/ginandjuice/ground-truth.yaml \
  benchmarks/ginandjuice/mapping-2026-12-17.json
```

The deterministic capability corpus runs from the binary or source tree:

```bash
go run ./cmd/server bench list
go run ./cmd/server bench run
go run ./cmd/server bench compare
```

Live evaluation requires a model credential supplied outside the repository, a
throwaway database and a fail-closed scope file. The exact procedure, prompts,
budgets and caveats are in [Live evaluation](live-evaluation.md) and the
per-sweep documents linked above.

## What the numbers mean — and do not mean

- **Bounded, read-only sweeps measure breadth and evidence hygiene**, not
  precision against a complete answer key. Many findings are real hardening
  observations (TLS, headers, cookies, version banners) and are calibrated to
  `medium` by the write-time severity gate.
- **A captured finding is not automatically a critical one.** High and critical
  claims must quote observed impact that is proven to appear in this run's tool
  output; records that admit a blocked, skipped, source-only or unconfirmed
  validation are refused or capped. The calibration gates are applied at record
  time and are re-checked across the final 382 records.
- **False positives are reported, not hidden.** Both Gin & Juice runs list the
  false positives that were recorded, and the mapping corrects one XXE record's
  unsupported file-read claim to what the evidence actually showed (internal and
  external entity processing, with outbound HTTP(S) callbacks observed at a
  controlled collector; parameter entities refused; no file content obtained).
- **The hosted demo and the benchmarks are not the full tool.** See
  [Public demo](demo.md) for the demo's limits and
  [Documentation home](README.md) for the complete docs map.
