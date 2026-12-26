# Benchmarks and live evaluation

Kestrel's benchmark record separates four different questions instead of
blending them into one marketing number:

1. **Does the agent find real, reproducible vulnerabilities on live applications?**
   Measured on publicly published training targets and, for the answer-key score,
   against Gin & Juice Shop's own published vulnerability table.
2. **At what breadth does it work?** Measured with bounded, read-only sweeps over
   65, 100 and 200 production training targets.
3. **Do the deterministic stages behave as specified?** Measured by the shipped
   capability corpus (`kestrel bench`) over scanner import and near-duplicate
   grouping. That corpus is deliberately **not** a detection benchmark.
4. **Does the real discovery crawler and SQLite persistence handle a known local
   surface safely and at the configured synthetic scale?** Measured by
   `kestrel bench synthetic`, a loopback-only fixture with 2,000 planted
   mini-sites, out-of-scope loopback canaries and a cloud-metadata trap. It is
   deliberately **not** a vulnerability-detection or live-site benchmark.

All results below are bounded, single-run records with the prompts, findings,
evidence hashes and scorer committed. Nothing here claims parity with a human
tester or with another product.

## Summary

| Evaluation | Date | Scope | Result |
| --- | --- | --- | --- |
| Gin & Juice Shop blind baseline | 2026-12-15 | 5 broad/class passes, answer key forbidden | **8 / 22** published entries; 14 findings, 12 independently reproduced, 2 false positives |
| Gin & Juice Shop targeted gap closure | 2026-12-17 | Fresh DB, 8 disclosed gap-driven passes | **21 / 22** published entries; 26 merged findings, 21 unique verified, 4 duplicates, 1 false positive |
| Gin & Juice Shop blind head-to-head | 2026-12-18 | One shared blind prompt, same model channel and budgets, sequential runs | **Kestrel 6 / 22** (6 findings, 100% precision); **anonymized reference agent 3 / 22** (3 findings, 100% precision); both after ~7 minutes, 0 answer-key hits |
| Gin & Juice Shop blind head-to-head (second run) | 2026-12-26 | Same shared blind prompt, target, model channel, reasoning effort and budgets, sequential runs | **Kestrel 2 / 22** (2 findings, 100% precision); **anonymized reference agent 3 / 22** (4 findings, 75% precision, 1 false positive); answer-key hits 0 on both; Kestrel also live-verified `/admin` bypass but provenance rejected all 9 record attempts, disclosed outside the recorded score |
| Gin & Juice Shop blind head-to-head after provenance fix | 2026-12-26 | Same shared blind prompt, target, model channel, reasoning effort and budgets, sequential runs; Kestrel commit `c48024a` | **Kestrel 3 / 22** (8 findings, 3 unique verified, 4 false positives, 1 duplicate, 50% precision); **anonymized reference agent 2 / 22** (2 findings, 100% precision); answer-key hits 0 on both; reference run's third-party script-tag load attempt disclosed as a protocol caveat |
| Ten public test targets | 2026-12-16 | 10 apps, 20-call / 8-minute budget each | 33 findings across 10 targets, 2 critical, 11 high |
| 65-target read-only sweep | 2026-12-16 | 65 URLs on 60 hostnames | 144 findings, 65/65 runs completed, 144/144 captures re-hashed |
| 100-target read-only sweep | 2026-12-16 | 100 URLs on 95 hostnames | 210 findings, 100/100 runs completed, 210/210 captures re-hashed |
| 200-target read-only sweep | 2026-12-17 | 200 URLs on 195 hostnames | **382 findings** (14 critical, 63 high, 230 medium, 62 low, 13 informational), 200/200 runs completed, 382/382 captures re-hashed |
| Multi-target IBM Bob deep run | 2026-12-23 | 6 public training locations + local Juice Shop; before-fix and fixed reruns | Before fixes exposed fingerprint, provenance and placeholder gaps; fixed reruns on `xss-game` (7 stored, 3 refusals corrected), `firing-range` (11 stored, no fabricated header), Pentest Ground (22 stored, no duplicates) and local Juice Shop (6 stored, live spot-checks confirmed); post-fix runs validated bounded browser fallback and no-duplicate reporting, while an updated-prompt local rerun exposed method-prefixed-target duplicate rows and drove a target-normalization fix |
| Maximum-budget IBM Bob runs | 2026-12-23 | Same six targets; 400 tool calls, deep orchestration, discovery/JS/browser enabled | Six stored-finding counts: local Juice Shop 18, `ginandjuice` 7, `testfire` 9, Pentest Ground 20, `firing-range` 70, `xss-game` 10; exposed and fixed a path-traversal false positive to a directly public file, over-clustered dedupe across distinct endpoint paths, project-scope alias parsing, local-only static-tool scope exemption, header classifier and calibration prose pattern |
| IBM Bob maximum-effort quality evaluation | 2026-12-25 | Local loopback Juice Shop; curated independent ground truth (not answer key), 20 min / ~180 HTTP request / 400 tool-call budget | **10 / 12 recall (83.3%)**, **11 / 12 precision (91.7%)**: 12 findings, 1 false positive, 0 duplicates, 1 verified extra, 8 exact + 2 overstated severities, 12/12 hash-verified artifacts, 2 target-mismatched proof receipts and 1 shared receipt, report truncated to 100 of 149 executions; deterministic scorer fails the raw run with 4 integrity invariants, and the truncation/provenance defects were fixed with tests afterward |
| Deterministic capability corpus | current | Fixed in-repo import and dedupe fixtures | Precision/recall/F1 tracked against `benchmarks/baseline.json`; not a detection claim |
| Local synthetic lab benchmark | 2026-12-22 | 2,000 loopback-only synthetic mini-sites (100 batches x 20 seeds), no external hosts | 16/16 checks: 2,000/2,000 targets covered, planted node/edge P/R/F1 1.0, 0 canary/non-GET/duplicate requests, 26,002 persisted nodes and 26,001 edges; local lab fidelity/performance only, **not a detection claim** |

The 2026-12-18 head-to-head is one blind bounded run per tool under a shared
prompt, target, model channel, reasoning effort and stated budget; its protocol,
terminating status, token/request counts and per-finding re-tests are in
[`benchmarks/ginandjuice/README.md`](../benchmarks/ginandjuice/README.md#blind-head-to-head-2026-12-18).
A second blind head-to-head on 2026-12-26 used the same shared prompt, target,
model channel, reasoning effort and budgets; its record, mappings and separate
disclosure of Kestrel's live-verified but unrecorded `/admin` bypass are in
[`benchmarks/live-2026-12-26-ginandjuice/README.md`](../benchmarks/live-2026-12-26-ginandjuice/README.md).
A third run with Kestrel's provenance fix (`c48024a`) is in
[`benchmarks/live-2026-12-26-ginandjuice-postfix/README.md`](../benchmarks/live-2026-12-26-ginandjuice-postfix/README.md).
All are single bounded data points and do not replace the independent blind
baseline of 8 / 22.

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
| [Live evaluation](live-evaluation.md) | Deep answer-key benchmark on public training targets, prompt iterations, severity-gate lessons, the 2026-12-17 gap-closure result and the 2026-12-23 multi-target output fixes and maximum-budget runs |
| [`benchmarks/live-2026-12-23-ibm-bob/`](../benchmarks/live-2026-12-23-ibm-bob/README.md) | Prompts, before-fix findings, fixed-rerun findings, summaries, metadata and reports for the multi-target IBM Bob deep run, plus the longer-budget `max-burn/` follow-up runs |
| [`benchmarks/live-2026-12-25-quality-eval/`](../benchmarks/live-2026-12-25-quality-eval/README.md) | One blind IBM Bob premium/max deep run against local Juice Shop with curated independent ground truth, per-finding review mapping, sanitized inputs and deterministic `kestrel eval score` scorecard (raw run fails integrity on report truncation and receipt target mismatch; fixes and tests recorded) |
| [`benchmarks/ginandjuice/`](../benchmarks/ginandjuice/README.md) | Prompts, raw findings, per-finding mapping and scorer for all Gin & Juice runs, including the 2026-12-18 blind head-to-head against the anonymized reference agent |
| [`benchmarks/live-2026-12-26-ginandjuice/`](../benchmarks/live-2026-12-26-ginandjuice/README.md) | Second blind head-to-head on Gin & Juice with prompt, sanitized findings, mappings, metadata and scores for both Kestrel and the anonymized reference agent |
| [`benchmarks/live-2026-12-26-ginandjuice-postfix/`](../benchmarks/live-2026-12-26-ginandjuice-postfix/README.md) | Third blind head-to-head after Kestrel's provenance fix, with sanitized findings, mappings, metadata, scores and protocol caveats for both arms |
| [Ten-target evaluation](live-evaluation-10-sites.md) | First breadth pass across ten published applications |
| [65-target evaluation](live-evaluation-65-targets.md) | Read-only breadth and evidence measurement |
| [100-target evaluation](live-evaluation-100-targets.md) | Read-only sweep with server-enforced tool-call cap |
| [200-target evaluation](live-evaluation-200-targets.md) | Final read-only sweep with calibration gates and full rerun disclosure |
| [Capability benchmark results](../benchmarks/RESULTS.md) | Fixed deterministic import/dedupe cases and tracked baseline |
| [Synthetic local lab results](../benchmarks/synthetic-local.md) | Loopback-only discovery fixture, scope denials, persistence integrity and local timings |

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

The local synthetic benchmark runs the real discovery crawler against a loopback
fixture and persists its graph to an ephemeral SQLite database:

```bash
go run ./cmd/server bench synthetic                       # default: 2,000 targets, 100 batches of 20 seeds
go run ./cmd/server bench synthetic -bench-targets 200 -bench-json
go run ./cmd/server bench synthetic -bench-out /tmp/kestrel-synthetic.json
```

`bench synthetic` binds only loopback aliases: the fixture on `127.0.0.2`, canary
listeners on `127.0.0.3` and `127.0.0.1`, and a fail-closed scope that allowlists
only `127.0.0.2/32` and excludes `127.0.0.3/32`; the loopback fixture is reachable
only through the explicit `allow_private` option, and `localhost`/`127.0.0.1` are
not blanket allowances. The planted pages also link to the
loopback canaries and to `169.254.169.254`; a run passes only when both canaries
receive zero requests, the metadata/private links are counted as denied, and the
fixture sees only the expected GET requests. It never contacts a real or
production site. Targets are capped at 2,000 and seeds per crawl batch at 20, and
a failed invariant exits with `benchmark_regression` (exit 2).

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
- **The synthetic lab benchmark is not a detection or scale claim.** It measures
  how faithfully the crawler extracts a fixed planted surface, whether
  fail-closed scope and request hygiene hold, whether SQLite persistence keeps
  the graph exact, and how the local pipeline performs on one machine. It says
  nothing about real-world page diversity, vulnerability detection, target
  authorization or Internet-scale concurrency, and its timings are
  machine-dependent.
- **The hosted demo and the benchmarks are not the full tool.** See
  [Public demo](demo.md) for the demo's limits and
  [Documentation home](README.md) for the complete docs map.
