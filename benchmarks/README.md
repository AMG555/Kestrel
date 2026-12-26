# Benchmark corpus and evaluation record

This directory holds Kestrel's evaluation material. It is intentionally split
into records with different meanings; do not compare them as if they measured
the same thing.

## What is here

| Path | What it is | How to read it |
| --- | --- | --- |
| [`RESULTS.md`](RESULTS.md) | Deterministic capability corpus over fixed scanner-import and near-duplicate fixtures | Regression benchmark for import/dedupe plumbing only; **not** a vulnerability-detection benchmark |
| [`baseline.json`](baseline.json) | Tracked precision/recall/F1 baseline for that deterministic corpus | A drop below baseline fails `kestrel bench compare` |
| [`ginandjuice/`](ginandjuice/README.md) | Answer-key live evaluation against Gin & Juice Shop's published vulnerability table | Four recorded rows: **8/22 blind baseline**, **21/22 targeted gap-closure** (prompted toward the gap list), and one 2026-12-18 **blind head-to-head** (Kestrel 6/22 vs. anonymized reference agent 3/22), with raw prompts, findings, mapping and scorer |
| [`live-2026-12-26-ginandjuice/`](live-2026-12-26-ginandjuice/README.md) | Second blind head-to-head against the Gin & Juice published table | Same shared prompt/target/model/budgets: **Kestrel 2/22** (2 findings, 100% precision); **anonymized reference agent 3/22** (4 findings, 75% precision, 1 false positive); 0 answer-key hits on either arm; Kestrel's live-verified but unrecorded `/admin` bypass disclosed separately |
| [`live-2026-12-26-ginandjuice-postfix/`](live-2026-12-26-ginandjuice-postfix/README.md) | Third blind head-to-head after Kestrel's provenance fix | Same shared prompt/target/model/budgets: **Kestrel 3/22** (8 findings, 3 unique verified, 4 false positives, 1 duplicate, 50% precision); **anonymized reference agent 2/22** (2 findings, 100% precision); 0 answer-key hits on either arm; reference third-party script-tag load attempt disclosed |
| [`live-2026-12/`](live-2026-12/run.json) | Ten-target public training-application run | Breadth and evidence capture across ten published vulnerable apps |
| [`live-2026-12-23-ibm-bob/`](live-2026-12-23-ibm-bob/README.md) | Multi-target IBM Bob deep run with before-fix findings and fixed-binary reruns | Output-quality record: fingerprint, provenance and placeholder gaps, fixed-rerun findings and caveats; bounded single runs, not answer-key recall |
| `live-2026-12-broad/`, `live-2026-12-65-targets/`, `live-2026-12-100-targets/`, `live-2026-12-200-targets/` | Bounded read-only sweeps over published training targets | Breadth, evidence-capture and calibration measurements; not precision claims against a complete answer key |

The human-readable summary, caveats and links are in
[`docs/benchmarks.md`](../docs/benchmarks.md). Each run directory keeps its
prompts, raw findings and run metadata so results can be audited rather than
taken on trust.

## Reproduce the answer-key score

The scorer needs only Python 3 and the committed files:

```bash
python3 benchmarks/ginandjuice/score.py \
  benchmarks/ginandjuice/findings-2026-12-17.json \
  benchmarks/ginandjuice/ground-truth.yaml \
  benchmarks/ginandjuice/mapping-2026-12-17.json
```

## Reproduce the deterministic corpus

```bash
go run ./cmd/server bench list
go run ./cmd/server bench run
go run ./cmd/server bench compare
```

## About head-to-head comparisons

Kestrel is a clean-room AGPL-3.0 implementation. It does not copy code,
prompts, assets or prose from other agentic security projects, including
projects distributed under AGPL-3.0 (see
[`docs/attribution.md`](../docs/attribution.md)), and it does not publish a
"we beat tool X" table assembled from incomparable runs.

Three blind head-to-head pairs are recorded: the 2026-12-18 pair in
[`ginandjuice/README.md`](ginandjuice/README.md#blind-head-to-head-2026-12-18),
the 2026-12-26 pair in
[`live-2026-12-26-ginandjuice/README.md`](live-2026-12-26-ginandjuice/README.md),
and the post-provenance-fix 2026-12-26 pair in
[`live-2026-12-26-ginandjuice-postfix/README.md`](live-2026-12-26-ginandjuice-postfix/README.md).
Each pair used one shared prompt, target, model channel, reasoning effort and
stated budget, sequential runs, the answer key forbidden on both sides, and the
comparison agent anonymized as the "reference agent". They are separate bounded
data points, not parity claims, and they do not replace the independent blind
baseline of 8/22.

If you run a comparison, publish the prompts, raw findings, evidence hashes,
model/budget disclosure and scoring script the way the records here do; that
makes the comparison checkable by anyone instead of being a slogan.
