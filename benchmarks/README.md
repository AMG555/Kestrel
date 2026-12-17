# Benchmark corpus and evaluation record

This directory holds Kestrel's evaluation material. It is intentionally split
into records with different meanings; do not compare them as if they measured
the same thing.

## What is here

| Path | What it is | How to read it |
| --- | --- | --- |
| [`RESULTS.md`](RESULTS.md) | Deterministic capability corpus over fixed scanner-import and near-duplicate fixtures | Regression benchmark for import/dedupe plumbing only; **not** a vulnerability-detection benchmark |
| [`baseline.json`](baseline.json) | Tracked precision/recall/F1 baseline for that deterministic corpus | A drop below baseline fails `kestrel bench compare` |
| [`ginandjuice/`](ginandjuice/README.md) | Answer-key live evaluation against Gin & Juice Shop's published vulnerability table | Two runs: **8/22 blind baseline** and **21/22 targeted gap-closure** (prompted toward the gap list), with raw prompts, findings, mapping and scorer |
| [`live-2026-12/`](live-2026-12/run.json) | Ten-target public training-application run | Breadth and evidence capture across ten published vulnerable apps |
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

## Why there is no head-to-head score against another product

Kestrel is a clean-room Apache-2.0 implementation. It does not copy code,
prompts, assets or prose from other agentic security projects, including
projects distributed under AGPL-3.0 (see
[`docs/attribution.md`](../docs/attribution.md)), and it does not publish a
"we beat tool X" table assembled from incomparable runs. A meaningful
side-by-side needs the same targets, same permissions, same tool set, same
model budget and the same answer key on both sides.

If you run a comparison, publish the prompts, raw findings, evidence hashes,
model/budget disclosure and scoring script the way the records here do; that
makes the comparison checkable by anyone instead of being a slogan.
