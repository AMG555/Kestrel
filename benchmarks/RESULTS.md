# Kestrel Capability Benchmark — tracked results

These figures are produced by `kestrel bench run` over the corpora compiled into
`internal/bench`. They are deterministic: the same code always produces the same
numbers, so this table and `baseline.json` are regenerated together and
`kestrel bench compare` (and a test) fail if a tracked metric drops.

**What this measures.** Each case runs a *real* Kestrel stage over a fixed input
whose ground truth is already known: the scanner-import parsers (`import`) and
the near-duplicate analyzer (`dedupe`). Precision is the share of the stage's
predictions that were expected; recall is the share of expected units it
predicted.

**What this does *not* measure.** It is not a vulnerability-detection benchmark.
No model runs, no target is contacted, and the ground truth comes from the input
itself — never from a model's opinion. A high number here says Kestrel handles
known input faithfully, not that it can find a vulnerability on a live target.

For the separate local loopback-only discovery/safety/persistence lab benchmark
(`kestrel bench synthetic`, 2,000 synthetic mini-sites; also **not** a
vulnerability-detection or live-target claim), see
[`synthetic-local.md`](synthetic-local.md).

## Current results

| Corpus | Version | Cases | TP | FP | FN | Precision | Recall | F1 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `import` | 1 | 5 | 8 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| `dedupe` | 1 | 5 | 3 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| **overall** | | | 11 | 0 | 0 | **1.0000** | **1.0000** | **1.0000** |

Regenerate with:

```bash
kestrel bench run -bench-out benchmarks/baseline.json   # tracked machine-readable results
kestrel bench run -bench-markdown                       # this table
```
