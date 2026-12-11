---
name: kestrel-ci
description: >-
  Gate a CI pipeline on Kestrel's SARIF export: thresholds, completeness,
  verified-only, and exit codes.
metadata:
  tags: [kestrel, ci, sarif, quality-gate, github-actions]
---

## When to use

- You are wiring a Kestrel security gate into a pipeline, or debugging why the
  gate passed or failed.
- You need to explain a three-way CI outcome (clean, gated, incomplete) without
  over-claiming that a findings-free run is clean.

## The honesty contract

The export's exit code is three-way on purpose:

| Exit | Meaning |
|------|---------|
| `0` | The assessment completed and no finding met the threshold. |
| `2` | At least one finding met or exceeded the threshold. |
| `3` | The assessment was **incomplete** — a findings-free run is not proof of clean. |

Treat `3` as a failure in the pipeline. Do not add
`-sarif-require-complete=false` merely to make CI green; that opts out of the
completeness gate and should be a deliberate decision.

## GitHub Actions

This repository ships a composite action at the repository root (`action.yml`).
Its inputs are `fail_on`, `require_complete`, `sarif_file`, `seed_fixture`,
`upload_sarif` and `project_id`; it uploads the SARIF to Code Scanning with the
`codeql-action/upload-sarif` action.

```yaml
- uses: actions/checkout@v5
- uses: <owner>/Kestrel@main
  with:
    fail_on: high
    require_complete: 'true'
    upload_sarif: 'true'
```

## Direct CLI gate

```bash
# Build and run the gate yourself.
go build -o kestrel ./cmd/server
kestrel -export-sarif -sarif-out findings.sarif -sarif-fail-on high
```

Gate policies:

- `-sarif-fail-on <critical|high|medium|low|info>` sets the threshold.
- `-sarif-require-complete` (default `true`) turns exit `3` on when the run is
  incomplete.
- `-sarif-verified-only` applies "no exploit, no report": only findings proven by
  the non-LLM verification oracle can trip the threshold; unproven results are
  exported as `analysisOnly`. Run `kestrel verify` first.
- `-sarif-ignore-stale` lets findings whose evidence is older than the
  configured staleness threshold pass the gate; they are still exported and
  flagged stale.
- `-sarif-redact-poc` replaces literal proof-of-concept text with a placeholder
  and a content digest, so a shared log cannot be replayed as an exploit.

## Reading the result

`invocations[0].executionSuccessful` is `false` whenever the run was incomplete,
with the reasons in `toolExecutionNotifications`; each result carries a stable
`partialFingerprints` entry so Code Scanning tracks a finding across runs.
