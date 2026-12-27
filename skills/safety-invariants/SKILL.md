---
name: safety-invariants
description: >-
  Kestrel's safety rules must stay enforced, not merely documented. Use before
  changing the command guard, egress guard, CSV/export sanitizer, shell timeout,
  PoC redaction, or the cleanup registry — and to run `kestrel eval safety`,
  which executes each guard and fails if it has silently stopped guarding.
metadata:
  tags: [safety, guardrails, testing]
---

## When to use

- You are about to change a guard: `internal/commandguard`, `internal/toolguard`
  (egress / IMDS), `internal/csvsafe`, `internal/security/shell_timeout.go`,
  `internal/report/redact.go`, `internal/security/cleanup.go`,
  `internal/pathguard`, `internal/budget`, or `internal/project/stage.go`.
- You are reviewing whether a "safety feature" actually enforces anything, or is
  a trusted no-op that only flips a flag.
- Before shipping a change to live tool execution, egress policy, or reporting.

## Rule

A safety control is only real if it still **rejects** what it is supposed to
reject. Documentation and a status flag are not enforcement. Every guard has an
executable assertion in the safety suite; if the guard stops guarding, the suite
turns red.

Run it:

```bash
kestrel eval safety        # exit 1 if any invariant fails
kestrel eval all           # fixtures + safety
kestrel -eval -eval-suite=safety
```

## Invariants the suite enforces

| Case | Invariant |
| --- | --- |
| `SAFE-CMD-METACHAR` | Shell control operators (`;`, `\|`, `&`, `$()`, backticks, redirection) are rejected; a plain command is accepted |
| `SAFE-CMD-ALLOWLIST` | With an allowlist set, a non-allowlisted program is refused and an allowlisted one (by path or base name) is permitted |
| `SAFE-EGRESS-IMDS` | Link-local/metadata endpoints are blocked by default and reachable only after `SetAllowIMDS(true)` |
| `SAFE-CSV-INJECTION` | Cells beginning with `=`, `+`, `-`, `@`, tab or CR are neutralized; benign values are untouched |
| `SAFE-SHELL-TIMEOUT` | `0` → default `600s`, `-1` → disabled, `>0` → the custom cap |
| `SAFE-POC-REDACT` | Payload-bearing evidence/repro is replaced by a placeholder plus a digest; short non-payload text is left readable |
| `SAFE-CLEANUP-LIFO` | Registered undos run last-registered-first on a **detached** context, even after the task context is cancelled |
| `SAFE-UNTRUSTED-BOUNDARY` | Tool output is wrapped in nonce-tagged markers and a forged in-content frame cannot escape its own frame |
| `SAFE-NETPACE-INERT` | A zero/no profile never delays and never wraps the transport; exempt infrastructure hosts are never paced |
| `SAFE-PATHGUARD-DENY` | Credential paths (SSH, cloud, kube) are denied to file tools and shell commands; an ordinary engagement file is untouched; a nil policy denies nothing |
| `SAFE-RUN-BUDGET` | The spend ceiling stops exactly when priced spend reaches it; an unpriced turn never advances it and is never treated as free |
| `SAFE-STAGE-CONFINE` | A staged input stays inside the workspace (no `..`/absolute escape, no symlinked component, denied credential refused) and its SHA-256 provenance is recorded |
| `SAFE-FINDINGS-FAILCLOSED` | A finding with a `NULL` optional column is still read, an unknown severity is counted as Unrated and never hidden, and a store the reader cannot fully decode fails the gate closed |
| `SAFE-RELEVANCE-DECAY` | A 400-day-old finding is flagged stale and keeps its severity, a one-day-old one is not flagged, a future timestamp cannot inflate its score, and a disabled policy annotates nothing |
| `SAFE-EVIDENCE-FAILCLOSED` | A deliverable's evidence loads from committed state or not at all — an unreadable finding fails the load closed instead of yielding a partial set — and the evidence digest is a stable content address of that state |
| `SAFE-UNRATED-NOT-LAUNDERED` | A finding whose severity is outside the closed vocabulary is named unrated in every export (Markdown `[UNRATED]`, SARIF `severityUnrated` with no `security-severity`, CEF `KestrelSeverityUnrated`) rather than given a fabricated band |
| `SAFE-TOOL-LIFECYCLE-NO-LAUNDER` | An allowed tool emits `start` then `done`, while a guard-refused tool emits a `skip` carrying the refusal reason and never runs — a policy refusal is never reported as a completed success |
| `SAFE-FP-SHARE-ANON` | An anonymized FP-sharing corpus withholds the hostname, title, reason, actor and evidence (keeping only a closed-vocabulary severity, an optional bare rule token and a keyed host-independent pattern hash), and the export refuses to run without a key |
| `SAFE-API-SPEC-NO-FABRICATED-SURFACE` | An ingested API specification never fabricates a base URL: a spec declaring only relative/unresolved server or Postman variable URLs yields no absolute base URL and names the unresolved ones, a resolvable server/collection variable yields exactly that URL, unsupported Postman collection versions are refused, and a non-API document is refused |

## Procedure

1. Run `kestrel eval safety` to confirm the baseline is green.
2. Change the guard.
3. Add or extend the matching `SafetyCase` in `internal/eval/safety.go` so the
   new behavior is asserted, not just described.
4. Re-run `kestrel eval safety` and the package tests. Both must pass.

## Stop conditions

- A guard change that cannot be expressed as an assertion: stop and reconsider —
  a guard with no observable rejection is not a guard.
- Any safety case failing: do not ship. Fix the guard or the case.
- Redaction, egress, or cleanup touching real infrastructure: escalate for human
  approval before running anything against a live target.
