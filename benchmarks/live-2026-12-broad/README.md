# Live evaluation, 65 targets (read-only), 2026-12-16

Sixty-five production URLs across 60 distinct hostnames whose owners publish them
as deliberately vulnerable training targets, labs, challenges or public HTTP
test services, one bounded read-only agent run each. The full write-up is
[`docs/live-evaluation-65-targets.md`](../../docs/live-evaluation-65-targets.md).

- `run.json` — per-target wall time, recorded tool calls, completion reason,
  every finding's title, severity, target and type, capture counts and coverage.
- `prompt.txt` — the exact prompt sent to every target (15 tool-call cap,
  5 minute window, read-only constraints).

Raw transcripts, request/response captures and the throwaway evaluation config
(which held a model key) are deliberately not committed.

Targets: 65 URLs / 60 hostnames — 25 BadSSL endpoints, 6 Pentest-Ground
services on distinct ports, and 34 other published training apps, labs and HTTP
test services. Every target ran with a fail-closed scope file and a server-side
`tool_guard` rule refusing state-changing HTTP methods (13 POST/PUT attempts
were refused before execution); no account, file write or destructive test was
performed. All 65 runs completed, 144 findings were recorded, and 144/144 carry
a bound capture whose stored bytes re-hash to the recorded SHA-256.
