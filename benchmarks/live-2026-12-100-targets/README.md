# Live evaluation, 100 targets (read-only), 2026-12-16

100 production URLs across 95 distinct hostnames whose owners publish them as
deliberately vulnerable training targets, labs, challenges or public HTTP test
services, one bounded read-only agent run each. The full write-up is
[`docs/live-evaluation-100-targets.md`](../../docs/live-evaluation-100-targets.md).

- `run.json` — per-target wall time, recorded tool calls, completion reason,
  every finding's title, severity, target and type, capture counts and coverage.
- `prompt.txt` — the exact prompt sent to every target (15 tool-call cap,
  5 minute window, read-only constraints).

Raw transcripts, request/response captures and the throwaway evaluation config
(which held a model key) are deliberately not committed.

Targets: 100 URLs / 95 hostnames — 33 BadSSL endpoints, 6 Pentest-Ground
services on distinct ports, and 61 other published training apps, labs,
challenge sites and HTTP test APIs (35 targets added to the earlier 65-target
pass). Every target ran with a fail-closed scope file, a server-side
`tool_guard` rule refusing state-changing HTTP methods (20 POST attempts
refused before execution) and `agent.max_tool_calls: 15` (15 runs hit the cap;
bookkeeping tools stayed available). All 100 runs completed, 210 findings were
recorded, and 210/210 carry a bound capture whose stored bytes re-hash to the
recorded SHA-256.
