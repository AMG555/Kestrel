# Live evaluation, 200 targets (read-only), 2026-12-17

200 production URLs across 195 distinct hostnames whose owners publish them as
deliberately vulnerable training targets, labs, challenges or public HTTP test
services, one bounded read-only agent run each. The full write-up is
[`docs/live-evaluation-200-targets.md`](../../docs/live-evaluation-200-targets.md).

- `run.json` — per-target wall time, recorded tool calls, completion reason,
  every finding's title, severity, target and type, capture counts and coverage.
- `prompt.txt` — the exact prompt sent to every target (15 tool-call cap,
  5 minute window, read-only constraints).

Raw transcripts, request/response captures and the throwaway evaluation config
(which held a model key) are deliberately not committed.

Targets: 200 URLs / 195 hostnames — 41 BadSSL endpoints, 6 Pentest-Ground
services on distinct ports, 37 `*.appsec.study` labs, 12
`*.phantixvulnserver.online` hosts and 104 other published training apps, labs,
challenge sites and HTTP test APIs. This set includes all 100 targets from the
2026-12-16 pass plus 100 new URLs on 100 hostnames. Every target ran with a
fail-closed scope file, a server-side `tool_guard` rule refusing state-changing
HTTP methods (61 calls refused before execution; 57 explicit `POST` attempts and
4 safe `curl -D` header dumps caught by a case-insensitive rule), and
`agent.max_tool_calls: 15` with bookkeeping tools kept available. All 200 final
runs completed, final records carry 382 findings (14 critical, 63 high, 230
medium, 62 low, 13 informational), and 382/382 have a bound capture whose stored
bytes re-hash to the recorded SHA-256. Record-time merge folded 41
re-observations and 0 re-descriptions. After calibration gates were added,
targeted affected runs were re-run; totals reflect the final per-target record.
