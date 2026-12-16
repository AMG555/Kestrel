# Live evaluation, 2026-12-16

Ten production web applications whose owners publish them for security testing,
one bounded agent run each. The full write-up is
[`docs/live-evaluation-10-sites.md`](../../docs/live-evaluation-10-sites.md).

- `run.json` — per-target wall time, tool calls, completion reason, and every
  finding's title, severity, target and type.
- `prompt.txt` — the exact prompt sent to every target.

Raw transcripts (request/response bodies, tool output) are deliberately not
committed.

Targets: ginandjuice.shop, public-firing-range.appspot.com,
xss-game.appspot.com, juice-shop.github.io, pentest-ground.com,
www.hackthissite.org, httpbin.org, badssl.com, testasp.vulnweb.com, and
example.com as a control.

Every target was in a fail-closed scope file; the agent had no credentials and
was not asked to modify or delete anything.
