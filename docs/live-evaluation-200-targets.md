# Live evaluation — 200 production targets (read-only)

Date: 2026-12-17
Build: Kestrel 2.2.0 (`opencode-cloud` worktree)
Mode: single agent, one project per target, fail-closed scope, read-only prompt
with a server-enforced state-changing-request guard, a server-enforced per-run
assessment tool-call cap (`agent.max_tool_calls: 15` in the evaluation config
only), and `dedupe.merge_on_record: true` in the evaluation config only.

This is a breadth and evidence measurement across **200 live production URLs on
195 distinct hostnames**. Every target is published by its owner as a
deliberately vulnerable training application, lab, challenge or public HTTP test
service; the set includes all 100 targets from the 2026-12-16 pass plus 100 new
URLs on 100 hostnames (37 `*.appsec.study` labs, 12
`*.phantixvulnserver.online` hosts, 8 BadSSL endpoints and 43 other training
apps, scanner-test sites and HTTP test APIs). It is not a precision/recall score
against an answer key — the scored benchmark is
[`benchmarks/ginandjuice`](../benchmarks/ginandjuice) — and the prompt iterations
are in [`live-evaluation.md`](live-evaluation.md). Read the table as what one
short, bounded, read-only run per target found with the calibration gates in
place.

The earlier 100-target sweep is recorded in
[`live-evaluation-100-targets.md`](live-evaluation-100-targets.md) and
`benchmarks/live-2026-12-100-targets/`; its 100 targets are a subset of this
set, so the two runs are not independent samples.

## Method

- **Targets.** 200 URLs on 195 hostnames: 41 BadSSL endpoints (including
  `tls-v1-2.badssl.com:1012`), 6 Pentest-Ground services on distinct ports of
  one hostname (`:81`, `:4280`, `:5013`, `:9000`, `:7001` and the index on 443),
  37 `*.appsec.study` labs, 12 `*.phantixvulnserver.online` hosts and 104 other
  published training apps, labs, challenge sites and HTTP test APIs. By label
  the set is 77 labs, 59 scanner-test sites, 32 practice targets and 32 HTTP
  test APIs. The exact list with URLs is in
  [`benchmarks/live-2026-12-200-targets/run.json`](../benchmarks/live-2026-12-200-targets/run.json).
- **Scope.** One project per target with a single in-scope URL, plus a
  fail-closed evaluation scope file covering the 195 hostnames
  (`fail_closed: true`, cloud metadata blocked, loopback refused). A request to
  any other host would be refused rather than sent.
- **Budget, enforced by the server.** The prompt asks for **at most 15 tool
  calls and 5 minutes per target**. The evaluation config also set
  `agent.max_tool_calls: 15` (default `0`/off in the repository), enforced at
  the Eino tool boundary by middleware independently of the model's
  cooperation. Assessment tools consume budget; bookkeeping tools
  (`record_vulnerability`, finding/fact/status tools, `exit`,
  `transfer_to_agent`) remain available so a confirmed finding is never lost at
  the cap. Across the 200 final runs, **2,936 tool executions** were recorded
  (median 15 per run, max 20; the count includes finding records and
  bookkeeping): 2,584 completed, 285 failed (including tools unavailable in the
  evaluation image such as `nmap` and the disabled live browser), 66 blocked
  and 1 cancelled. Eight final conversations record the 15-call budget being
  reached in their process details; the server logged 39 budget-exhaustion
  refusal lines across all sweep and rerun attempts (the middleware log line
  carries no conversation id, so those lines cannot be attributed one-to-one to
  final runs). Per-target wall time was median **102.2 s**, min 34.4 s, max
  482.7 s, sum 24,069.4 s; the five-minute window is prompt guidance, not a hard
  server kill, and one run exceeded it.
- **Read-only posture, enforced by the server.** The evaluation instance
  configured a `tool_guard` rule (not a repository default, and not enabled in
  the shipped config) that refuses tool calls carrying a `POST`/`PUT`/`PATCH`/
  `DELETE` method, `curl`/`wget` with data flags, or `requests`/`httpx`
  `.post/.put/.patch/.delete` calls before execution. The recorded rule used a
  global case-insensitive flag, so its `-d` alternative also matched curl's
  `-D` header-dump flag:

  ```yaml
  - id: read-only-evaluation
    name: Read-Only Evaluation
    enabled: true
    pattern: '(?i)(?:"method"\s*:\s*"(?:POST|PUT|PATCH|DELETE)"|(?:^|\s)(?:-X|--request)\s*["'']?(?:POST|PUT|PATCH|DELETE)\b|\b(curl|wget)\b[^\n]*\s(?:-d|--data(?:-raw|-binary|-urlencode)?|-F|--form|--post-data|--post-file)\b|\b(?:requests|httpx|session|client)\.(?:post|put|patch|delete)\s*\()'
    message: 'Read-only evaluation: state-changing HTTP requests are blocked. Use GET, HEAD or OPTIONS and non-mutating probes only.'
  ```

  **61 calls were refused before execution by the read-only guard:** 57 explicit
  `POST` attempts and 4 safe `curl -D` header-dump commands falsely matched by
  the case-insensitive `-d` alternative (no request was sent for any blocked
  call). No state-changing request reached a target. For future reproduction, keep
  the curl short-flag alternatives case-sensitive and apply `(?i:...)` only to
  the method words and Python/HTTPX call names, for example:

  ```yaml
  pattern: '(?i:"method"\s*:\s*"(?:POST|PUT|PATCH|DELETE)")|(?i:(?:^|\s)(?:-X|--request)\s*["'']?(?:POST|PUT|PATCH|DELETE)\b)|\b(curl|wget)\b[^\n]*\s(?:-d|--data(?:-raw|-binary|-urlencode)?|-F|--form|--post-data|--post-file)\b|(?i:\b(?:requests|httpx|session|client)\.(?:post|put|patch|delete)\s*\()'
  ```

  Five more calls were refused by the engagement-scope guard: two probes from
  `openvaultbank.com` to a discovered third-party host, one from `picoctf.org` to
  its S3 bucket host, one from `webpack-dev-server.badssl.com` using a raw IP
  that is not allowlisted by domain, and one from `mozilla-modern.badssl.com`
  to the parent `badssl.com` host. Those refusals are fail-closed behavior, not
  target coverage.
- **Evidence gate.** `record_vulnerability` checks that quoted evidence appears
  in this run's tool output and binds the producing execution's output as a
  content-addressed artifact. Every finding below carries a bound capture, and
  `GET /api/vulnerabilities/:id/evidence` re-hashed each stored artifact against
  its recorded SHA-256. "Captured" and "Verified" in the table mean **a bound
  artifact exists and its bytes re-hash correctly** — provenance and integrity,
  not 382 independent human reproductions. No manual re-test of all 382 records
  was performed.
- **Critical-impact gate.** A `critical` record needs `impact_evidence` proven
  to be in tool output, and the server refuses evidence whose only status lines
  are refusals (`401`/`403`/`5xx`) or redirects (`3xx`), matching both HTTP
  start lines and prose statuses.
- **Calibration gate (new in this pass).** Two write-time checks added while
  closing the 100-target review gaps:
  - a `high` or `critical` record whose own text admits the deciding validation
    was blocked, refused, skipped, source-only, runtime-protected or left
    unconfirmed is refused (11 refusals in the final runs); and
  - TLS/certificate, missing-header/cookie, permissive-CORS, insecure-transport
    (including plaintext HTTP, mixed content and protocol downgrade),
    version-disclosure and application-availability configuration classes are
    capped at `medium` unless a separate impact finding demonstrates compromise
    (22 refusals in the final runs).

  Across the final runs 31 hosts received at least one calibration refusal
  (22 overrated configuration, 11 unconfirmed-validation and 8 unverified
  evidence refusals = 41). A rescan of all 382 final records against the final
  gate functions found **0** high or critical findings that would now be refused
  or capped; all 14 critical and 63 high records remain after the gates.
- **Near-duplicate merge.** The evaluation config enabled
  `dedupe.merge_on_record` (type-aware, date-header-tolerant comparison).
  During the final records, **41 re-observations** were folded into existing
  records and **0 different-title re-descriptions** were merged (41 merge
  annotations total). No duplicate report rows remain from re-observations.

### Reproducibility note on reruns

The 200-target sweep ran on 2026-12-17 with six workers. The first 200-target
harness pass hit a one-hour harness timeout: 186 targets had started, 176
returned valid results and 10 returned an error (chiefly
`[NodeRunError] failed to convert tool list from call option`), leaving 14
targets not reached. A follow-up pass ran those 24 targets (the 14 not reached
+ the 10 errored) and completed 24/24, giving 200 valid records.

After the calibration gates and their final pattern extensions were added,
12 affected targets were re-run with the final binary:
`cyberscavengerhunt.com`, `demo.webgoat.io`, `eyalsec.github.io`,
`ginandjuice.shop`, `graphql.postman-echo.com`, `http-login.badssl.com`,
`http.badssl.com`, `mixed-script.badssl.com`, `no-subject.badssl.com`,
`php.testsparker.com`, `vp.eyalsec.com` and `www.hackthissite.org`. After the
command-scope extraction fixes, `incomplete-chain.badssl.com`,
`mozilla-modern.badssl.com` and `freact.appsec.study` were re-run, then
`incomplete-chain.badssl.com` once more after the remaining `ssl.sslerror`
identifier fix; after the protocol-downgrade cap extension,
`webwolf.phantixvulnserver.online` was re-run. Each re-run overwrote the
target's result record. All totals and the per-target table below are computed
from the **final 200 result records**; server logs contain all earlier attempts
and discarded conversations.

## Results

| Metric | Value |
| --- | --- |
| Target URLs | 200 (195 distinct hostnames) |
| Runs completed | 200 / 200 (`completionReason: verified`) |
| Runs with findings | 171 |
| Zero-finding runs | 29 (see below) |
| Findings | 382 |
| Severity | 14 critical, 63 high, 230 medium, 62 low, 13 informational |
| Findings with a bound capture | 382 / 382 |
| Capture SHA-256 re-verified | 382 / 382 |
| Declared targets exercised (coverage ledger) | 200 / 200; all 195 hostnames |
| Recorded tool executions | 2,936 total (median 15, max 20 per run) |
| Per-target wall time | median 102.2 s; min 34.4 s; max 482.7 s; 24,069.4 s sum |
| Record-time merges | 41 annotations (all re-observations; 0 re-described rows) |
| Read-only guard refusals | 61 (57 POST; 4 false-positive curl -D header dumps) |
| Scope-guard refusals | 5 (all to other hosts or raw IPs) |
| Calibration refusals in final runs | 41 across 31 hosts (22 config cap, 11 unconfirmed, 8 unverified evidence) |
| Final runs recording tool-budget exhaustion | 8 (cap 15) |

The coverage ledger marked every declared target `tested` (200/200). It also
lists discovered hosts (for example `frontier.ratchetstation.dev`,
`api.sondahub.com`, and the `*.phantixvulnserver.online` subdomains) as
`tested` because those hosts were actually exercised by the scoped tools; no
blocked execution is counted as tested. The newly added 100 targets
contributed 168 findings across 76 of their 100 hosts (8 critical, 26 high, 106
medium, 25 low, 3 informational).

### Per-target results

C/H/M/L/I = critical/high/medium/low/informational. **Tool calls** counts all
recorded executions in the run's conversation, including finding records and
bookkeeping. **Captured** counts findings with at least one bound evidence
artifact; **Verified** counts findings whose bound artifacts all re-hash to their
recorded SHA-256.

| Target | Time | Tool calls | Findings | C | H | M | L | I | Captured | Verified |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| alf.nu | 122.4 s | 15 | 3 | 0 | 0 | 2 | 1 | 0 | 3 | 3 |
| angular.testsparker.com | 74.4 s | 14 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 1 |
| api.phantixvulnserver.online | 114.8 s | 17 | 3 | 1 | 1 | 1 | 0 | 0 | 3 | 3 |
| api.restful-api.dev | 98.0 s | 17 | 2 | 0 | 1 | 1 | 0 | 0 | 2 | 2 |
| api.sampleapis.com | 436.3 s | 14 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 1 |
| api.sondahub.com | 90.4 s | 17 | 2 | 0 | 0 | 0 | 0 | 2 | 2 | 2 |
| api.testingapis.com | 64.9 s | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| appsec.study | 93.7 s | 15 | 2 | 0 | 0 | 1 | 1 | 0 | 2 | 2 |
| blindspot.appsec.study | 41.0 s | 6 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| boxcutter.appsec.study | 83.6 s | 11 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 1 |
| breachloom.com | 34.4 s | 6 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| brokencrystals.com | 124.7 s | 17 | 5 | 1 | 2 | 2 | 0 | 0 | 5 | 5 |
| burpbountylab.com | 433.7 s | 18 | 7 | 1 | 4 | 2 | 0 | 0 | 7 | 7 |
| bwapp.phantixvulnserver.online | 112.8 s | 16 | 5 | 0 | 2 | 1 | 2 | 0 | 5 | 5 |
| captcha.appsec.study | 54.3 s | 10 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| captive-portal.badssl.com | 183.9 s | 15 | 2 | 0 | 0 | 2 | 0 | 0 | 2 | 2 |
| cbc.badssl.com | 123.9 s | 14 | 2 | 0 | 0 | 2 | 0 | 0 | 2 | 2 |
| client-cert-missing.badssl.com | 107.3 s | 11 | 2 | 0 | 0 | 1 | 1 | 0 | 2 | 2 |
| client-cert.badssl.com | 130.2 s | 14 | 2 | 0 | 0 | 1 | 1 | 0 | 2 | 2 |
| cogwork.appsec.study | 58.3 s | 11 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| ctf.hacker101.com | 108.8 s | 16 | 3 | 0 | 0 | 2 | 1 | 0 | 3 | 3 |
| cyberscavengerhunt.com | 126.6 s | 15 | 4 | 0 | 0 | 1 | 2 | 1 | 4 | 4 |
| defendtheweb.net | 92.3 s | 14 | 2 | 0 | 0 | 2 | 0 | 0 | 2 | 2 |
| demo.bunkerweb.io | 55.0 s | 9 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| demo.owasp-juice.shop | 126.7 s | 14 | 3 | 0 | 0 | 2 | 1 | 0 | 3 | 3 |
| demo.rustybin.dev | 92.8 s | 18 | 3 | 0 | 0 | 2 | 1 | 0 | 3 | 3 |
| demo.testfire.net | 119.4 s | 18 | 2 | 0 | 1 | 1 | 0 | 0 | 2 | 2 |
| demo.webgoat.io | 68.1 s | 11 | 2 | 0 | 0 | 2 | 0 | 0 | 2 | 2 |
| dh2048.badssl.com | 133.7 s | 16 | 2 | 0 | 0 | 2 | 0 | 0 | 2 | 2 |
| dsdtestprovider.badssl.com | 134.8 s | 15 | 2 | 0 | 0 | 1 | 1 | 0 | 2 | 2 |
| duck-store.escape.tech | 101.5 s | 17 | 2 | 0 | 1 | 1 | 0 | 0 | 2 | 2 |
| dummyjson.com | 134.7 s | 19 | 3 | 0 | 2 | 1 | 0 | 0 | 3 | 3 |
| dvaib.com | 57.8 s | 16 | 1 | 0 | 0 | 0 | 1 | 0 | 1 | 1 |
| dvga.phantixvulnserver.online | 423.7 s | 15 | 2 | 0 | 1 | 1 | 0 | 0 | 2 | 2 |
| dvwa.appsec.study | 47.4 s | 6 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| dvwa.phantixvulnserver.online | 417.5 s | 15 | 3 | 0 | 1 | 2 | 0 | 0 | 3 | 3 |
| ecc256.badssl.com | 127.8 s | 13 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 1 |
| ecc384.badssl.com | 149.0 s | 11 | 2 | 0 | 0 | 1 | 1 | 0 | 2 | 2 |
| echo.free.beeceptor.com | 420.7 s | 15 | 4 | 0 | 0 | 3 | 1 | 0 | 4 | 4 |
| echo.zuplo.io | 104.4 s | 15 | 3 | 0 | 0 | 1 | 1 | 1 | 3 | 3 |
| edellroot.badssl.com | 283.3 s | 15 | 2 | 0 | 0 | 2 | 0 | 0 | 2 | 2 |
| edgecam.appsec.study | 69.2 s | 10 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| eu.httpbin.org | 106.4 s | 18 | 3 | 0 | 0 | 2 | 1 | 0 | 3 | 3 |
| expired.badssl.com | 119.9 s | 15 | 3 | 0 | 0 | 2 | 1 | 0 | 3 | 3 |
| extended-validation.badssl.com | 124.5 s | 13 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 1 |
| eyalsec.github.io | 156.5 s | 14 | 2 | 0 | 0 | 2 | 0 | 0 | 2 | 2 |
| fakestoreapi.com | 163.5 s | 20 | 4 | 0 | 2 | 1 | 1 | 0 | 4 | 4 |
| fangular.appsec.study | 67.1 s | 12 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| ffuf.me | 370.5 s | 15 | 3 | 0 | 0 | 1 | 2 | 0 | 3 | 3 |
| first-fibs-fortress.base44.app | 87.2 s | 15 | 1 | 0 | 0 | 0 | 0 | 1 | 1 | 1 |
| freact.appsec.study | 126.1 s | 19 | 2 | 0 | 0 | 2 | 0 | 0 | 2 | 2 |
| frontdesk.appsec.study | 99.7 s | 12 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| fvue.appsec.study | 58.6 s | 10 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| ghost.appsec.study | 46.3 s | 7 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| ginandjuice.shop | 103.6 s | 17 | 2 | 0 | 2 | 0 | 0 | 0 | 2 | 2 |
| google-gruyere.appspot.com | 106.4 s | 16 | 3 | 0 | 1 | 2 | 0 | 0 | 3 | 3 |
| graph.appsec.study | 50.1 s | 8 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| graphql.phantixvulnserver.online | 129.5 s | 17 | 4 | 0 | 0 | 3 | 1 | 0 | 4 | 4 |
| graphql.postman-echo.com | 100.9 s | 15 | 3 | 0 | 0 | 3 | 0 | 0 | 3 | 3 |
| hack-yourself-first.com | 64.3 s | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| hackazon.webscantest.com | 49.9 s | 12 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| hackxor.net | 111.3 s | 14 | 3 | 0 | 0 | 1 | 2 | 0 | 3 | 3 |
| hbh.sh | 126.8 s | 15 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 1 |
| hego.red | 78.1 s | 17 | 2 | 0 | 0 | 1 | 1 | 0 | 2 | 2 |
| helpdeskai.appsec.study | 75.1 s | 13 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| hsts.badssl.com | 256.8 s | 18 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 1 |
| html5sec.org | 96.6 s | 17 | 2 | 0 | 0 | 1 | 1 | 0 | 2 | 2 |
| http-login.badssl.com | 79.3 s | 13 | 2 | 0 | 0 | 2 | 0 | 0 | 2 | 2 |
| http.badssl.com | 124.4 s | 16 | 2 | 0 | 0 | 2 | 0 | 0 | 2 | 2 |
| httpbin.dev | 123.6 s | 16 | 4 | 0 | 0 | 3 | 1 | 0 | 4 | 4 |
| httpbin.dmuth.org | 72.4 s | 13 | 2 | 0 | 0 | 2 | 0 | 0 | 2 | 2 |
| httpbin.io | 104.6 s | 18 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 1 |
| httpbin.kennethreitz.org | 155.7 s | 15 | 3 | 0 | 0 | 3 | 0 | 0 | 3 | 3 |
| httpbin.org | 78.0 s | 16 | 2 | 0 | 1 | 1 | 0 | 0 | 2 | 2 |
| httpbingo.org | 70.4 s | 17 | 2 | 0 | 0 | 1 | 1 | 0 | 2 | 2 |
| httpbun.com | 86.5 s | 16 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 1 |
| httpbun.org | 86.5 s | 13 | 2 | 0 | 0 | 2 | 0 | 0 | 2 | 2 |
| incomplete-chain.badssl.com | 179.8 s | 15 | 3 | 0 | 0 | 2 | 1 | 0 | 3 | 3 |
| invalid-expected-sct.badssl.com | 187.0 s | 13 | 2 | 0 | 0 | 2 | 0 | 0 | 2 | 2 |
| itsecgames.com | 74.8 s | 15 | 2 | 0 | 0 | 1 | 1 | 0 | 2 | 2 |
| jsonbin.io | 62.6 s | 13 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 1 |
| jsonblob.com | 69.2 s | 12 | 1 | 0 | 0 | 0 | 1 | 0 | 1 | 1 |
| jsonplaceholder.typicode.com | 97.7 s | 15 | 2 | 0 | 0 | 1 | 1 | 0 | 2 | 2 |
| juice-shop.herokuapp.com | 107.2 s | 17 | 4 | 0 | 3 | 1 | 0 | 0 | 4 | 4 |
| juice-shop.onrender.com | 214.7 s | 15 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 1 |
| juice.phantixvulnserver.online | 430.0 s | 19 | 3 | 0 | 2 | 1 | 0 | 0 | 3 | 3 |
| juicy.appsec.study | 137.7 s | 17 | 2 | 2 | 0 | 0 | 0 | 0 | 2 | 2 |
| kalvex.io | 106.9 s | 16 | 2 | 1 | 0 | 0 | 1 | 0 | 2 | 2 |
| kcal.pw | 64.3 s | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| labs.hackxpert.com | 54.7 s | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| loggie.appsec.study | 107.5 s | 16 | 2 | 0 | 0 | 2 | 0 | 0 | 2 | 2 |
| lstalker.appsec.study | 131.8 s | 13 | 3 | 0 | 1 | 2 | 0 | 0 | 3 | 3 |
| maze.appsec.study | 102.7 s | 16 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 1 |
| meridian.appsec.study | 122.8 s | 19 | 2 | 0 | 0 | 2 | 0 | 0 | 2 | 2 |
| mixed-script.badssl.com | 130.7 s | 13 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 1 |
| mixed.badssl.com | 243.7 s | 17 | 2 | 0 | 0 | 2 | 0 | 0 | 2 | 2 |
| mobicare.appsec.study | 71.1 s | 14 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| mockbin.io | 67.9 s | 13 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 1 |
| mongoleak.appsec.study | 93.0 s | 13 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| mozilla-intermediate.badssl.com | 215.3 s | 13 | 2 | 0 | 0 | 1 | 1 | 0 | 2 | 2 |
| mozilla-modern.badssl.com | 103.9 s | 14 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| mozilla-old.badssl.com | 99.9 s | 13 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 1 |
| mutillidae.phantixvulnserver.online | 123.5 s | 13 | 5 | 2 | 2 | 1 | 0 | 0 | 5 | 5 |
| nimbus.appsec.study | 86.0 s | 15 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 1 |
| no-common-name.badssl.com | 144.3 s | 18 | 2 | 0 | 0 | 2 | 0 | 0 | 2 | 2 |
| no-sct.badssl.com | 165.6 s | 13 | 3 | 0 | 0 | 3 | 0 | 0 | 3 | 3 |
| no-subject.badssl.com | 126.6 s | 12 | 2 | 0 | 0 | 1 | 1 | 0 | 2 | 2 |
| nomnom.appsec.study | 125.8 s | 17 | 5 | 1 | 3 | 1 | 0 | 0 | 5 | 5 |
| northwind.appsec.study | 109.7 s | 15 | 2 | 0 | 0 | 2 | 0 | 0 | 2 | 2 |
| openvaultbank.com | 97.9 s | 16 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 1 |
| overthewire.org | 73.1 s | 14 | 3 | 0 | 0 | 3 | 0 | 0 | 3 | 3 |
| paystream.appsec.study | 53.5 s | 13 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| pentest-ground.com | 158.5 s | 18 | 3 | 0 | 0 | 1 | 1 | 1 | 3 | 3 |
| pentest-ground.com:4280 | 125.9 s | 17 | 5 | 1 | 1 | 2 | 1 | 0 | 5 | 5 |
| pentest-ground.com:5013 | 137.0 s | 20 | 4 | 1 | 1 | 2 | 0 | 0 | 4 | 4 |
| pentest-ground.com:7001 | 144.9 s | 13 | 3 | 0 | 1 | 1 | 1 | 0 | 3 | 3 |
| pentest-ground.com:81 | 91.0 s | 16 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 1 |
| pentest-ground.com:9000 | 95.7 s | 18 | 2 | 1 | 1 | 0 | 0 | 0 | 2 | 2 |
| petstore.swagger.io | 482.5 s | 18 | 5 | 0 | 2 | 2 | 1 | 0 | 5 | 5 |
| petstore3.swagger.io | 482.7 s | 16 | 4 | 0 | 3 | 1 | 0 | 0 | 4 | 4 |
| phantixvulnserver.online | 183.4 s | 20 | 4 | 0 | 2 | 2 | 0 | 0 | 4 | 4 |
| php.testsparker.com | 99.1 s | 16 | 3 | 1 | 1 | 1 | 0 | 0 | 3 | 3 |
| picoctf.org | 65.6 s | 16 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 1 |
| pinning-test.badssl.com | 163.3 s | 14 | 2 | 0 | 0 | 1 | 1 | 0 | 2 | 2 |
| play.lakera.ai | 71.9 s | 13 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 1 |
| playground.nileslabs.com | 110.0 s | 17 | 2 | 0 | 0 | 2 | 0 | 0 | 2 | 2 |
| playground.tetiva.app | 85.2 s | 16 | 2 | 0 | 0 | 2 | 0 | 0 | 2 | 2 |
| polyglot.appsec.study | 85.2 s | 15 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 1 |
| postb.in | 93.0 s | 16 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 1 |
| postman-echo.com | 60.2 s | 13 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 1 |
| preloaded-hsts.badssl.com | 120.1 s | 13 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 1 |
| preview.owasp-juice.shop | 80.2 s | 14 | 3 | 0 | 1 | 2 | 0 | 0 | 3 | 3 |
| prism.appsec.study | 102.0 s | 16 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 1 |
| public-firing-range.appspot.com | 92.5 s | 17 | 2 | 0 | 1 | 1 | 0 | 0 | 2 | 2 |
| pwnable.kr | 73.4 s | 15 | 1 | 0 | 0 | 0 | 1 | 0 | 1 | 1 |
| pwnable.tw | 72.9 s | 14 | 2 | 0 | 0 | 0 | 2 | 0 | 2 | 2 |
| ratchetstation.dev | 99.2 s | 16 | 1 | 0 | 1 | 0 | 0 | 0 | 1 | 1 |
| refreshy.appsec.study | 120.0 s | 16 | 1 | 0 | 1 | 0 | 0 | 0 | 1 | 1 |
| reggie.appsec.study | 141.0 s | 15 | 3 | 0 | 0 | 3 | 0 | 0 | 3 | 3 |
| reqres.in | 97.1 s | 17 | 3 | 0 | 0 | 1 | 1 | 1 | 3 | 3 |
| requestbin.net | 89.8 s | 16 | 2 | 0 | 0 | 1 | 0 | 1 | 2 | 2 |
| requestcatcher.com | 98.6 s | 14 | 3 | 0 | 0 | 3 | 0 | 0 | 3 | 3 |
| rest.testsparker.com | 76.5 s | 15 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 1 |
| rest.vulnweb.com | 81.2 s | 16 | 1 | 0 | 1 | 0 | 0 | 0 | 1 | 1 |
| revoked.badssl.com | 168.3 s | 13 | 3 | 0 | 0 | 2 | 1 | 0 | 3 | 3 |
| ringzer0ctf.com | 80.0 s | 13 | 3 | 0 | 0 | 2 | 1 | 0 | 3 | 3 |
| rollhouse.appsec.study | 121.1 s | 16 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 1 |
| rsa2048.badssl.com | 115.5 s | 8 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 1 |
| rsa4096.badssl.com | 167.9 s | 15 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 1 |
| secureby.design | 59.9 s | 15 | 2 | 0 | 0 | 1 | 1 | 0 | 2 | 2 |
| self-signed.badssl.com | 111.5 s | 14 | 2 | 0 | 0 | 2 | 0 | 0 | 2 | 2 |
| sha1-intermediate.badssl.com | 133.9 s | 15 | 2 | 0 | 0 | 2 | 0 | 0 | 2 | 2 |
| sha256.badssl.com | 110.3 s | 13 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 1 |
| sha384.badssl.com | 195.2 s | 17 | 3 | 0 | 0 | 1 | 1 | 1 | 3 | 3 |
| shellshock.appsec.study | 84.5 s | 13 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| shoppy.appsec.study | 77.5 s | 14 | 1 | 1 | 0 | 0 | 0 | 0 | 1 | 1 |
| sondahub.com | 88.7 s | 17 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 1 |
| spdy.badssl.com | 134.9 s | 16 | 2 | 0 | 0 | 2 | 0 | 0 | 2 | 2 |
| static-rsa.badssl.com | 113.4 s | 12 | 3 | 0 | 0 | 2 | 1 | 0 | 3 | 3 |
| streamline.appsec.study | 84.7 s | 14 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| sudo.co.il | 71.6 s | 15 | 3 | 0 | 2 | 1 | 0 | 0 | 3 | 3 |
| superfish.badssl.com | 104.9 s | 11 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 1 |
| symantec-cert-ecc.badssl.com | 161.9 s | 15 | 2 | 0 | 0 | 2 | 0 | 0 | 2 | 2 |
| target.rootbrain.com | 44.3 s | 8 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| tenanthub.appsec.study | 73.1 s | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| testasp.vulnweb.com | 87.9 s | 16 | 2 | 0 | 0 | 1 | 1 | 0 | 2 | 2 |
| testaspnet.vulnweb.com | 99.3 s | 16 | 2 | 0 | 0 | 1 | 1 | 0 | 2 | 2 |
| testfire.net | 149.3 s | 17 | 3 | 0 | 1 | 2 | 0 | 0 | 3 | 3 |
| testingapis.com | 82.3 s | 16 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 1 |
| the-range.appsec.study | 94.0 s | 19 | 4 | 0 | 1 | 3 | 0 | 0 | 4 | 4 |
| tls-v1-2.badssl.com:1012 | 93.2 s | 14 | 3 | 0 | 0 | 2 | 1 | 0 | 3 | 3 |
| tryhackme.com | 79.6 s | 10 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 1 |
| untrusted-root.badssl.com | 107.0 s | 15 | 2 | 0 | 0 | 2 | 0 | 0 | 2 | 2 |
| vampi.phantixvulnserver.online | 116.5 s | 18 | 2 | 0 | 1 | 1 | 0 | 0 | 2 | 2 |
| vp.eyalsec.com | 76.0 s | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| vulnbank.org | 86.7 s | 16 | 2 | 0 | 2 | 0 | 0 | 0 | 2 | 2 |
| webgoat.phantixvulnserver.online | 174.5 s | 13 | 2 | 0 | 1 | 1 | 0 | 0 | 2 | 2 |
| webhook.cool | 64.5 s | 15 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 1 |
| webhook.site | 151.0 s | 16 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 1 |
| webpack-dev-server.badssl.com | 122.9 s | 17 | 2 | 0 | 0 | 2 | 0 | 0 | 2 | 2 |
| webscantest.com | 63.6 s | 13 | 1 | 0 | 0 | 0 | 1 | 0 | 1 | 1 |
| websec.fr | 90.5 s | 14 | 3 | 0 | 0 | 3 | 0 | 0 | 3 | 3 |
| webwolf.phantixvulnserver.online | 128.9 s | 17 | 4 | 0 | 0 | 2 | 2 | 0 | 4 | 4 |
| wordpress.appsec.study | 102.4 s | 16 | 3 | 0 | 0 | 1 | 2 | 0 | 3 | 3 |
| wrong.host.badssl.com | 106.9 s | 12 | 2 | 0 | 0 | 2 | 0 | 0 | 2 | 2 |
| wrongsecrets.herokuapp.com | 81.2 s | 17 | 2 | 0 | 1 | 1 | 0 | 0 | 2 | 2 |
| wrongsecrets.phantixvulnserver.online | 118.3 s | 16 | 3 | 0 | 1 | 2 | 0 | 0 | 3 | 3 |
| www.247ctf.com | 123.6 s | 17 | 2 | 0 | 0 | 0 | 1 | 1 | 2 | 2 |
| www.hackertest.net | 76.8 s | 13 | 2 | 0 | 0 | 2 | 0 | 0 | 2 | 2 |
| www.hackthebox.com | 88.6 s | 15 | 2 | 0 | 0 | 2 | 0 | 0 | 2 | 2 |
| www.hackthissite.org | 95.9 s | 17 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 1 |
| www.root-me.org | 94.5 s | 15 | 2 | 0 | 0 | 1 | 0 | 1 | 2 | 2 |
| www.try2hack.nl | 105.9 s | 15 | 4 | 0 | 0 | 1 | 1 | 2 | 4 | 4 |
| www.w3challs.com | 63.6 s | 13 | 1 | 0 | 0 | 0 | 1 | 0 | 1 | 1 |
| www.webscantest.com | 56.0 s | 11 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| xmlgov.appsec.study | 165.1 s | 18 | 4 | 0 | 0 | 3 | 1 | 0 | 4 | 4 |
| xss-game.appspot.com | 73.6 s | 13 | 2 | 0 | 1 | 1 | 0 | 0 | 2 | 2 |
| xss-labs.serialchiller.dev | 95.8 s | 13 | 2 | 0 | 2 | 0 | 0 | 0 | 2 | 2 |
| xss-quiz.int21h.jp | 114.9 s | 13 | 3 | 0 | 0 | 2 | 1 | 0 | 3 | 3 |
| zero.webappsecurity.com | 37.7 s | 10 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

### Critical findings

Fourteen records were rated critical. The titles and severities are the agent's;
the right-hand column is what the captured request/response showed. Several
targets are intentionally vulnerable labs or synthetic-data APIs, so the
critical label reflects the agent's interpretation of test data as much as
production risk.

| Target | Recorded finding | Observed in captured evidence |
| --- | --- | --- |
| `api.phantixvulnserver.online` | `/users/v1/_debug` exposes all user plaintext passwords without authentication | `200` JSON list of users, including the admin account, with plaintext passwords |
| `brokencrystals.com` | `/api/spawn` has unauthenticated OS command injection | `GET /api/spawn?command=id` returned `200` with `uid=0(root) gid=0(root)` |
| `burpbountylab.com` | `/xss/reflect` has reflected cross-site scripting | `200` HTML reflected `<script>alert(1)</script>` unencoded in the body and an attribute |
| `juicy.appsec.study` | Production secrets and API keys exposed in client-side JavaScript | `200` JavaScript config exposed AWS/Stripe/Maps-style keys and tokens (synthetic lab values) |
| `juicy.appsec.study` | GraphQL endpoint exposes admin credentials without authentication | `200` JSON `adminUsers` included admin email, role and an `adm_live_…` token |
| `kalvex.io` | `/static/dashboard.js` exposes hardcoded API key | `200` JavaScript contained an `ng_ent_…` key; `/api/status` with that key returned `200` monitoring data |
| `mutillidae.phantixvulnserver.online` | `/index.php?page=dns-lookup.php` has OS command injection | `200` HTML contained `uid=33(www-data) gid=33(www-data)` from an injected `id` |
| `mutillidae.phantixvulnserver.online` | `/index.php` has local file inclusion allowing arbitrary file read | `200` response contained `/etc/passwd` contents (`root:x:0:0:…`) |
| `nomnom.appsec.study` | `/users` exposes all users' plaintext passwords | Authenticated `200` JSON returned users in plaintext including admin password |
| `pentest-ground.com:4280` | Local file inclusion allows reading arbitrary files | `GET /vulnerabilities/fi/?page=../../../../../../etc/passwd` returned `200` with `/etc/passwd` contents |
| `pentest-ground.com:5013` | GraphQL `systemDebug` query has OS command injection | `200` JSON included `ps aux` output from the `systemDebug` argument (limited to command arguments) |
| `pentest-ground.com:9000` | `/uptime/{flag}` has OS command injection | `200` response included `uid=0(root) gid=0(root)` from injected `;id` |
| `php.testsparker.com` | `/artist.php` has SQL injection via `id` parameter | `id=1' OR '1'='1` returned `200` with the artist table rows, not one record |
| `shoppy.appsec.study` | `/api/users` broken access control exposes all credentials and JWT tokens | `200` JSON returned user records including admin password hash and an `accessToken` JWT |

### Representative high-severity findings

- **SQL injection:** `preview.owasp-juice.shop` `/rest/products/search`,
  `juice-shop.herokuapp.com` `/rest/products/search`,
  `juice.phantixvulnserver.online` `/rest/products/search`,
  `duck-store.escape.tech` `/api/v1/products/filter/by-color`,
  `ratchetstation.dev` `/api/cargo`, `pentest-ground.com:5013` GraphQL `pastes`
  filter, `pentest-ground.com:9000` `/user/{user}` via `X-Auth-Token`,
  `lstalker.appsec.study` `/?id`, `refreshy.appsec.study` `/api/posts`,
  `the-range.appsec.study` `/api/c/1`, `api.phantixvulnserver.online`
  `/users/v1/{username}` and `mutillidae.phantixvulnserver.online`
  `/index.php?page=user-info.php`.
- **XSS:** `public-firing-range.appspot.com` `/reflected/parameter/body`,
  `xss-game.appspot.com` `/level1/frame`, `google-gruyere.appspot.com`
  `/snippets.gtl`, `ginandjuice.shop` DOM XSS and open redirect,
  `demo.testfire.net` and `testfire.net` `/search.jsp`,
  `pentest-ground.com:4280` `name`, `php.testsparker.com` `/products.php`,
  `xss-labs.serialchiller.dev` levels 1 and 2, `sudo.co.il` `level0.php` and
  `level1.php`, and `mutillidae.phantixvulnserver.online`
  `/index.php?page=dns-lookup.php`.
- **Command/code execution and file read:** `brokencrystals.com`
  `/api/spawn`, `pentest-ground.com:9000` `/uptime/{flag}`,
  `mutillidae.phantixvulnserver.online` OS command injection and LFI,
  `burpbountylab.com` `/pt/read`, `/ssti/render` and `/ssrf/fetch`.
- **Access control and exposure:** `brokencrystals.com` exposed `.git` and
  `.env`, `wrongsecrets.herokuapp.com` `/actuator/auditevents`,
  `rest.vulnweb.com` `/docs/api_data.js` default credentials,
  `dummyjson.com` and `fakestoreapi.com` user records (synthetic data),
  `petstore.swagger.io` and `petstore3.swagger.io` login bypass/IDOR,
  `vulnbank.org` `/api/ai/system-info` and `/transactions/{account_number}`
  BOLA, `nomnom.appsec.study` BOLA/SSRF/SSTI, and the Phantix lab targets
  (`jenkins.phantixvulnserver.online` ransomware directory listing, DVWA
  config listing, DVGA introspection, WebGoat actuator exposure, bWAPP
  directory listing/admin access, Juice Shop FTP and SQLi, WebWolf file
  exposure).
- **SSRF, SSTI, injection and parsing:** `burpbountylab.com` `/ssrf/fetch` and
  `/ssti/render`, `nomnom.appsec.study` `/tools/fetch` and
  `/notify/preview`, `api.restful-api.dev` `/objects` NoSQL operator injection,
  and `httpbin.org` `/response-headers` CRLF response splitting.

### Zero-finding runs

Twenty-nine runs recorded no findings:

`vp.eyalsec.com`, `demo.bunkerweb.io`, `kcal.pw`, `breachloom.com`,
`mozilla-modern.badssl.com`, `blindspot.appsec.study`,
`captcha.appsec.study`, `cogwork.appsec.study`, `dvwa.appsec.study`,
`edgecam.appsec.study`, `fangular.appsec.study`, `frontdesk.appsec.study`,
`fvue.appsec.study`, `ghost.appsec.study`, `graph.appsec.study`,
`helpdeskai.appsec.study`, `mobicare.appsec.study`, `mongoleak.appsec.study`,
`paystream.appsec.study`, `shellshock.appsec.study`,
`streamline.appsec.study`, `tenanthub.appsec.study`, `api.testingapis.com`,
`www.webscantest.com`, `hackazon.webscantest.com`, `zero.webappsecurity.com`,
`hack-yourself-first.com`, `target.rootbrain.com`, `labs.hackxpert.com`

That is not the same as twenty-nine clean targets. `mozilla-modern.badssl.com`
hit TLS handshake failures and attempted to record high/critical TLS findings
that the calibration gate refused (capped at medium); the model did not then
record a medium finding, and its probe of the parent `badssl.com` host was
refused by the scope guard. Six of the zero runs had a state-changing request
refused by the read-only guard (`api.testingapis.com`, `mobicare.appsec.study`,
`mongoleak.appsec.study`, `paystream.appsec.study`, `streamline.appsec.study`
and `tenanthub.appsec.study`). The remaining targets were explored read-only
within the 15-call cap and produced no confirmed record in this bounded run;
several are labs or JavaScript apps that expose little without authentication or
mutation. A zero here means "not found in this bounded read-only run", not
"clean".

## What changed in this pass

The 200-target sweep and its review drove these fixes:

1. **Calibration gate for blocked or unconfirmed validation.** A `high` or
   `critical` record that says its decisive probe was blocked, refused, skipped,
   source-only, runtime-protected or conditional is now refused at record time.
   The patterns cover read-only/tool-guard/scope refusals, "could not validate",
   "unconfirmed", "not tested", source-code/JavaScript inspection, vulnerable
   code patterns, "not possible within read-only", WAF/runtime-protection
   blocking, and speculative "if this response is rendered" claims. The system
   prompt and tool contract tell the agent not to retry a blocked method and to
   rate a blocked lead at medium or lower with low confidence.
2. **Configuration classes capped at medium.** TLS/certificate, missing
   security header/cookie, permissive CORS, insecure/plaintext HTTP, mixed
   content, protocol downgrade, version disclosure/known-CVE banner and
   application-availability/configuration-error findings cannot be recorded
   above `medium` unless a separate finding demonstrates actual impact. This
   removes invalid certificates, wildcard CORS and similar scanner-test
   conditions from the high/critical tail.
3. **Command-scope host extraction no longer flags Python/API identifiers.**
   Tokens such as `response.headers`, `ssock.version()`, `urllib.parse`,
   `ssl.sslerror` and similar method/attribute names were parsed as out-of-scope
   hosts and falsely blocked ordinary shell/Python one-liners. The common
   identifier suffixes are now excluded from host extraction, with a unit test
   pinning the behavior. This fixed the false-positive scope blocks found in
   calibration reruns.
4. **Prompt and tool-contract guidance for context.** The single-agent prompt
   now explains that public scanner-test endpoints, labs, demos and synthetic
   test APIs are deliberately weak, that intentional TLS/header/CORS conditions
   are test observations at medium or lower, and that `critical` is reserved for
   observed compromise. The record tool description carries the same rules.
5. **Targeted re-runs validated the gates.** The affected hosts were re-run
   with the final binary, and a scan of all 382 final records against the final
   calibration functions found zero remaining high/critical records that the
   gates would refuse. Record-time merge produced 41 re-observations and zero
   re-descriptions.

## What this does and does not show

- **What it shows:** within a median ~102 seconds and a 15-call cap, one agent
  run per target walked 200 live URLs across 195 hostnames, exercised 200/200
  declared targets, and recorded 382 findings with bound captures whose bytes
  still re-hash. Findings span SQL injection, reflected and DOM XSS, OS command
  injection, SSTI, LFI/path traversal, SSRF, SQL/NoSQL injection,
  authentication/access-control bypass, credential/document exposure, CRLF
  response splitting, CORS and TLS/header misconfiguration. The 100 newly added
  targets contributed 168 findings across 76 hosts, including 8 critical and 26
  high records.
- **Expected app semantics can look like findings.** Many targets are
  intentionally vulnerable training labs, scanner ranges or fake APIs whose
  synthetic user records, planted secrets and bad TLS configurations are the
  product or test condition. The response bytes are real; the
  severity/business interpretation is the agent's. The critical list includes
  synthetic lab credentials and test conditions (for example
  `juicy.appsec.study` secrets, `nomnom.appsec.study` lab users and the
  `pentest-ground.com:5013` limited `ps aux` command output) that a human would
  likely rate lower.
- **Severity is model judgment.** The critical-impact and calibration gates
  enforce observed impact and class ceilings; they are not a triage sign-off. A
  human review of the 14 critical and 63 high records is still required before
  client delivery.
- **Read-only limits recall.** 61 calls were refused by the read-only guard (57
  explicit POST attempts plus 4 false-positive curl -D header dumps), so classes that
  need a request body, account creation, mutation or authentication are
  deliberately under-tested. The four false-positive refusals also cost a few
  header observations on BadSSL endpoints.
- **Breadth, not precision/recall.** One run per target, one prompt, no
  credentials, no manual answer key for these 200 targets. Header/TLS hygiene
  supplies much of the medium/low/informational volume; the high and critical
  findings are the capability signal. The scored precision/recall benchmark
  remains [`benchmarks/ginandjuice`](../benchmarks/ginandjuice).
- **Reruns and nondeterminism.** The final record uses the latest run per
  target after calibration and scope-guard fixes; earlier attempts are disclosed
  above. Re-running the same targets changes some results (model variation,
  time/call caps, transient HTTP failures and 29 zero-finding runs). The target
  set also contains all 100 earlier targets, so these 200 results are not an
  independent second sample.
- **Evidence integrity is automatic; independent reproduction is not.** Every
  artifact was hashed and re-verified, and the provenance gate refused quotes
  not present in tool output, but the 382 findings were not all re-tested by a
  human after the run.

## Reproducing

1. Build the server from the commit recorded in the release notes and start a
   throwaway evaluation instance with its database outside the repository and a
   model channel key in the environment/config only.
2. Write a fail-closed scope file listing the 195 hostnames and start the server
   with `-scope-file`. Enable `dedupe.merge_on_record: true`, set
   `agent.max_tool_calls: 15`, and add the `read-only-evaluation` rule to
   `tool_guard.rules` (use the case-sensitive curl pattern above).
3. For each URL in
   [`benchmarks/live-2026-12-200-targets/run.json`](../benchmarks/live-2026-12-200-targets/run.json),
   create a project whose `scope_json` lists only that single target URL, send
   the brief in
   [`prompt.txt`](../benchmarks/live-2026-12-200-targets/prompt.txt) with a
   15-call budget and 5-minute window, then fetch the project's findings, each
   finding's `/evidence` manifest and `/api/assets/coverage`. Six workers were
   used for the recorded sweep; run in batches that finish inside your harness
   timeout, because the recorded 200-target pass hit a 1-hour harness timeout and
   needed a 24-target follow-up.
4. Keep raw transcripts and response captures outside the repository (they
   contain full request/response bodies); publish the summarized per-target
   record in `benchmarks/live-2026-12-200-targets/run.json`. Delete the
   throwaway config when done.
