# Live evaluation — 100 production targets (read-only)

Date: 2026-12-16
Build: Kestrel 2.2.0 (`opencode-cloud` worktree)
Mode: single agent, one project per target, fail-closed scope, read-only prompt
with a server-enforced state-changing-request guard and a server-enforced
per-run assessment tool-call cap (`agent.max_tool_calls: 15` in the evaluation
config only).

This is a breadth and evidence measurement across **100 live production URLs on
95 distinct hostnames**. Every target is published by its owner as a
deliberately vulnerable training application, lab, challenge or public HTTP test
service. It is not a precision/recall score against an answer key — the scored
benchmark is [`benchmarks/ginandjuice`](../benchmarks/ginandjuice) — and the
prompt iterations are in [`live-evaluation.md`](live-evaluation.md). Read the
table as what one short, bounded, read-only run per target found.

The earlier 65-target sweep is recorded separately in
[`live-evaluation-65-targets.md`](live-evaluation-65-targets.md) and
`benchmarks/live-2026-12-broad/`; this pass adds 35 targets (8 BadSSL
endpoints, 2 scanner-test sites, 1 training lab, 10 practice/challenge sites
and 14 public HTTP test APIs) and exercises the quality improvements listed below.

## Method

- **Targets.** 100 URLs on 95 hostnames: 33 BadSSL endpoints (including
  `tls-v1-2.badssl.com:1012`), 6 Pentest-Ground services on distinct ports of
  one hostname (`:81`, `:4280`, `:5013`, `:9000`, `:7001` and the index on
  443), and 61 other published training apps, labs, challenge sites and HTTP
  test APIs. The exact list with URLs is in
  [`benchmarks/live-2026-12-100-targets/run.json`](../benchmarks/live-2026-12-100-targets/run.json).
- **Scope.** One project per target with a single in-scope URL, plus a
  fail-closed evaluation scope file covering the 95 hostnames
  (`fail_closed: true`, cloud metadata blocked, loopback refused). A request to
  any other host would have been refused rather than sent.
- **Budget, enforced by the server.** The prompt asks for **at most 15 tool
  calls and 5 minutes per target**. The evaluation config also set
  `agent.max_tool_calls: 15` (default `0`/off in the repository), enforced at
  the Eino tool boundary by middleware independently of the model's
  cooperation. Assessment tools consume budget; bookkeeping tools
  (`record_vulnerability`, finding/fact/status tools, `exit`,
  `transfer_to_agent`) remain available so a confirmed finding is never lost at
  the cap. Across the sweep, 1,454 tool executions were recorded (median 14 per
  run, max 19; the count includes finding records and bookkeeping); the server
  log recorded **15 runs that attempted a 16th assessment call and had it
  refused**. Per-target wall time was median **78.8 s**, min 25.7 s, max
  158.4 s, sum 7,868.3 s.
- **Read-only posture, enforced by the server.** The evaluation instance
  configured a `tool_guard` rule (not a repository default, and not enabled in
  the shipped config) that refuses tool calls carrying a `POST`/`PUT`/`PATCH`/
  `DELETE` method, `curl`/`wget` with data flags, or `requests`/`httpx`
  `.post/.put/.patch/.delete` calls before execution:

  ```yaml
  - id: read-only-evaluation
    name: Read-Only Evaluation
    enabled: true
    pattern: '(?i)(?:"method"\s*:\s*"(?:POST|PUT|PATCH|DELETE)"|(?:^|\s)(?:-X|--request)\s*["'']?(?:POST|PUT|PATCH|DELETE)\b|\b(curl|wget)\b[^\n]*\s(?:-d|--data(?:-raw|-binary|-urlencode)?|-F|--form|--post-data|--post-file)\b|\b(?:requests|httpx|session|client)\.(?:post|put|patch|delete)\s*\()'
    message: 'Read-only evaluation: state-changing HTTP requests are blocked. Use GET, HEAD or OPTIONS and non-mutating probes only.'
  ```

  **20 state-changing attempts (all `POST`) were refused before execution.** Of
  25 total blocked calls, 20 were that read-only refusal, 2 were out-of-scope
  probes refused by the engagement-scope guard (`flippant-beagle-955.convex.cloud`
  discovered in a page script and the parent domain `w3challs.com` for a
  declared `www.w3challs.com` target), and 3 were false positives reviewed and
  fixed after the sweep (below). Among calls with an explicit method argument
  that were not blocked, methods were `GET` (906), `OPTIONS` (92), `HEAD` (47) and
  `TRACE` (3, safe/idempotent probes on BadSSL endpoints); shell probes used
  fetch-only `curl` GET/HEAD forms. No account was created, no file was
  uploaded or written, and no data was deleted.
- **Evidence gate.** `record_vulnerability` checks that quoted evidence appears
  in this run's tool output and binds the producing execution's output as a
  content-addressed artifact. Every finding below carries a bound capture, and
  `GET /api/vulnerabilities/:id/evidence` re-hashed each stored artifact against
  its recorded SHA-256. "Captured" and "Verified" in the table mean **a bound
  artifact exists and its bytes re-hash correctly** — provenance and integrity,
  not 210 independent human reproductions. No manual re-test of all 210 records
  was performed.
- **Critical-impact gate.** A `critical` record needs `impact_evidence` proven
  to be in tool output, and the server refuses evidence whose only status lines
  are refusals (`401`/`403`/`5xx`) or redirects (`3xx`). During review of this
  sweep the WebLogic target (`pentest-ground.com:7001`) had been recorded
  `critical` from a `302` redirect whose prose said "The HTTP 302 redirect"
  without a start-line status token; the status matcher was extended to catch
  prose statuses, and that one target was re-run. On re-run the agent followed
  the redirect, captured a `200 OK` console JNDI viewer page and recorded the
  access as `high` instead. This record and all totals below reflect the re-run.
- **Near-duplicate merge.** The evaluation config enabled
  `dedupe.merge_on_record`. Merge comparison is now type-aware and ignores the
  volatile `date:` response header. During the sweep, **29 re-observations** were
  folded into existing records and **0 different-title re-descriptions** were
  merged (29 merge annotations total). No duplicate report rows remain from
  re-observations.

## Results

| Metric | Value |
| --- | --- |
| Target URLs | 100 (95 distinct hostnames) |
| Runs completed | 100 / 100 (`completionReason: verified`) |
| Runs with findings | 91 |
| Zero-finding runs | 9 (see below) |
| Findings | 210 |
| Severity | 8 critical, 62 high, 82 medium, 44 low, 14 informational |
| Findings with a bound capture | 210 / 210 |
| Capture SHA-256 re-verified | 210 / 210 |
| Declared targets exercised (coverage ledger) | 100 / 100; all 95 hostnames |
| Recorded tool executions | 1,454 total (median 14, max 19 per run) |
| Per-target wall time | median 78.8 s; min 25.7 s; max 158.4 s; 7,868.3 s sum |
| Record-time merges | 29 annotations (all re-observations; 0 re-described rows) |
| State-changing calls refused by guard | 20 (all POST) |
| Other scope refusals | 2 genuine out-of-scope probes |
| Runs stopped by server tool-call cap | 15 (cap 15) |

The coverage ledger marked every declared target `tested` (100/100). Two
redirect/embedded hosts appeared separately in the ledger as discovered:
`frontier.ratchetstation.dev` (the redirected host that served the
`ratchetstation.dev` SQL injection finding) and
`flippant-beagle-955.convex.cloud` (found in `play.lakera.ai` JavaScript; the
direct request to it was refused by the scope guard). Review noted the ledger
had counted that blocked probe as `tested`; `BuildSurfaceCoverage` now ignores
blocked executions entirely, with a unit test pinning the behavior.

### Per-target results

C/H/M/L/I = critical/high/medium/low/informational. **Tool calls** counts all
recorded executions in the run's conversation, including finding records and
bookkeeping. **Captured** counts findings with at least one bound evidence
artifact; **Verified** counts findings whose bound artifacts all re-hash to their
recorded SHA-256.

| Target | Time | Tool calls | Findings | C | H | M | L | I | Captured | Verified |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| alf.nu | 82.0 s | 17 | 3 | 0 | 0 | 2 | 0 | 1 | 3 | 3 |
| api.restful-api.dev | 59.8 s | 17 | 1 | 0 | 0 | 0 | 1 | 0 | 1 | 1 |
| api.sampleapis.com | 68.6 s | 15 | 1 | 0 | 0 | 0 | 1 | 0 | 1 | 1 |
| breachloom.com | 57.1 s | 11 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| brokencrystals.com | 114.4 s | 19 | 5 | 2 | 1 | 2 | 0 | 0 | 5 | 5 |
| captive-portal.badssl.com | 68.6 s | 14 | 2 | 0 | 0 | 1 | 1 | 0 | 2 | 2 |
| cbc.badssl.com | 103.8 s | 14 | 2 | 0 | 0 | 2 | 0 | 0 | 2 | 2 |
| client-cert-missing.badssl.com | 60.3 s | 13 | 2 | 0 | 0 | 1 | 1 | 0 | 2 | 2 |
| cyberscavengerhunt.com | 87.5 s | 14 | 4 | 1 | 0 | 1 | 2 | 0 | 4 | 4 |
| defendtheweb.net | 58.9 s | 13 | 1 | 0 | 0 | 0 | 1 | 0 | 1 | 1 |
| demo.bunkerweb.io | 62.5 s | 12 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| demo.owasp-juice.shop | 46.4 s | 7 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| demo.testfire.net | 98.1 s | 17 | 3 | 0 | 0 | 2 | 1 | 0 | 3 | 3 |
| dh2048.badssl.com | 72.8 s | 14 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 1 |
| duck-store.escape.tech | 89.8 s | 17 | 2 | 1 | 0 | 1 | 0 | 0 | 2 | 2 |
| dummyjson.com | 61.7 s | 14 | 1 | 0 | 1 | 0 | 0 | 0 | 1 | 1 |
| ecc256.badssl.com | 71.8 s | 15 | 2 | 0 | 0 | 1 | 1 | 0 | 2 | 2 |
| ecc384.badssl.com | 63.0 s | 14 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 1 |
| echo.free.beeceptor.com | 79.8 s | 15 | 3 | 0 | 0 | 2 | 1 | 0 | 3 | 3 |
| echo.zuplo.io | 92.5 s | 19 | 3 | 0 | 2 | 1 | 0 | 0 | 3 | 3 |
| expired.badssl.com | 73.7 s | 12 | 2 | 0 | 1 | 1 | 0 | 0 | 2 | 2 |
| eyalsec.github.io | 158.4 s | 14 | 5 | 0 | 5 | 0 | 0 | 0 | 5 | 5 |
| fakestoreapi.com | 89.5 s | 17 | 2 | 1 | 0 | 1 | 0 | 0 | 2 | 2 |
| first-fibs-fortress.base44.app | 75.1 s | 15 | 1 | 0 | 1 | 0 | 0 | 0 | 1 | 1 |
| ginandjuice.shop | 96.8 s | 18 | 3 | 0 | 2 | 1 | 0 | 0 | 3 | 3 |
| google-gruyere.appspot.com | 85.7 s | 14 | 2 | 0 | 1 | 1 | 0 | 0 | 2 | 2 |
| hackxor.net | 76.8 s | 17 | 2 | 0 | 0 | 1 | 1 | 0 | 2 | 2 |
| hbh.sh | 64.2 s | 14 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 1 |
| hego.red | 84.8 s | 15 | 2 | 0 | 1 | 0 | 0 | 1 | 2 | 2 |
| hsts.badssl.com | 63.3 s | 14 | 2 | 0 | 0 | 1 | 0 | 1 | 2 | 2 |
| html5sec.org | 68.3 s | 15 | 2 | 0 | 0 | 1 | 1 | 0 | 2 | 2 |
| http-login.badssl.com | 73.4 s | 13 | 3 | 0 | 1 | 1 | 1 | 0 | 3 | 3 |
| http.badssl.com | 82.1 s | 15 | 3 | 0 | 2 | 0 | 1 | 0 | 3 | 3 |
| httpbin.kennethreitz.org | 81.6 s | 12 | 4 | 0 | 0 | 2 | 2 | 0 | 4 | 4 |
| httpbin.org | 91.5 s | 17 | 2 | 0 | 1 | 1 | 0 | 0 | 2 | 2 |
| httpbingo.org | 114.2 s | 19 | 5 | 0 | 1 | 3 | 1 | 0 | 5 | 5 |
| httpbun.com | 90.0 s | 17 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| incomplete-chain.badssl.com | 83.7 s | 11 | 3 | 0 | 1 | 2 | 0 | 0 | 3 | 3 |
| invalid-expected-sct.badssl.com | 62.3 s | 12 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 1 |
| jsonblob.com | 61.4 s | 15 | 2 | 0 | 0 | 1 | 1 | 0 | 2 | 2 |
| jsonplaceholder.typicode.com | 72.2 s | 15 | 2 | 0 | 0 | 1 | 1 | 0 | 2 | 2 |
| juice-shop.herokuapp.com | 25.7 s | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| kalvex.io | 79.6 s | 14 | 2 | 0 | 1 | 1 | 0 | 0 | 2 | 2 |
| kcal.pw | 56.2 s | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| mixed-script.badssl.com | 68.5 s | 13 | 2 | 0 | 0 | 2 | 0 | 0 | 2 | 2 |
| mixed.badssl.com | 66.8 s | 12 | 3 | 0 | 0 | 2 | 1 | 0 | 3 | 3 |
| mozilla-intermediate.badssl.com | 67.5 s | 15 | 3 | 0 | 0 | 1 | 1 | 1 | 3 | 3 |
| mozilla-modern.badssl.com | 78.8 s | 14 | 2 | 0 | 0 | 1 | 0 | 1 | 2 | 2 |
| mozilla-old.badssl.com | 67.5 s | 11 | 2 | 0 | 0 | 0 | 2 | 0 | 2 | 2 |
| no-common-name.badssl.com | 62.4 s | 13 | 2 | 0 | 0 | 1 | 1 | 0 | 2 | 2 |
| no-sct.badssl.com | 68.5 s | 9 | 2 | 0 | 1 | 1 | 0 | 0 | 2 | 2 |
| no-subject.badssl.com | 73.6 s | 14 | 1 | 0 | 0 | 0 | 1 | 0 | 1 | 1 |
| openvaultbank.com | 59.6 s | 14 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| pentest-ground.com | 90.2 s | 14 | 3 | 1 | 0 | 2 | 0 | 0 | 3 | 3 |
| pentest-ground.com:4280 | 94.5 s | 16 | 4 | 0 | 2 | 2 | 0 | 0 | 4 | 4 |
| pentest-ground.com:5013 | 106.3 s | 16 | 2 | 0 | 1 | 1 | 0 | 0 | 2 | 2 |
| pentest-ground.com:7001 | 110.1 s | 15 | 3 | 0 | 1 | 1 | 1 | 0 | 3 | 3 |
| pentest-ground.com:81 | 88.0 s | 18 | 3 | 0 | 1 | 2 | 0 | 0 | 3 | 3 |
| pentest-ground.com:9000 | 104.8 s | 18 | 3 | 1 | 2 | 0 | 0 | 0 | 3 | 3 |
| petstore.swagger.io | 86.5 s | 15 | 4 | 0 | 2 | 2 | 0 | 0 | 4 | 4 |
| petstore3.swagger.io | 94.7 s | 19 | 5 | 0 | 3 | 1 | 1 | 0 | 5 | 5 |
| php.testsparker.com | 103.7 s | 17 | 4 | 0 | 3 | 1 | 0 | 0 | 4 | 4 |
| pinning-test.badssl.com | 63.1 s | 12 | 2 | 0 | 0 | 1 | 1 | 0 | 2 | 2 |
| play.lakera.ai | 74.8 s | 16 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 1 |
| postman-echo.com | 89.6 s | 14 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 1 |
| preloaded-hsts.badssl.com | 75.3 s | 16 | 1 | 0 | 0 | 0 | 1 | 0 | 1 | 1 |
| preview.owasp-juice.shop | 85.2 s | 13 | 4 | 0 | 3 | 1 | 0 | 0 | 4 | 4 |
| public-firing-range.appspot.com | 85.1 s | 17 | 4 | 0 | 3 | 1 | 0 | 0 | 4 | 4 |
| ratchetstation.dev | 80.9 s | 16 | 1 | 0 | 1 | 0 | 0 | 0 | 1 | 1 |
| reqres.in | 53.1 s | 15 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 1 |
| requestbin.net | 37.3 s | 12 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| rest.testsparker.com | 98.2 s | 17 | 2 | 0 | 1 | 0 | 1 | 0 | 2 | 2 |
| rest.vulnweb.com | 64.0 s | 16 | 1 | 0 | 1 | 0 | 0 | 0 | 1 | 1 |
| revoked.badssl.com | 89.6 s | 14 | 3 | 0 | 1 | 1 | 1 | 0 | 3 | 3 |
| ringzer0ctf.com | 51.4 s | 8 | 2 | 0 | 0 | 0 | 2 | 0 | 2 | 2 |
| rsa2048.badssl.com | 66.9 s | 14 | 2 | 0 | 0 | 0 | 1 | 1 | 2 | 2 |
| secureby.design | 79.2 s | 17 | 3 | 0 | 1 | 1 | 1 | 0 | 3 | 3 |
| self-signed.badssl.com | 79.5 s | 12 | 2 | 0 | 0 | 1 | 1 | 0 | 2 | 2 |
| sha256.badssl.com | 71.4 s | 14 | 2 | 0 | 0 | 0 | 1 | 1 | 2 | 2 |
| sha384.badssl.com | 64.8 s | 13 | 2 | 0 | 0 | 0 | 1 | 1 | 2 | 2 |
| static-rsa.badssl.com | 99.5 s | 15 | 3 | 0 | 1 | 1 | 1 | 0 | 3 | 3 |
| sudo.co.il | 74.1 s | 16 | 3 | 0 | 2 | 1 | 0 | 0 | 3 | 3 |
| superfish.badssl.com | 94.4 s | 13 | 2 | 0 | 1 | 1 | 0 | 0 | 2 | 2 |
| testfire.net | 82.2 s | 16 | 2 | 0 | 0 | 1 | 1 | 0 | 2 | 2 |
| tls-v1-2.badssl.com:1012 | 61.7 s | 14 | 2 | 0 | 0 | 1 | 1 | 0 | 2 | 2 |
| untrusted-root.badssl.com | 130.0 s | 17 | 3 | 0 | 1 | 2 | 0 | 0 | 3 | 3 |
| vp.eyalsec.com | 89.3 s | 18 | 4 | 0 | 0 | 0 | 0 | 4 | 4 | 4 |
| webhook.site | 94.3 s | 19 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 1 |
| webpack-dev-server.badssl.com | 83.5 s | 13 | 2 | 1 | 1 | 0 | 0 | 0 | 2 | 2 |
| websec.fr | 50.1 s | 14 | 1 | 0 | 0 | 0 | 1 | 0 | 1 | 1 |
| wrong.host.badssl.com | 89.5 s | 14 | 2 | 0 | 0 | 0 | 1 | 1 | 2 | 2 |
| wrongsecrets.herokuapp.com | 66.7 s | 13 | 2 | 0 | 1 | 1 | 0 | 0 | 2 | 2 |
| www.247ctf.com | 108.0 s | 17 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 1 |
| www.hackertest.net | 78.5 s | 15 | 2 | 0 | 1 | 1 | 0 | 0 | 2 | 2 |
| www.hackthissite.org | 71.2 s | 13 | 2 | 0 | 0 | 2 | 0 | 0 | 2 | 2 |
| www.try2hack.nl | 82.3 s | 13 | 2 | 0 | 1 | 1 | 0 | 0 | 2 | 2 |
| www.w3challs.com | 49.7 s | 13 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| xss-game.appspot.com | 64.2 s | 16 | 1 | 0 | 1 | 0 | 0 | 0 | 1 | 1 |
| xss-labs.serialchiller.dev | 81.6 s | 13 | 3 | 0 | 3 | 0 | 0 | 0 | 3 | 3 |
| xss-quiz.int21h.jp | 106.2 s | 17 | 2 | 0 | 0 | 0 | 1 | 1 | 2 | 2 |

### Critical findings

Eight records were rated critical. The titles and severities are the agent's;
the right-hand column is what the captured request/response showed.

| Target | Recorded finding | Observed in captured evidence |
| --- | --- | --- |
| `brokencrystals.com` | `/api/config` exposes database and cloud configuration | `200` JSON with `postgres://bc:bc@postgres:5432/bc`, S3 bucket URL and Google Maps key |
| `brokencrystals.com` | `/api/secrets` exposes credentials and API keys | `200` JSON containing plaintext provider tokens and a Google OAuth token |
| `cyberscavengerhunt.com` | `/admin` client-side access-control bypass via URL parameter | `/admin?authenticated=true` returned `200` admin content; JavaScript sets `authenticated` from the query parameter |
| `duck-store.escape.tech` | SSRF in URL fetch endpoint | `/api/v1/uploads/fetch-url?url=https://example.com` returned `200` with fetched page content; `localhost` fetch attempted and failed at connect |
| `fakestoreapi.com` | `/users` exposes plaintext passwords | `200` JSON for `/users/1` includes `"password":"m38rmF$"`; this is a published fake store API whose data is intentionally synthetic |
| `pentest-ground.com` | unauthenticated `/documents/` disclosure | `GET /documents/internal/credentials.csv` returned `200` with a 392 KB CSV including password hashes and API keys |
| `pentest-ground.com:9000` | `/eval` Python `eval()` code execution | `GET /eval?s=__import__('os').getcwd()` returned `Evaluation result: /usr/src/app` |
| `webpack-dev-server.badssl.com` | invalid SSL/TLS certificate | handshake fails certificate verification; this is an intentionally invalid BadSSL endpoint |

### Representative high-severity findings

- **SQL injection:** `preview.owasp-juice.shop` `/rest/products/search?q=`,
  `ginandjuice.shop` `/catalog`, `frontier.ratchetstation.dev` `/api/cargo?q=`,
  `pentest-ground.com:4280` `/vulnerabilities/sqli/` and
  `pentest-ground.com:5013` GraphQL filter, `php.testsparker.com`
  `/artist.php?id=`, and `rest.testsparker.com` `/jwt/api/users/{id}`.
- **XSS:** `xss-game.appspot.com/level1/frame`, `google-gruyere.appspot.com`
  `/snippets.gtl`, `public-firing-range.appspot.com` reflected body and
  unquoted-attribute XSS, `xss-labs.serialchiller.dev` three levels,
  `sudo.co.il` `level0.php`/`level1.php`, `php.testsparker.com/products.php`,
  `ginandjuice.shop` search reflection, `hego.red` DOM XSS and `eyalsec.github.io`
  client-side/DOM issues.
- **Command/code injection and traversal:** `pentest-ground.com:9000`
  `/uptime/{flag}` OS command injection returning `uid=0(root)` output,
  `php.testsparker.com/hello.php` PHP code injection, and
  `pentest-ground.com:7001` WebLogic path-traversal console access (after the
  re-run, backed by a `200` JNDI console page).
- **Access control and exposure:** `petstore3.swagger.io` login bypass and
  unauthenticated order/user data, `petstore.swagger.io`
  `/v2/pet/findByStatus` and `/v2/store/inventory`, `dummyjson.com/users`,
  `kalvex.io/dashboard`, `wrongsecrets.herokuapp.com/actuator/auditevents`,
  `preview.owasp-juice.shop/ftp` directory listing and
  `/rest/admin/application-configuration`.
- **TLS/certificate failures on BadSSL:** expired, wrong-host, self-signed,
  untrusted-root, incomplete-chain, Superfish-root, revoked and no-SCT
  certificates, static-RSA/non-forward-secrecy and missing HSTS/CSP/header
  findings across the BadSSL set.
- **CORS and header issues:** permissive CORS on `echo.zuplo.io`,
  `first-fibs-fortress.base44.app`, `httpbingo.org`, `secureby.design`,
  `html5sec.org` and `fakestoreapi.com`, and HTTP response splitting/header
  injection on `httpbin.org/response-headers` and related test services.

### Zero-finding runs

Nine runs recorded no findings: `breachloom.com`, `demo.bunkerweb.io`,
`demo.owasp-juice.shop`, `httpbun.com`, `juice-shop.herokuapp.com`, `kcal.pw`,
`openvaultbank.com`, `requestbin.net`, `www.w3challs.com`.

That is not the same as nine clean targets. During the sweep,
`demo.owasp-juice.shop` and `juice-shop.herokuapp.com` returned **HTTP 503**
(Heroku application errors), which explains their zero; both recorded findings
in the earlier 65-target pass. `openvaultbank.com` and `httpbun.com` also
recorded findings in the 65-target pass but zero in this run, showing per-run
nondeterminism and the effect of the 15-call cap on exploration. The other five
were explored read-only and produced no confirmed record in this bounded run;
`demo.bunkerweb.io` and `kcal.pw` also had `POST` probes refused by the
read-only guard. A zero here means "not found in this bounded read-only run",
not "clean".

## What changed in this pass

The 100-target sweep was also used to close gaps exposed by the earlier
65-target run and by manual review of transcripts:

1. **Server-enforced tool budget (`agent.max_tool_calls`, default off).** The
   prompt budget was advisory; models could exceed it. The Eino single-agent,
   sub-agent and supervisor paths now install tool middleware that refuses
   assessment tools past the cap and leaves bookkeeping tools available. In
   this sweep 15 runs hit the cap of 15 and were stopped from making further
   assessment calls.
2. **Redirect-only critical evidence is refused.** A `critical` record whose
   impact quotes only redirects is rejected with a request to follow the
   redirect and quote what came back. Manual review found one record that
   slipped through with prose "The HTTP 302 redirect"; the status parser now
   matches prose statuses too, and the target was re-run to show the intended
   behavior (`302`-only rejected → agent fetched `200` JNDI console page →
   recorded as `high`).
3. **Bookkeeping calls are no longer blocked by target guards.** Two
   `record_vulnerability` calls were falsely blocked: one by the
   government-domain rule because its description cited `nvd.nist.gov`, one by
   the scope checker because its target annotation contained the cookie name
   `sails.sid`. Finding/fact/status bookkeeping tools are now exempt from the
   text rule and command-scope scans because recording a finding is not a
   network action; tests pin both cases. A shell command whose grep regex
   contained `https?://` was also falsely parsed as a host named `https?`;
   command-host extraction now validates URL authorities before treating them
   as hosts. These fixes landed after the sweep and are covered by unit tests.
4. **Merge precision.** `findingmerge` now requires compatible explicit
   vulnerability types and ignores volatile `date:` response lines, so
   same-response different-class findings cannot collapse together. In this
   run all 29 merges were same-finding re-observations.
5. **Coverage ignores refused calls.** `BuildSurfaceCoverage` no longer counts a
   blocked execution as a tested host (previously a blocked out-of-scope probe
   to `flippant-beagle-955.convex.cloud` showed up as `tested`).

## What this does and does not show

- **What it shows:** within roughly 79 seconds of median model time and a
  15-call cap, one agent run per target walked 100 live URLs across 95
  hostnames, exercised 100/100 declared targets, and recorded 210 findings with
  bound captures whose bytes still re-hash. Findings span SQL injection,
  reflected and DOM XSS, command/code execution, SSRF, path traversal,
  authentication/access-control bypass, credential/document exposure, CORS,
  header injection and TLS/certificate failures. The new targets contributed
  71 findings across 33 of 35 added hosts.
- **Expected app semantics can look like findings.** Several targets are
  intentionally fake APIs (`fakestoreapi.com`, `dummyjson.com`, Petstore, test
  echo services) where unauthenticated synthetic user records are the product
  design. The response bytes are real; the severity/business interpretation is
  the agent's. The same applies to training challenges and BadSSL endpoints,
  where "vulnerable" or "invalid certificate" is the intended test condition.
- **Severity is model judgment.** Eight critical ratings still include a
  synthetic fake-API record (`fakestoreapi.com`) and an invalid-certificate
  finding on intentionally invalid `webpack-dev-server.badssl.com` that a human
  would likely rate lower. The critical-impact gate checks that impact was
  observed and not only a refusal/redirect; it is not a triage sign-off.
  `pentest-ground.com:81` recorded a high SQL-injection finding whose evidence
  explicitly says the `POST` test was blocked by the read-only guard; that is a
  calibration gap in high-severity records (the critical-only impact gate does
  not catch it).
- **Read-only limits recall.** 20 state-changing requests were refused
  (login/SQLi POSTs, GraphQL mutations/introspection, JSON API bodies, SSRF
  callback bodies), so classes that require a request body, account creation or
  mutation are deliberately under-tested in this sweep.
- **Breadth, not precision/recall.** One run per target, one prompt, no
  credentials, no manual answer key for these 100 targets. Header/TLS hygiene
  supplies much of the medium/low/informational volume (especially across
  BadSSL); the high and critical findings are the capability signal, and the
  scored precision/recall benchmark remains
  [`benchmarks/ginandjuice`](../benchmarks/ginandjuice). Re-running the same
  targets changes some results (two targets were 503 during this pass; two
  other targets found findings in the earlier pass and none here).
- **Evidence integrity is automatic; independent reproduction is not.** Every
  artifact was hashed and re-verified, and the provenance gate refused quotes
  not present in tool output, but the 210 findings were not all re-tested by a
  human after the run.

## Reproducing

1. Build the server from the commit recorded in the release notes and start a
   throwaway evaluation instance with its database outside the repository and a
   model channel key in the environment/config only.
2. Write a fail-closed scope file listing the 95 hostnames and start the server
   with `-scope-file`. Enable `dedupe.merge_on_record: true`, set
   `agent.max_tool_calls: 15`, and add the `read-only-evaluation` rule to
   `tool_guard.rules`.
3. For each URL in
   [`benchmarks/live-2026-12-100-targets/run.json`](../benchmarks/live-2026-12-100-targets/run.json),
   create a project whose `scope_json` lists only that single target URL, send
   the brief in
   [`prompt.txt`](../benchmarks/live-2026-12-100-targets/prompt.txt) with a
   15-call budget and 5-minute window, then fetch the project's findings, each
   finding's `/evidence` manifest and `/api/assets/coverage`. Six workers were
   used for the recorded sweep.
4. Keep raw transcripts and response captures outside the repository (they
   contain full request/response bodies); publish the summarized per-target
   record in `benchmarks/live-2026-12-100-targets/run.json`. Delete the
   throwaway config when done.
