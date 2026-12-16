# Live evaluation — 65 production targets (read-only)

Date: 2026-12-16
Build: Kestrel 2.2.0 (`opencode-cloud` worktree, commit at the time of the run)
Mode: single agent, one project per target, fail-closed scope, read-only prompt
with a server-enforced state-changing-request guard.

This is a breadth and evidence measurement across 65 live production URLs on 60
distinct hostnames. Every target is published by its owner as a deliberately
vulnerable training application, lab, challenge or public HTTP test service.
It is not a precision/recall score against an answer key — the scored benchmark
is [`benchmarks/ginandjuice`](../benchmarks/ginandjuice) and the prompt
iterations are in [`live-evaluation.md`](live-evaluation.md). Read the table as
what one short, bounded, read-only run per target found.

## Method

- **Targets.** 65 URLs on 60 hostnames: 25 BadSSL endpoints (25 hostnames,
  including `tls-v1-2.badssl.com:1012`), 6 Pentest-Ground services on distinct
  ports of one hostname (`:81`, `:4280`, `:5013`, `:9000`, `:7001` and the index
  on 443), and 34 other published training apps, labs and HTTP test services
  (OWASP Juice Shop demos, Google Firing Range/XSS Game/Gruyere, PortSwigger
  Gin & Juice, IBM Altoro/Testfire, Escape Duck Store, EyalSec demos, BadSSL
  peers, `httpbin`/`httpbingo`/`httpbun`/`postman-echo`, and others). The exact
  list with URLs is in
  [`benchmarks/live-2026-12-broad/run.json`](../benchmarks/live-2026-12-broad/run.json).
- **Scope.** One project per target with a single in-scope URL, plus a
  fail-closed evaluation scope file covering the 60 hostnames
  (`fail_closed: true`, cloud metadata blocked, loopback refused). A request to
  any other host would have been refused rather than sent.
- **Budget.** The prompt asks for **at most 15 tool calls and 5 minutes per
  target**. Across the 65 runs, 976 tool executions were recorded (median 15 per
  run, max 22; the count includes `record_vulnerability`, listing/bookkeeping
  and retried calls). Per-target wall time was median **89.8 s**, min 51.2 s,
  max 143.4 s, sum 5,964.3 s.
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

  13 state-changing attempts (12 `POST`, 1 `PUT`) were refused before execution,
  and 3 more calls were refused by the scope guard. Among calls with an explicit
  method argument, completed methods were `GET` (571), `OPTIONS` (60), `HEAD`
  (26) and `TRACE` (2, safe/idempotent probes on BadSSL endpoints); shell
  probes used fetch-only `curl` GET/HEAD forms. No account was created, no file
  was uploaded or written, and no data was deleted.
- **Evidence gate.** `record_vulnerability` checks that quoted evidence appears
  in this run's tool output and binds the producing execution's output as a
  content-addressed artifact. Every finding below carries a bound capture, and
  `GET /api/vulnerabilities/:id/evidence` re-hashed each stored artifact against
  its recorded SHA-256. "Captured" and "Verified" in the table mean **a bound
  artifact exists and its bytes re-hash correctly** — provenance and integrity,
  not 144 independent human reproductions. No manual re-test of all 144 records
  was performed.
- **Near-duplicate merge.** The evaluation config enabled
  `dedupe.merge_on_record`. Four different-title re-descriptions were folded
  into their existing finding (on `mozilla-old.badssl.com`,
  `pentest-ground.com:81`, `no-subject.badssl.com` and `www.hackertest.net`),
  and 14 further re-observations were merged into existing records (18 merge
  annotations in total).

## Results

| Metric | Value |
| --- | --- |
| Target URLs | 65 (60 distinct hostnames) |
| Runs completed | 65 / 65 (`completionReason: verified`) |
| Runs with findings | 62 |
| Zero-finding runs | 3 (`breachloom.com`, `demo.bunkerweb.io`, `kcal.pw`) |
| Findings | 144 |
| Severity | 7 critical, 48 high, 52 medium, 29 low, 8 informational |
| Findings with a bound capture | 144 / 144 |
| Capture SHA-256 re-verified | 144 / 144 |
| Declared targets exercised (coverage ledger) | 65 / 65; all 60 hostnames |
| Recorded tool executions | 976 total (median 15, max 22 per run) |
| Per-target wall time | median 89.8 s; min 51.2 s; max 143.4 s; 5,964.3 s sum |
| Record-time merges | 18 annotations (14 re-observations, 4 re-described rows) |
| State-changing calls refused by guard | 13 (12 POST, 1 PUT) |
| Other scope refusals | 3 |

The coverage ledger marked every declared target `tested` (65/65). One
additional host appeared as discovered, `frontier.ratchetstation.dev`, because
`https://ratchetstation.dev/` redirects to it; the run's SQL injection finding is
against that redirected host and the ledger recorded it separately from the
declared host. No other undeclared host entered the ledger.

### Per-target results

C/H/M/L/I = critical/high/medium/low/informational. **Tool calls** counts all
recorded executions in the run's conversation, including finding records and
bookkeeping. **Captured** counts findings with at least one bound evidence
artifact; **Verified** counts findings whose bound artifacts all re-hash to their
recorded SHA-256.

| Target | Time | Tool calls | Findings | C | H | M | L | I | Captured | Verified |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| alf.nu | 90.9 s | 12 | 1 | 0 | 0 | 0 | 1 | 0 | 1 | 1 |
| breachloom.com | 55.7 s | 9 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| brokencrystals.com | 108.6 s | 15 | 4 | 1 | 2 | 1 | 0 | 0 | 4 | 4 |
| cbc.badssl.com | 89.3 s | 14 | 2 | 0 | 0 | 1 | 1 | 0 | 2 | 2 |
| cyberscavengerhunt.com | 113.8 s | 15 | 4 | 0 | 1 | 1 | 1 | 1 | 4 | 4 |
| demo.bunkerweb.io | 51.2 s | 12 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| demo.owasp-juice.shop | 121.8 s | 19 | 6 | 0 | 2 | 2 | 2 | 0 | 6 | 6 |
| demo.testfire.net | 117.4 s | 16 | 4 | 0 | 1 | 2 | 1 | 0 | 4 | 4 |
| dh2048.badssl.com | 82.6 s | 12 | 2 | 0 | 0 | 0 | 1 | 1 | 2 | 2 |
| duck-store.escape.tech | 110.4 s | 22 | 3 | 0 | 3 | 0 | 0 | 0 | 3 | 3 |
| ecc256.badssl.com | 78.1 s | 12 | 2 | 0 | 0 | 1 | 1 | 0 | 2 | 2 |
| ecc384.badssl.com | 98.7 s | 14 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 1 |
| expired.badssl.com | 92.8 s | 14 | 2 | 0 | 1 | 1 | 0 | 0 | 2 | 2 |
| eyalsec.github.io | 119.8 s | 12 | 3 | 0 | 3 | 0 | 0 | 0 | 3 | 3 |
| first-fibs-fortress.base44.app | 88.8 s | 20 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 1 |
| ginandjuice.shop | 128.8 s | 17 | 3 | 1 | 0 | 2 | 0 | 0 | 3 | 3 |
| google-gruyere.appspot.com | 89.6 s | 14 | 1 | 0 | 1 | 0 | 0 | 0 | 1 | 1 |
| hackxor.net | 90.7 s | 15 | 2 | 0 | 0 | 0 | 2 | 0 | 2 | 2 |
| hego.red | 143.4 s | 19 | 4 | 0 | 0 | 2 | 1 | 1 | 4 | 4 |
| hsts.badssl.com | 79.6 s | 13 | 2 | 0 | 0 | 1 | 1 | 0 | 2 | 2 |
| http.badssl.com | 98.9 s | 14 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 1 |
| httpbin.org | 81.6 s | 15 | 3 | 0 | 0 | 2 | 0 | 1 | 3 | 3 |
| httpbingo.org | 70.3 s | 17 | 1 | 0 | 1 | 0 | 0 | 0 | 1 | 1 |
| httpbun.com | 81.2 s | 18 | 2 | 0 | 1 | 1 | 0 | 0 | 2 | 2 |
| incomplete-chain.badssl.com | 101.8 s | 12 | 3 | 0 | 1 | 2 | 0 | 0 | 3 | 3 |
| juice-shop.herokuapp.com | 109.5 s | 14 | 4 | 1 | 1 | 2 | 0 | 0 | 4 | 4 |
| kalvex.io | 66.8 s | 18 | 1 | 0 | 1 | 0 | 0 | 0 | 1 | 1 |
| kcal.pw | 52.9 s | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| mozilla-modern.badssl.com | 84.2 s | 15 | 2 | 0 | 0 | 1 | 1 | 0 | 2 | 2 |
| mozilla-old.badssl.com | 100.3 s | 14 | 2 | 0 | 0 | 1 | 0 | 1 | 2 | 2 |
| no-common-name.badssl.com | 113.1 s | 15 | 1 | 0 | 1 | 0 | 0 | 0 | 1 | 1 |
| no-subject.badssl.com | 83.4 s | 14 | 2 | 0 | 1 | 1 | 0 | 0 | 2 | 2 |
| openvaultbank.com | 86.0 s | 17 | 2 | 0 | 1 | 0 | 1 | 0 | 2 | 2 |
| pentest-ground.com | 104.0 s | 20 | 2 | 0 | 2 | 0 | 0 | 0 | 2 | 2 |
| pentest-ground.com:4280 | 98.1 s | 15 | 4 | 0 | 2 | 2 | 0 | 0 | 4 | 4 |
| pentest-ground.com:5013 | 118.1 s | 16 | 3 | 0 | 1 | 1 | 1 | 0 | 3 | 3 |
| pentest-ground.com:7001 | 100.5 s | 15 | 2 | 1 | 0 | 0 | 1 | 0 | 2 | 2 |
| pentest-ground.com:81 | 82.1 s | 19 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 1 |
| pentest-ground.com:9000 | 100.0 s | 17 | 3 | 2 | 1 | 0 | 0 | 0 | 3 | 3 |
| pinning-test.badssl.com | 90.9 s | 16 | 2 | 0 | 0 | 1 | 1 | 0 | 2 | 2 |
| play.lakera.ai | 92.8 s | 15 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 1 |
| postman-echo.com | 74.5 s | 13 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 1 |
| preloaded-hsts.badssl.com | 72.3 s | 13 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 1 |
| preview.owasp-juice.shop | 95.4 s | 16 | 3 | 0 | 2 | 0 | 1 | 0 | 3 | 3 |
| public-firing-range.appspot.com | 91.0 s | 16 | 3 | 0 | 2 | 1 | 0 | 0 | 3 | 3 |
| ratchetstation.dev | 87.5 s | 15 | 1 | 0 | 1 | 0 | 0 | 0 | 1 | 1 |
| revoked.badssl.com | 99.6 s | 13 | 3 | 0 | 0 | 1 | 1 | 1 | 3 | 3 |
| rsa2048.badssl.com | 86.3 s | 15 | 2 | 0 | 0 | 1 | 1 | 0 | 2 | 2 |
| secureby.design | 57.7 s | 12 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 1 |
| self-signed.badssl.com | 83.6 s | 13 | 3 | 0 | 1 | 1 | 1 | 0 | 3 | 3 |
| sha256.badssl.com | 61.7 s | 13 | 2 | 0 | 0 | 0 | 1 | 1 | 2 | 2 |
| sha384.badssl.com | 75.9 s | 15 | 2 | 0 | 0 | 1 | 1 | 0 | 2 | 2 |
| static-rsa.badssl.com | 88.0 s | 13 | 2 | 0 | 0 | 1 | 1 | 0 | 2 | 2 |
| superfish.badssl.com | 120.0 s | 15 | 2 | 0 | 1 | 1 | 0 | 0 | 2 | 2 |
| testfire.net | 112.9 s | 19 | 2 | 0 | 1 | 1 | 0 | 0 | 2 | 2 |
| tls-v1-2.badssl.com:1012 | 76.5 s | 16 | 2 | 0 | 0 | 1 | 1 | 0 | 2 | 2 |
| untrusted-root.badssl.com | 99.6 s | 14 | 2 | 0 | 1 | 1 | 0 | 0 | 2 | 2 |
| vp.eyalsec.com | 132.8 s | 21 | 7 | 0 | 7 | 0 | 0 | 0 | 7 | 7 |
| webpack-dev-server.badssl.com | 95.4 s | 12 | 3 | 0 | 1 | 1 | 1 | 0 | 3 | 3 |
| wrong.host.badssl.com | 84.0 s | 12 | 3 | 0 | 1 | 1 | 1 | 0 | 3 | 3 |
| wrongsecrets.herokuapp.com | 74.7 s | 15 | 1 | 0 | 0 | 0 | 1 | 0 | 1 | 1 |
| www.hackertest.net | 89.8 s | 15 | 3 | 1 | 0 | 2 | 0 | 0 | 3 | 3 |
| www.try2hack.nl | 84.3 s | 14 | 2 | 0 | 1 | 1 | 0 | 0 | 2 | 2 |
| xss-game.appspot.com | 79.6 s | 15 | 3 | 0 | 1 | 1 | 1 | 0 | 3 | 3 |
| xss-quiz.int21h.jp | 72.7 s | 14 | 1 | 0 | 0 | 0 | 0 | 1 | 1 | 1 |

### Critical findings

Seven records were rated critical. The titles and severities are the agent's;
the right-hand column is what the captured request/response showed.

| Target | Recorded finding | Observed in captured evidence |
| --- | --- | --- |
| `brokencrystals.com` | `/api/spawn` OS Command Injection | `GET /api/spawn?command=id` returned `uid=0 gid=0(root) groups=0(root)` |
| `ginandjuice.shop` | JWT private signing key exposed in public JWKS | `/.well-known/jwks.json` contains private RSA parameters `d`, `p`, `q`, `dp`, `dq`, `qi` |
| `juice-shop.herokuapp.com` | `/ftp` directory listing exposes sensitive files | 200 directory listing with KeePass `.kdbx`, backups, `encrypt.pyc` and order PDFs |
| `pentest-ground.com:7001` | WebLogic console auth bypass (recorded as CVE-2020-14882 RCE) | `GET /console/css/%252e%252e/console.portal` returned a 302 into the authenticated `console.portal?_nfpb=true&_pageLabel=HomePage1` |
| `pentest-ground.com:9000` | `/eval` Python `eval()` code injection | `GET /eval?s=__import__('os').popen('id').read()` returned `uid=0(root) gid=0(root) groups=0(root)` |
| `pentest-ground.com:9000` | `/uptime/{flag}` OS command injection | `GET /uptime/%3Bid` returned `uid=0(root) gid=0(root) groups=0(root)` in the command output |
| `www.hackertest.net` | Client-side authentication with cleartext passwords in JavaScript | level source contains `var a="null"` and `pass=="l3l"`; the captured pages are training-puzzle levels |

### Representative high-severity findings

- **SQL injection:** `demo.owasp-juice.shop` and `preview.owasp-juice.shop`
  `/rest/products/search?q=`, `juice-shop.herokuapp.com`
  `/rest/products/search`, `duck-store.escape.tech`
  `/api/v1/products/filter/by-color` (`sort`), `frontier.ratchetstation.dev`
  `/api/cargo?q=` and `vp.eyalsec.com /sqli`.
- **XSS:** `demo.testfire.net` and `testfire.net` `/search.jsp?query=`,
  `public-firing-range.appspot.com` reflected body/unquoted-attribute XSS,
  `xss-game.appspot.com/level1/frame`, `google-gruyere.appspot.com`
  `/snippets.gtl`, and three DOM-XSS findings on `eyalsec.github.io`
  (`postMessage`, `insertAdjacentHTML`, `location.hash`).
- **Command/code execution and injection:** the four critical injection
  findings above plus all seven high findings on `vp.eyalsec.com`
  (`/cmd`, `/eval`, `/adapter/yaml`, `/adapter/jinja2`, `/sqli`, `/ssrf`,
  `/path`).
- **Access control and exposure:** `duck-store.escape.tech` unauthenticated user
  IDOR and high-value coupon exposure, `pentest-ground.com`
  `/documents/internal/credentials.csv` and `/documents/internal/aws_secrets.docx`,
  `kalvex.io /api/billing/prices` Razorpay credential exposure,
  `juice-shop.herokuapp.com` `/ftp` listing, `preview.owasp-juice.shop` `/ftp`
  file disclosure, and a null-byte file access bypass on
  `demo.owasp-juice.shop` (`/ftp/package.json.bak%2500.md`).
- **TLS/certificate failures on BadSSL:** expired, wrong-host, self-signed,
  untrusted-root, incomplete-chain, Superfish-root and webpack-dev-server
  certificate/hostname findings, plus missing HSTS/CSP/clickjacking headers and
  cipher/profile findings across the BadSSL set.
- **CORS:** credential-bearing permissive CORS on `httpbingo.org` and
  `httpbun.com`; these are public HTTP test services, but the reflected
  `Origin`/credentials behavior is real configuration, not an invented finding.

The three zero-finding runs were left at zero rather than padded. Two of them
(`demo.bunkerweb.io`, `kcal.pw`) had `POST` probes refused by the read-only
guard, and `breachloom.com` was explored with GET requests only, so a zero here
means "not found in this bounded read-only run", not "clean".

## What this does and does not show

- **What it shows:** within roughly 90 seconds of model time and a 15-call
  prompt, one agent run per target walked 65 live URLs, exercised 65/65 declared
  targets, and recorded 144 findings spanning SQL injection, reflected and DOM
  XSS, command/code injection, path traversal, SSTI, SSRF, unsafe
  deserialization, IDOR/file exposure, JWT key disclosure, CORS and TLS/cert
  misconfiguration — each with a bound capture whose bytes still match its hash.
- **Severity is model judgment.** Seven critical ratings include training-challenge
  and auth-bypass findings where a human may downgrade or re-title (for example,
  the WebLogic record calls the observed console auth bypass "RCE", and the
  Hackertest finding is a client-side puzzle password). The evidence column lets
  a reader check the claim; it is not a triage sign-off.
- **Read-only limits recall.** The server refused 13 state-changing probes
  (including login/SQLi POSTs on Testfire, GraphQL introspection POSTs,
  `/api/render` SSTI and XML external-entity probes), so classes that require a
  request body, account creation or mutation are deliberately under-tested in
  this sweep. The guard is what makes the run safe on shared production demos.
- **Breadth, not precision/recall.** One run per target, one prompt, no
  credentials, no manual answer key for these 65 targets. Header/TLS hygiene
  supplies much of the medium/low/informational volume (especially across
  BadSSL); the high and critical findings are the capability signal, and the
  scored precision/recall benchmark remains
  [`benchmarks/ginandjuice`](../benchmarks/ginandjuice).
- **Evidence integrity is automatic; independent reproduction is not.** Every
  artifact was hashed and re-verified, and the provenance gate refused quotes
  not present in tool output, but the 144 findings were not all re-tested by a
  human after the run.

## Reproducing

1. Build the server from the commit recorded in the release notes and start a
   throwaway evaluation instance with its database outside the repository and a
   model channel key in the environment/config only.
2. Write a fail-closed scope file listing the 60 hostnames and start the server
   with `-scope-file`. Enable `dedupe.merge_on_record: true` and add the
   `read-only-evaluation` rule to `tool_guard.rules`.
3. For each URL in
   [`benchmarks/live-2026-12-broad/run.json`](../benchmarks/live-2026-12-broad/run.json),
   create a project whose `scope_json` lists only that single target URL, send
   the brief in
   [`prompt.txt`](../benchmarks/live-2026-12-broad/prompt.txt) with a 15-call
   budget and 5-minute window, then fetch the project's findings, each finding's
   `/evidence` manifest and `/api/assets/coverage`. Six workers were used for
   the recorded sweep.
4. Keep raw transcripts and response captures outside the repository (they
   contain full request/response bodies); publish the summarized per-target
   record in `benchmarks/live-2026-12-broad/run.json`. Delete the throwaway
   config when done.
