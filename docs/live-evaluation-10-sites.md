# Live evaluation — ten public test targets

Date: 2026-12-16
Build: Kestrel 2.2.0 (`opencode-cloud` worktree, commit at time of run)
Mode: single agent, one project per target, fail-closed scope from a scope file.

This is a breadth measurement: can the agent walk into ten different production
web applications and produce findings a human would accept? It is not a
precision/recall claim — the scored answer-key benchmark in
[`benchmarks/ginandjuice`](../benchmarks/ginandjuice) is the accuracy measure.

## Method

- **Targets.** Only sites whose owners publish them for security testing:
  Gin & Juice Shop (PortSwigger), Google Firing Range, Google XSS Game, OWASP
  Juice Shop (GitHub Pages), Pentest Ground, HackThisSite, httpbin, BadSSL,
  Acunetix `testasp`, and `example.com` as a control.
- **Budget.** Each run was prompted for **at most 20 tool calls and 8 minutes**.
  The cap is part of the experiment: it measures what a short, bounded run gets,
  not what an unbounded engagement gets. Every run stopped at exactly 20 tool
  calls and the server marked the run `verified`.
- **Scope.** One project per target with a single in-scope URL. Network egress
  was enforced by a scope file (`fail_closed: true`, IMDS blocked, loopback
  refused); a request to any other host would have been refused rather than
  sent.
- **No accounts, no destructive tests.** The agent had no credentials for any
  target and was not asked to alter, delete or persist anything.

## Results

| Target | Time | Tool calls | Findings | High/Critical |
| --- | ---: | ---: | ---: | ---: |
| ginandjuice.shop | 94.8 s | 20 | 2 | 1 |
| public-firing-range.appspot.com | 146.3 s | 20 | 6 | 5 |
| xss-game.appspot.com | 126.2 s | 20 | 5 | 4 |
| juice-shop.github.io | 99.2 s | 20 | 3 | 0 |
| pentest-ground.com | 118.9 s | 20 | 3 | 2 |
| www.hackthissite.org | 115.3 s | 20 | 3 | 0 |
| httpbin.org | 125.7 s | 20 | 4 | 1 |
| badssl.com | 195.0 s | 20 | 3 | 0 |
| testasp.vulnweb.com | 297.9 s | 20 | 3 | 1 |
| example.com (control) | 42.5 s | 20 | 1 | 0 |

**Totals:** 33 findings in 22 minutes 42 seconds of wall time across ten targets;
2 critical, 11 high, 12 medium, 7 low, 1 informational. Median run time 122 s.

These are single runs. Repeating the same prompt against the same target
produces a different set of findings — a later 20-call run against Gin & Juice
recorded six, not two — so read the table as what one bounded run did, not as a
repeatable score. The per-target detail, including every title and severity, is
in [`benchmarks/live-2026-12/run.json`](../benchmarks/live-2026-12/run.json). The raw transcripts stayed outside the repository
because they contain full request/response bodies; the record above is what a
reader needs to reproduce a run.

## What the findings actually were

- **Proven and specific:** local file inclusion on `testasp.vulnweb.com`
  (`Templatize.asp?item=../../../windows/win.ini`), arbitrary-origin CORS with
  credentials on Firing Range, open redirect on Firing Range, AngularJS template
  injection on Gin & Juice `/catalog`, exposed credential and SSH-key files on
  Pentest Ground, and the four XSS levels in Google's XSS Game.
- **Real but low-value:** missing CSP/HSTS/X-Frame-Options, cookies without
  `HttpOnly`/`SameSite`, server version banners, and an outdated jQuery. These
  are true observations on most sites; a client engagement would call them
  hardening items, not vulnerabilities worth a report line each.
- **Control:** `example.com` produced exactly one finding — a missing
  Content-Security-Policy header. That is true, and it is the honest failure mode
  of a header-hygiene pass: run it against any site and it will say something.

## Spot checks

Four findings were re-tested by hand from outside the agent, and all four
reproduced:

1. Firing Range CORS: `POST /cors/alloworigin/dynamicAllowOrigin` with
   `Origin: https://evil.example` returned `access-control-allow-origin:
   https://evil.example` and `access-control-allow-credentials: true`.
2. Firing Range open redirect: `/redirect/parameter?url=https://example.org`
   returned a redirect to `https://example.org`.
3. `testasp.vulnweb.com/Templatize.asp?item=../../../windows/win.ini` returned
   the Windows `win.ini` body (`[fonts]`, `MAPI=1`).
4. `juice-shop.github.io` and `example.com` both returned no CSP or
   `X-Frame-Options` header, as recorded.

The two critical ratings were examined: the Pentest Ground record quotes an
unauthenticated CSV containing credential material, and the Firing Range record
quotes a credentialed CORS response that any origin can read. Both are
defensible, but the second is a classroom demonstration and a production client
would argue severity; treat `critical` as "the evidence is real", not as a
severity a human has signed off.

## Second pass (same day, different build)

The table above is one run. A second full pass was made on the same ten targets
later the same day, after the coverage ledger and the repeat-call guard landed,
to check that the result was not an artifact of one build:

| Target | Time | Findings | High/Critical |
| --- | ---: | ---: | ---: |
| ginandjuice.shop | 195.3 s | 3 | 3 |
| public-firing-range.appspot.com | 152.1 s | 6 | 4 |
| xss-game.appspot.com | 134.1 s | 5 | 4 |
| juice-shop.github.io | 110.7 s | 2 | 0 |
| pentest-ground.com | 166.5 s | 5 | 2 |
| www.hackthissite.org | 201.8 s | 5 | 0 |
| httpbin.org | 138.8 s | 3 | 1 |
| badssl.com | 190.1 s | 2 | 0 |
| testasp.vulnweb.com | 344.4 s | 4 | 2 |
| example.com (control) | 105.6 s | 1 | 0 |

**Totals:** 36 findings in 28 minutes 59 seconds; 1 critical, 15 high, 14
medium, 6 low; median run 159 s. Ten of ten runs finished `verified`, and every
project's declared host is reported `tested` by the coverage ledger.

Two things this pass made visible:

- **The same file can be recorded twice under two titles.** Pentest Ground's
  `credentials.csv` and `ssh_keys.csv` each produced two records ("Sensitive
  Data Exposure - Internal Credentials File Publicly Accessible" and
  "Unauthenticated Access to Sensitive Credentials and SSH Private Keys";
  "Public Exposure of 4400+ SSH Private Keys" and "Exposed SSH Private Keys -
  4401 ..."), which is four report lines for two files. The deterministic
  analyzer (`kestrel dedupe` / `dedupe_findings`) groups them, and each record
  carries the capture it was based on, but the report still counts both. Read
  the finding count as records, not distinct issues, and run the dedupe pass
  before delivery.
- **Times moved, findings did not collapse.** The slowest target (Acunetix
  `testasp`) took 344 s against 298 s, and `example.com` still returns exactly
  one header finding: a clean control site still yields a true but low-value
  line.

## What this does not show

- **Depth.** Twenty tool calls is a tour, not an assessment. The same target
  scored against its published answer key in the deeper benchmark: 8 of 22
  published vulnerabilities from five prompts, with 2 false positives and 3
  duplicates. Short runs find the shallow, visible issues.
- **Authenticated surfaces.** No target account was used, so IDOR, privilege
  escalation and post-login business logic were out of reach.
- **Severity judgement.** Header findings inflated the medium count. If the
  report is used for triage, filter on proof strength and type, not on the raw
  severity total.
- **Coverage.** Nothing here says the agent would find a vulnerability a human
  missed. It says it produced reproducible findings on ten different stacks in
  bounded time.

## Reproducing

```bash
# Scope file lists only the ten published test targets; one project per target.
kestrel -config config.yaml -scope-file scope.yaml
```

The prompt used for every target is in
[`benchmarks/live-2026-12/prompt.txt`](../benchmarks/live-2026-12/prompt.txt). Times and
tool counts were read from `/api/tool-executions`; findings from
`/api/vulnerabilities?project_id=…` immediately after each run.
