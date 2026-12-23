# Maximum-budget IBM Bob runs — 2026-12-23

These are the six long-budget blind runs from the same evaluation session as the
multi-target run in [`../README.md`](../README.md). They used the same
published training targets and local lab, the same throwaway self-hosted
loopback setup and a fail-closed scope file; the prompts were rewritten to
force surface discovery, JavaScript analysis, network capture where available,
systematic endpoint × vulnerability-class coverage, baseline/differential proof
and final `list_vulnerabilities` / `dedupe_findings` reconciliation, with
`agent.max_tool_calls: 400` and `dedupe.merge_on_record: true`.

## Protocol

- **Targets:** `https://ginandjuice.shop`, `https://public-firing-range.appspot.com`,
  `https://xss-game.appspot.com`, `http://demo.testfire.net`,
  `https://pentest-ground.com`, and local Juice Shop at
  `http://127.0.0.1:13000/`. Public targets publish themselves as intentionally
  vulnerable training applications. The local lab's scope explicitly allowed
  loopback; all other scopes allowed only the target host (`*.gov` and `*.mil`
  excluded). No answer-key/intended-solution endpoints, third-party hosts,
  denial of service, brute force, uploads or destructive writes were requested.
- **Prompts:** one blind brief per target in [`prompts/`](prompts/), with
  approximate budgets of 40 min / 300 requests (local Juice Shop), 35 min / 250
  requests (`ginandjuice.shop`), and 30 min / 220 requests for the other four.
  The prompts explicitly prohibit fetching published answer keys, scoring pages
  or intended-solution paths.
- **Configuration:** `orchestration: deep`, `agent.max_tool_calls: 400`,
  `dedupe.merge_on_record: true`, with browser, discovery, JavaScript analysis
  (and JWT analysis where applicable), technology fingerprinting and network
  capture configured in the throwaway server. The model credential lived only
  in the throwaway server config and is not in this directory. The runs are
  bounded single runs, not answer-key recall scores.
- **Stages:** `ginandjuice`, `testfire` and `local-juice-3000` ran before the
  last scope-parsing/calibration change set was built into the throwaway
  binary; `pentest-ground`, `firing-range` and `xss-game` ran after rebuilding
  it with the project-scope alias parser, the local-only static-tool scope
  exemption, the response-header classifier fix and the false-positive
  calibration fix. The traversal direct-access guard and the different-path
  dedupe guard described below were added after these runs and are covered by
  unit/tool-call tests, not by a same-target rerun.

## Results

Counts come from stored findings, recorded tool executions, token usage and run
metadata, not from the model's prose summary. Wall time is `elapsed_seconds`
from the run metadata.

| Target | Stored findings | Severity distribution | `record_vulnerability` | HTTP calls | Model calls | Total tokens | Wall time |
| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: |
| `local-juice-3000` | 18 | 4 critical, 6 high, 6 medium, 2 low | 31 (18 accepted, 13 refused) | 215 | 166 | 13,084,536 | 1,264.6 s |
| `ginandjuice.shop` | 7 | 4 high, 2 medium, 1 low | 9 (9 accepted, 0 refused) | 267 | 194 | 15,697,636 | 723.3 s |
| `demo.testfire.net` | 9 | 2 critical, 5 high, 2 medium | 14 (9 accepted, 5 refused) | 90 | 51 | 5,494,207 | 508.0 s |
| `pentest-ground.com` | 20 | 8 critical, 7 high, 3 medium, 2 low | 29 (21 accepted, 8 refused) | 154 | 128 | 10,647,008 | 781.4 s |
| `public-firing-range.appspot.com` | 70 | 52 high, 16 medium, 1 low, 1 info | 77 (70 accepted, 7 refused) | 136 | 88 | 6,389,617 | 840.5 s |
| `xss-game.appspot.com` | 10 | 1 high, 4 medium, 5 low | 11 (10 accepted, 1 refused) | 114 | 56 | 4,509,520 | 625.2 s |

`record_vulnerability` accepted counts can exceed stored findings because
`dedupe.merge_on_record` merged near-duplicates at record time. On
`pentest-ground`, 21 accepted attempts left 20 stored rows; on `ginandjuice`,
9 accepted attempts left 7 stored rows.

## What the runs found

- **`firing-range` coverage:** 70 stored findings across DOM/reflected/URL-based
  XSS, AngularJS template injection, CORS, HSTS, clickjacking, open redirects,
  remote inclusion, mixed content, leaked HttpOnly cookie exposure and a
  vulnerable jQuery version. Seven over-rated attempts were refused by the
  calibration gate (six `high` CORS observations and one `high` mixed-content
  observation), then recorded at `medium`. The agent called `dedupe_findings`
  once; it kept the 70 findings rather than suppressing them.
- **`xss-game` coverage:** stored findings on levels 1, 3, 5 and 6 (reflected
  XSS, hash DOM XSS, `javascript:` protocol injection, `data:` script source),
  plus an open redirect, source exposure, postMessage wildcard origin, missing
  security headers and server-error handling observations. One unconfirmed
  `high` attempt was refused and re-recorded at `medium`.
- **`pentest-ground` coverage:** DVWA XSS/SQLi/blind SQLi/command
  injection/LFI/CSRF/open redirect, exposed training-data CSV files, GraphQL
  introspection/user enumeration, phpinfo, and REST command/code execution.
  Eight record attempts were refused for unproven or paraphrased
  critical/impact evidence and corrected or dropped. Two `exec` command
  injection rows remained: the record-time merge requires shared verbatim
  evidence lines, and one row paraphrased its response (`[ping output]`) so
  containment was 0.30 and it stayed separate; `dedupe_findings` later
  clustered the pair, but the tool is read-only and the agent left both rows.
  The 20 stored rows also include one directory-level aggregate
  (`Sensitive API Keys and Credentials Exposed in Public Directory`, target
  `/documents/internal/`) whose evidence quotes direct file fetches already
  recorded as separate CSV-exposure findings; it is an overlapping report line,
  not a separate directory-listing flaw.
- **`local-juice-3000`:** 18 stored rows including SQL injection
  authentication bypass and product-search SQLi, CAPTCHA answer disclosure,
  unauthenticated admin configuration, wallet-seed exposure, `/ftp` null-byte
  bypass and stack traces. Thirteen record attempts were refused and corrected
  or dropped; `analyze_jwt_capture`, browser, capture and execution tools were
  exercised.
- **`ginandjuice.shop`:** 7 stored rows after 9 accepted attempts (two merges),
  including cookie SQL injection/unsafe deserialization, reflected XSS, XXE,
  response-header injection and open redirect. The run's four `crawl_surface`
  attempts failed because its project scope used scope-file style keys while
  discovery only accepted canonical keys at that time; the shared scope parser
  was extended afterward to normalize `in_scope` / `out_of_scope` aliases. The
  initial `analyze_javascript_capture` call was also blocked by the command
  scope guard because script text contained `script.src`; it now passes through
  the local-only static-tool exemption while network tools remain guarded.
- **`demo.testfire.net`:** 9 stored findings (SQL injection, XSS, path
  traversal, IDOR/privilege escalation and related observations) after 5
  refused attempts corrected or downgraded.

## Gaps exposed and fixed after the runs

1. **False-positive path traversal on an already-public file.** Pentest Ground
   stored `/documents/ has Path Traversal (Directory Bypass)` because
   `/documents/employees/../internal/api_keys.csv` returned `200` while the
   directory `/documents/internal/` was `403`. In the same conversation the
   normalized path `/documents/internal/api_keys.csv` had already been fetched
   directly with an unauthenticated `200`. The new guard in
   `internal/app/traversal_evidence.go` refuses a path/directory-traversal
   record when every quoted traversal target resolves to a normalized path that
   the conversation's recorded tool executions already fetched directly with a
   credential-free `2xx` response; the finding is still allowed when a direct
   path is protected/absent, when the baseline used credentials, or when
   another quoted traversal reaches a protected target. Covered by
   `internal/app/traversal_evidence_test.go` through `record_vulnerability`.
2. **Dedupe over-clustered distinct endpoints on one host.** On
   `firing-range`, `dedupe_findings` reported 70 findings across 9 clusters
   covering 44 "duplicate" findings, including 11 different Angular endpoints,
   because same-host + same-CWE + template-similar titles/evidence scored above
   the confident threshold. `internal/dedupe` now applies a strong penalty when
   both targets have recognizable, different paths (including relative
   endpoints) and labels the reason "same host, different path" / "different
   path". Same-target paraphrases still cluster. Covered by
   `TestAnalyzeKeepsDistinctPathsApart` and `TestTargetPath`.
3. **Project scope aliases.** Discovery, the scope prompt block and surface
   coverage now share `internal/projectscope`, accepting canonical
   `targets`/`domains`/`exclude` and scope-file aliases
   `in_scope`/`out_of_scope` (arrays or object forms with `targets`, `domains`,
   `urls`, `cidrs`). Targetless or malformed scopes still fail closed.
4. **Local static analysis was blocked by the command scope guard.** The
   command-scope guard exempts local-only static analyzers
   (`analyze_javascript_capture`, `analyze_jwt_capture`, `analyze_image`) because
   their caller-supplied text is not a command destination; network-capable
   tools remain guarded.
5. **Body lines mistaken for response headers.** The provenance header
   classifier treated a body/error line such as
   `Error: SQLITE_ERROR: near ...` as an invented response header after a
   status line. It now requires plausible header names and keeps the strict
   check for actual invented headers.
6. **Calibration pattern widened too far.** The blocked/unconfirmed validation
   pattern now requires the object of "blocks/prevents/detects" to be an
   attack/exploit/payload/execution/operation/request/command/scan/probe, so
   ordinary prose such as a filter handling data is not misread as a blocked
   probe.
7. **Still open (not hidden):** record-time merge does not merge paraphrased
   duplicates whose evidence containment falls below 0.60 (deliberate
   evidence-based fail-closed behavior; `record_vulnerability` returns a
   related-finding note and `dedupe_findings` remains read-only); a
   directory-level aggregate finding can still overlap separate direct-file
   findings on the same host because their target paths differ; browser live
   rendering/network capture still failed in this sandbox environment; the
   model's free-form final reports still misstate severity counts/request counts
   (`firing-range` prose said 55 high / 13 medium vs stored 52 high / 16 medium;
   `xss-game` prose said 5 medium / 4 low vs stored 4 medium / 5 low). Use the
   exported JSON counts and summaries, not the prose.

## Redaction

All files in this directory were regenerated by an export script that walks the
SQLite database and exported report text and replaces credential-shaped training
target values before writing. Redacted categories: Stripe/AWS/GitHub/OpenAI/
Slack/Twilio/SendGrid-style keys, JWTs, Base64/basic tokens, cookies and
authorization headers, plaintext training passwords, sensitive CSV columns,
long mixed-alphanumeric secrets, and multi-word prose credential mentions
(`password ... <value>`). Synthetic training values from Pentest Ground and
Juice Shop are replaced with placeholders such as
`[redacted synthetic training API key]`, `[redacted training target cookie]`
and `[redacted training target password]`. The token-usage meta files,
prompts and summaries contain no model credential; raw `.token.txt` files and
the throwaway server config were never copied here. Benign code identifiers and
the phrase `password: "anything"` from a Juice Shop challenge description are
not credentials and remain as exported.
