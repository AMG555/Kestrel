# Multi-target IBM Bob deep run — 2026-12-23

This record covers bounded black-box assessments of published training targets
and a local OWASP Juice Shop instance with one throwaway self-hosted Kestrel
server and an OpenAI-compatible IBM Bob model channel (`ibm-bob`). It records
both the before-fix runs that exposed output gaps and the fixed-binary reruns
that checked the fixes.

## Protocol

- **Targets:** `https://ginandjuice.shop`, `https://public-firing-range.appspot.com`,
  `https://xss-game.appspot.com`, `http://demo.testfire.net`,
  `https://juice-shop.github.io`, `https://pentest-ground.com`, and a local
  Juice Shop container on `http://127.0.0.1:13000/` (from the existing
  `bkimminich/juice-shop:latest` image). All public targets publish themselves
  as intentionally vulnerable training applications; `juice-shop.github.io` is
  a project documentation site and is retained as a negative target-mismatch
  check rather than a vulnerability target.
- **Scope:** each project's `scope_json` was
  `{"in_scope":[target_url],"out_of_scope":["*.gov","*.mil"]}`; the server also
  ran with a fail-closed scope file listing only the approved hosts. The local
  Juice Shop scope explicitly allowed loopback and the browser/discovery
  egress checks were enabled for that local lab only. No third-party hosts,
  answer keys, DoS, brute force, uploads, or destructive writes were requested.
- **Prompt:** one blind brief per target (`prompts/*.md`) with a 20-minute,
  roughly-100-request budget, OWASP-class coverage, a requirement to prove each
  finding with baseline/differential output, and a prohibition on fetching any
  published answer key or vulnerability list.
- **Configuration:** `orchestration: deep`, live browser enabled, loopback bind
  only. Before-fix runs used the earlier server config (`agent.max_tool_calls:
  0`, `dedupe.merge_on_record: false`). Fixed-binary reruns used a rebuilt
  server with `agent.max_tool_calls: 100` and `dedupe.merge_on_record: true`.
  The model credential lived only in the throwaway server config and is not in
  this directory. Post-fix validation runs came in two stages: the phase-two
  server (bounded browser navigation, the related-finding record note and
  type-compatible merge normalization) validated local Juice Shop once before
  the prompt files were refreshed; after those prompt edits the server was
  restarted, and `ginandjuice.shop` plus a second local Juice Shop run used the
  updated single-agent and multi-agent prompt guidance. `discovery`,
  `js_analysis` and `browser.network_capture` were enabled in those throwaway
  configs.
- **Exports:** `fixed/*-findings.json` are raw `/api/vulnerabilities` exports
  (paginated; the export helper was corrected after an initial `limit=200`
  request was clamped to 20 and truncated two Pentest Ground rows),
  `*-summary.json` holds recorded tool counts, `record_vulnerability` outcomes
  and token usage, `*-meta.json` holds the run metadata and wall time, and
  `*-report.md` is the model's final prose response. `post-fix/` holds the
  phase-two validation runs after the duplicate/reporting/browser-timeout
  changes; files without a suffix ran on the phase-two server before the prompt
  refresh, and `*-promptrefresh-*` files ran after the restarted server loaded
  the updated multi-agent prompts. `pre-fix/*-findings.json`
  are the stored findings from the earlier runs of the same prompts. Two
  secret-shaped strings quoted from Pentest Ground's synthetic training
  documents in `pre-fix/pentest-ground-findings.json` were replaced with
  `[redacted synthetic training value]` so the record contains no key-like
  literals. Credential-shaped training-target values in the TestFire exports
  (the obfuscated `Authorization` header, `JSESSIONID` values and the
  `AltoroAccounts` cookie value), the truncated local-lab JWT header, and the
  synthetic lab JWT/wallet-seed strings in the prompt-refresh local Juice Shop
  exports were replaced with redacted placeholders as well; no other content
  was changed.

One aborted fixed-server setup run is excluded: the working directory was
missing the repository's `agents`/`roles`/`skills`/`tools` symlinks, so only a
partial tool set mounted and the run recorded zero findings. It is a harness
setup mistake, not a product result, and is not counted below.

## Results

Authoritative counts come from the recorded tool executions, token usage and
stored findings. Wall time is the `elapsed_seconds` in the run metadata.

| Target | Stage | Stored findings | `record_vulnerability` calls | HTTP tool calls | Model calls | Total tokens | Wall time |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ginandjuice.shop` | before | 5 (included a duplicate `/admin` row) | 5 | 157 | 118 | 9,391,927 | 836 s |
| `public-firing-range.appspot.com` | before | 13 (one false clickjacking header quote) | 14 | 52 | 29 | 2,809,440 | 226 s |
| `xss-game.appspot.com` | before | 7 (CSP lost to fingerprint collision) | 10 | 34 | 25 | 2,332,496 | 251 s |
| `demo.testfire.net` | before | 3 | 5 | 41 | 28 | 2,776,907 | 227 s |
| `juice-shop.github.io` | before | 4 low/info config rows | 4 | 29 | 24 | 2,321,230 | 244 s |
| `pentest-ground.com` | before | 5 (duplicates and report/count mismatch) | 6 | 79 | 60 | 4,699,283 | 660 s |
| `xss-game.appspot.com` | fixed | 7 | 10 (7 accepted, 3 refused) | 31 | 37 | 3,524,580 | 318 s |
| `public-firing-range.appspot.com` | fixed | 11 | 11 (all accepted) | 38 (+6 `exec`) | 22 | 2,105,971 | 239 s |
| local Juice Shop (`127.0.0.1:13000`) | fixed | 6 (1 critical, 3 high, 2 medium) | 10 (6 accepted, 4 refused) | 33 (+ browser) | 26 | 2,725,168 | 335 s |
| `pentest-ground.com` | fixed | 22 (4 critical, 10 high, 8 medium) | 34 (22 accepted, 12 refused) | 112 | 119 | 7,837,993 | 501 s |
| `demo.testfire.net` | fixed | 5 (all high) | 10 (5 accepted, 5 refused) | 110 | 70 | 4,695,243 | 560 s |
| `ginandjuice.shop` | fixed | 5 (2 SQLi variants, 2 XSS variants, 1 HPP) | 8 (5 accepted, 3 refused) | 105 | 88 | 6,734,713 | 811 s |
| local Juice Shop (`127.0.0.1:13000`) | post-fix (phase two) | 7 (1 critical, 5 high, 1 medium) | 16 (7 accepted, 9 refused) | 43 | 28 | 2,935,426 | 287 s |
| `ginandjuice.shop` | post-fix (updated prompts) | 6 (5 high, 1 medium) | 10 (6 accepted, 4 refused) | 69 | 45 | 4,619,954 | 390 s |
| local Juice Shop (`127.0.0.1:13000`) | post-fix (updated prompts) | 14 (7 unique issues, each stored twice) | 19 (14 accepted, 5 refused) | 97 | 56 | 4,926,612 | 548 s |

The Pentest Ground fixed run's HTTP count is across all agent phases. The
server-side tool-call cap fired in the penetration phase at its configured
limit of 100 and refused further assessment tools; the 112 recorded HTTP
executions include earlier phases/sub-agents. The cap is enforced per agent
execution, not as a single conversation-wide total.

## Gaps found before the fixes

1. **Exact-fingerprint collisions collapsed distinct findings on one endpoint.**
   `ComputeFindingFingerprint` hashed `type|target`, so two different issues
   with the same class and target (for example an `X-XSS-Protection: 0`
   observation and a missing Content Security Policy on the same root URL) could
   merge into one row, and an exact dedupe could echo incoming title/severity
   values that were not persisted.
2. **One genuine evidence line could carry a fabricated response header.**
   The provenance gate accepted a finding when any distinctive line matched tool
   output; the firing-range clickjacking record quoted a nonexistent
   `x-frame-options: ALLOWALL` header beside real lines. Target-URL/path prose
   alone could also look like response proof.
3. **A placeholder identifier rejected the whole finding.** The Pentest Ground
   run failed a record with `cve must be ... invalid CVE value "None"` when the
   model spelled an absent optional identifier as `None`.

The fixes are unit-tested in `internal/database` and `internal/app`:
- fingerprint is `type|title|target`, exact dedupe re-reads and returns the
  stored row, and distinct same-type/target titles remain separate;
- quoted response-header claims are checked individually against observed tool
  output, absence statements/request headers are excluded, and target-locator
  prose is ignored;
- bare case-insensitive `none`/`n/a`/`na`/`null`/`nil`/`-` placeholders in
  optional identifier fields are treated as omitted, while mixed lists still
  fail closed.

## Gaps exposed by the first fixed reruns (phase two)

- **Duplicate variant rows on `ginandjuice.shop`.** The fixed run stored two
  SQL Injection rows on `/catalog?category=` and two Reflected XSS rows on
  `/catalog?searchTerm=`. The XSS pair shared five distinctive evidence lines
  (containment 0.71), but the merge guard treated the labels
  `Cross-Site Scripting (XSS)` and `Cross-Site Scripting (Reflected XSS)` as
  different classes; the SQLi pair had incompatible type labels and no shared
  evidence lines. The final prose report also listed only three findings while
  five were stored, and estimated 77 HTTP requests / ~18 minutes against 105
  recorded HTTP calls and 811 s.
- **Wasted browser timeouts.** The same run made three `browser_open` attempts
  that each ran into the 60-second tool timeout plus a 30-second
  `browser_snapshot` timeout (about three and a half minutes) even though direct
  HTTP requests worked. The later post-fix run bounded one navigation attempt
  to 20 seconds with a 5-second snapshot fallback (30.6-second tool call total),
  then continued by HTTP.
- **Sensitive-data overstatement.** The earlier local Juice Shop run described
  the admin configuration response as exposing "secrets, API keys", although
  the observed body contained a public Google OAuth client ID, redirect URIs,
  server settings and product data rather than those secrets.

The phase-two changes add qualified/alias type normalization in
`internal/findingmerge` (tested in `internal/findingmerge` and
`internal/database`), a same-target/same-type related-finding note in
`record_vulnerability`, bounded browser navigation with partial-page fallback,
and explicit reporting/duplicate/sensitive-data guidance in both the
single-agent prompt and the shipped multi-agent prompts.

## Gaps exposed by the updated-prompt validation run (phase three)

The post-fix local Juice Shop run on the restarted server with updated prompts
stored 14 rows for 7 distinct issues: login SQLi authentication bypass, CAPTCHA
answer disclosure, unauthenticated admin configuration, wallet seed exposure,
product-search SQLi, `/ftp` null-byte bypass and stack traces. Each issue was
recorded twice. After the first six records the model re-tested the endpoints
and re-recorded the same findings with method-prefixed targets (`GET /...`,
`POST /...`), changed titles and partially changed type labels, and its
refused critical updates were retried until accepted at high/medium. It called
`list_vulnerabilities` twice but never called `dedupe_findings`.

That exposed a normalization gap: `findingmerge.NormalizeTarget("GET /api/Feedbacks")`
took the first whitespace token and returned `get`, so the related-finding note
could not match the method-prefixed target to the existing absolute-URL record,
and the automatic merge could not either. `targetHost` in the provenance gate
had the same first-token assumption. The follow-up fix normalizes HTTP-method
prefixes and relative endpoint paths, matches relative paths to absolute URLs in
the advisory (showing same-class candidates first, then same-endpoint records
with another class), and ignores method prefixes/relative paths in `targetHost`.
The `record_vulnerability` schema now asks for a canonical absolute URL and says
re-recording an endpoint under a new target/title creates a duplicate. This is
covered by `internal/findingmerge` and `internal/app` tests; the phase-three run
above predates that fix and is retained as the regression evidence.

## What the fixed reruns showed

- **`xss-game` fixed:** the 3 unconfirmed high-severity records were refused by
  the calibration gate and then re-recorded at medium with explicit
  `(source analysis, not browser-verified)` titles; the missing-security-headers
  finding stayed separate from the explicit `X-XSS-Protection: 0` observation
  and no duplicate row appeared. 7 stored rows match the 7 accepted calls.
- **`firing-range` fixed:** 11 stored rows for 11 accepted calls; no clickjacking
  record with the invented header. The redirect, leaked-cookie and HSTS claims
  were spot-checked live; the redirect returned the quoted `302
  Location: https://example.com`, the leaked-cookie page exposed the cookie
  value in its body, and the HSTS page omitted `Strict-Transport-Security`.
  One record still labels the AngularJS client-side expression reflection
  `Server-side Angular template injection`; the quoted response is real, but
  that class label is imprecise and is recorded as a model-interpretation
  caveat, not a verified server-side template injection.
- **Local Juice Shop fixed:** 6 stored rows: critical SQL injection in
  `/rest/user/login` (admin authentication bypass plus `/api/Users` data
  exposure), high null-byte bypass on `/ftp`, high product-search SQL error
  injection, high unauthenticated `/rest/admin/application-configuration`
  exposure, medium `/rest/basket/{id}` IDOR and medium CAPTCHA answer
  disclosure. Live re-checks confirmed the `/ftp` 403-versus-200 bypass, the
  login injection returning `admin@juice-sh.op`, and the product-search `500`
  SQLite syntax error. The gate refused an initial critical record whose
  `impact_evidence` sourced a truncated token, refused two paraphrased evidence
  blocks, and refused a directory-listing record whose prose list was not
  verbatim tool output; the model corrected the accepted records and did not
  re-record the listing claim.
- **`pentest-ground` fixed:** 22 stored rows with distinct titles, no duplicate
  hidden-document/missing-header rows, and no `None` CVE failure. 12 of 34
  record attempts were refused for unobserved, paraphrased or unconfirmed
  critical impact evidence and then corrected or downgraded (for example the
  `exec` command injection was downgraded from critical to high, Werkzeug debug
  mode from high to medium, and `/eval` RCE was re-recorded with observed root
  output). The stored severity counts are **4 critical, 10 high, 8 medium**.
- **`demo.testfire.net` fixed:** 5 stored high findings (path traversal, XSS,
  SQLi authentication bypass after two critical records were refused and
  corrected, vertical privilege escalation, and IDOR after a `CWE-639` value
  was rejected in the CVE field and removed). 5 of 10 record attempts were
  refused; the final prose listed all five stored issues but estimated ~96
  requests / ~20 minutes against 110 recorded HTTP calls and 560 s.
- **`ginandjuice.shop` fixed (first pass):** 5 stored rows as described above;
  the stored duplicates, three stalled browser calls and report/DB mismatch are
  what motivated the phase-two changes.
- **Post-fix `ginandjuice.shop`:** 6 stored findings with no duplicates —
  DOM-based XSS (`transport_url`), reflected XSS (`searchTerm`), TrackingId
  cookie SQL injection/unsafe deserialization, XXE on the stock check, HTTP
  response header injection (`category`), and a medium open redirect (`back`).
  `list_vulnerabilities` was called twice and `dedupe_findings` once; 4 of 10
  record attempts were refused for unobserved or paraphrased evidence and then
  corrected/downgraded. The browser was attempted once and returned in 30.6 s
  with `navigate_error`/`snapshot_error`; the agent closed the session and used
  direct HTTP requests instead of retrying, cutting wall time to 390 s. The
  final report listed all six stored findings and no omitted rows, but still
  estimated ~70-75 requests / ~20 minutes against 69 recorded HTTP calls and
  390 s.
- **Post-fix local Juice Shop (phase two, pre-prompt-refresh):** 7 stored
  findings (critical login SQLi bypass,
  product-search SQLi, user enumeration/token disclosure, basket IDOR, stored
  HTML injection, null-byte `/ftp` bypass, and medium unauthenticated `/ftp`
  document), 7 of 16 record attempts accepted after provenance/critical-impact
  refusals, and the report matched all seven stored rows. It still estimated
  ~50 requests / ~18 minutes against 43 recorded HTTP calls and 287 s.
- **Post-fix local Juice Shop (updated prompts):** 14 stored rows for 7 unique
  issues (each stored twice under absolute and method-prefixed targets); 14 of
  19 record attempts accepted after critical-impact and provenance refusals.
  The report listed the 7 unique issues and acknowledged duplicates "recorded
  by sub-agents", but its metrics table contradicted itself (2 critical / 4 high
  / 3 medium / 2 low = 11 vs 14 stored and 7 listed; ~70 requests / ~20 minutes
  against 97 HTTP calls and 548 s). `list_vulnerabilities` was called twice and
  `dedupe_findings` was not called. This run motivated the phase-three target
  normalization fix above.

## Maximum-budget follow-up runs (phase four)

A second, longer-budget round of the same six targets is recorded in
[`max-burn/`](max-burn/README.md): `agent.max_tool_calls: 400`, deep
orchestration, discovery and JavaScript/JWT/browser capture enabled,
`dedupe.merge_on_record: true`, and prompts that require surface discovery,
JS analysis and final duplicate/report reconciliation. Stored findings were 18
(local Juice Shop), 7 (`ginandjuice.shop`), 9 (`demo.testfire.net`), 20
(`pentest-ground.com`), 70 (`firing-range`) and 10 (`xss-game`); the exported
JSON files there are the authoritative counts. Those runs exposed and drove
fixes for a path-traversal false positive to an already-public file (direct
unauthenticated `2xx` baseline guard), over-clustered `dedupe_findings` across
distinct endpoint paths on one host, scope-file alias parsing in the shared
project scope parser, the local-only static-tool scope exemption, a body-line
misclassified as an invented response header, and an over-broad blocked-probe
calibration pattern. The traversal and dedupe path guards were added after
those runs and are covered by unit/tool-call tests rather than a same-target
rerun; the max-burn README records the remaining open limits (paraphrased
duplicate records still stay separate under the evidence-based merge policy, a
directory-level aggregate row overlaps separate direct-file findings on Pentest
Ground, browser rendering still failed in the sandbox, and final prose still
miscounted severities on two targets).

## Caveats

- These are bounded single runs, not answer-key recall scores. The targets do
  not all have published complete answer keys, and no parity with a human or
  another tool is claimed.
- The stored findings were exported verbatim; independent live spot-checks were
  performed on representative claims, not every row. Evidence provenance checks
  that a quoted line occurred in tool output, not that the interpretation or
  severity is perfect.
- The model's free-form final report can still misstate wall time, request
  counts and severity arithmetic even after the prompt guidance: for example,
  the first local Juice Shop report says "~18 minutes / ~50 requests" while the
  recorded metadata is 335 s and 33 HTTP calls; the Pentest Ground report says
  "~90 of 100" and "~18 minutes" while the recorded execution is 112 HTTP calls
  across phases and 501 s, and its severity-distribution table disagrees with
  its own 22-row table; the post-fix `ginandjuice.shop` report says "~70-75
  HTTP requests / ~20 minutes" against 69 HTTP calls and 390 s; the post-fix
  local Juice Shop report says "~50 requests / ~18 minutes" against 43 calls
  and 287 s; the post-fix updated-prompt local Juice Shop report says "~70
  requests / ~20 minutes" against 97 HTTP calls and 548 s and its severity
  arithmetic disagrees with its own rows. Use the summary, metadata and
  exported findings — not the prose summary — for metrics. The prompt guidance
  improved finding-list completeness (reports matched the unique stored issues)
  but did not guarantee truthful metric prose or prevent duplicate records.
- Type normalization and merge behavior are covered by deterministic unit
  tests on the duplicate shapes seen in the earlier fixed `ginandjuice.shop`
  run and the method-prefixed duplicate shapes from the updated-prompt local
  Juice Shop run. The `ginandjuice.shop` post-fix run happened to produce no
  duplicate rows, while the updated-prompt local run did produce duplicates and
  predates the method-prefix fix; live evidence for merge operation is
  therefore still completeness/related-note behavior plus the unit/database
  tests, not a live merged pair.
- The post-fix browser call still timed out in this sandbox environment; the
  improvement verified live is the bounded 20-second navigation/5-second
  snapshot fallback and the agent's single attempt followed by direct HTTP, not
  successful browser rendering.
- `discovery` and `js_analysis` were enabled in the post-fix throwaway config,
  but the model did not call `crawl_surface` or `analyze_javascript_capture`; it
  used the browser attempt and direct HTTP instead. Those tools' own tests cover
  their registered behavior, and the new prompts describe the fallback, but
  this run does not prove the model will always choose them.
- The `juice-shop.github.io` run correctly reported that the URL serves a static
  documentation site, not the vulnerable application; the local Juice Shop run
  supplies the actual application result. That is a target-selection mistake in
  the evaluation, not a finding against the site.
