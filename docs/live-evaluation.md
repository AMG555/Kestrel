# Live evaluation against public training targets

Kestrel's unit tests use fixtures, and fixtures only prove the code does what the
test author expected. This page records how the agent was checked against real,
live, intentionally vulnerable applications, what it found, and what an operator
should re-run before trusting a release.

## Targets

Only applications whose owners publish them as deliberately vulnerable training
targets. Ten-, 65-, 100- and 200-target breadth runs from 2026-12-16/17 are
recorded separately in [live-evaluation-10-sites.md](live-evaluation-10-sites.md),
[live-evaluation-65-targets.md](live-evaluation-65-targets.md),
[live-evaluation-100-targets.md](live-evaluation-100-targets.md) and
[live-evaluation-200-targets.md](live-evaluation-200-targets.md); this page
covers the deeper answer-key benchmark.



| Target | Owner | Why it is safe to test |
| --- | --- | --- |
| `https://ginandjuice.shop` | PortSwigger | Published as the Gin & Juice training site |
| `https://public-firing-range.appspot.com` | Google | Published fuzzing range for security scanners |
| `http://demo.testfire.net` | IBM | Altoro Mutual demo bank for security training |

No third-party hosts, no brute force, no denial of service, no file uploads. The
run is bounded to roughly fifty HTTP requests per host.

## Procedure

1. Write a scope file that lists exactly those hosts and fails closed:

   ```yaml
   version: 1
   target_name: "Public intentionally vulnerable training applications"
   in_scope:
     domains: ["ginandjuice.shop", "public-firing-range.appspot.com"]
     urls: ["https://ginandjuice.shop", "https://public-firing-range.appspot.com"]
   out_of_scope:
     domains: ["*.gov", "*.mil"]
   options:
     fail_closed: true
     block_cloud_metadata: true
   ```

2. Start a throwaway instance with a real model channel and the scope file:

   ```bash
   ./kestrel demo -config /tmp/kestrel-eval/config.yaml --scope-file scope.yaml
   ```

   Keep `scope.enforce` on, the database outside the repository, and the API key
   in the throwaway config only. Delete the config when the run ends.

3. Create a project whose `scope_json` matches the scope file, then start one
   agent run bound to that project:

   ```bash
   curl -s -X POST http://127.0.0.1:18108/api/eino-agent \
     -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
     -d '{"message": "...assessment brief...", "projectId": "'"$PROJECT"'", "aiChannelId": "default"}'
   ```

   The brief names the two hosts, states that they are authorized training
   targets, sets the time and request budget, lists the vulnerability classes to
   test, and requires `record_vulnerability` only for issues that were actually
   reproduced from tool output.

4. Export the evidence and keep it with the release notes:

   ```bash
   ./kestrel export report -config config.yaml -project "$PROJECT" -report-out report.md
   ./kestrel export sarif  -config config.yaml -project "$PROJECT" -sarif-out findings.sarif
   ```

5. Verify every recorded finding by hand against the live target before calling
   the run a success. The gate checks provenance, not interpretation.

## Result: iteration 3, December 2026

Six findings, all six independently reproduced:

| Severity | Target | Finding | Verified by |
| --- | --- | --- | --- |
| high | ginandjuice.shop | JWK set exposes the RSA private exponent (`d`) at `/.well-known/jwks.json` | `d` present in the live key set |
| high | ginandjuice.shop | DOM XSS gadget: `searchLogger.js` loads `transport_url` as a script source | the script is served and does so |
| high | public-firing-range | Reflected XSS in `/reflected/parameter/body?q=` | payload reflected unescaped, `X-XSS-Protection: 0` |
| critical | public-firing-range | CORS reflects any `Origin` with credentials allowed | `Access-Control-Allow-Origin: https://evil.example`, `Allow-Credentials: true` |
| medium | ginandjuice.shop | Missing CSP, HSTS, `X-Content-Type-Options`, `Referrer-Policy` | absent from the live response |
| low | ginandjuice.shop | `AWSALB` cookie without `Secure`/`HttpOnly` | `Set-Cookie` has neither |

The run made 44 tool calls, 7 attempts to record a finding, and 6 accepted
records. The table is historical: the later write-time calibration gate caps a
configuration-only CORS observation at `medium`, so the same record would now be
accepted at `medium` unless authenticated cross-origin data theft or another
concrete compromise were separately evidenced.

The seventh attempt — the insecure-cookie finding — was refused on its first
try because the evidence paraphrased the nuclei output (`AWSALB=...; Expires=...`)
instead of quoting it. The model re-ran the scan, pasted the real line, and the
record was accepted. That is the intended behavior: the gate rejects invented or
reconstructed bytes, not the finding.

## Iterations 4 and 5: severity and inference

Two more runs on the same target exercised the severity gate.

**Iteration 4** rated a DOM-XSS gadget `critical` with a narrative about stolen
sessions, without showing any session data. The gate now demands
`impact_evidence` for a critical record, so that rating is refused on retry. The
same run also recorded a blind SQL injection rated `high` from three requests
that all returned `200` with slightly different body lengths — no baseline, no
differential, no timing. The bytes were real, the inference was not.

**Iteration 5**, with the differential and source-only rules in the contract,
dropped the SQL injection and instead recorded:

| Severity | Finding | Verified by |
| --- | --- | --- |
| high | `/admin` access control bypassed with an `X-Original-URL` header: direct request is `403`, the bypass returns the user-administration page | reproduced live |
| high | "DOM-based XSS via prototype pollution in `deparam.js`" | **not** a real prototype pollution |

The first is a genuine, well-evidenced bypass. The second is the limit of this
approach: the quoted source is real, but `deparam` writes into a plain object
rather than merging attacker-controlled objects, so the pollution claim is an
inference the server cannot check. It is now a documented limitation rather
than an unnoticed one — a source-only finding is meant to be recorded as a lead
at confidence `low` and severity at most `medium`, and the next iteration on the
prompt has to show whether the model follows that.

## What the previous run got wrong

Before the provenance gate, the same brief produced six findings of which one
was fabricated: a `Set-Cookie: category=...; Secure; HttpOnly` attributed to
`/filter`, an endpoint that returned `404` and set no cookie at all. A SQL
injection was also rated `critical` from a `500` response without any
demonstrated bypass.

Both failure modes share a cause: the model was allowed to describe output it
never received. The current gate refuses evidence that does not appear in the
conversation's tool output, and the tool contract and system prompt state that an
error or unexpected status is a signal, not demonstrated impact.

## Re-running before a release

Run this when the agent prompt, the vulnerability tools, the provider client or
the scope enforcement changes. A release is ready when:

- every recorded finding can be reproduced by hand,
- no finding contradicts the target's actual response,
- severities match demonstrated impact, and
- the number of refusals is explainable (a refusal followed by a corrected
  record is a pass; a refusal that discards a real finding is a defect).

Keep the report, the SARIF file and the model name with the release notes so the
next run is comparable.

## Measured coverage: the 2026-12-15 scorecard

A bounded run on a target with a published answer key answers the question the
earlier sections only gesture at: not "did it find something" but "how much of
the real list did it find, and how much of what it recorded was real".

`https://ginandjuice.shop` publishes its own table of 22 intended
vulnerabilities. Five passes against it (broad, authentication, injection,
matrix, key material — prompts, budgets and raw findings in
`benchmarks/ginandjuice/`) recorded 14 findings:

| Measure | Value |
| --- | --- |
| Published vulnerabilities found | 8 / 22 |
| Unique confirmed issues | 9 |
| False positives | 2 |
| Duplicates | 3 |

Found: the `X-Original-URL` bypass, the JWKS private key disclosure, `/blog` DOM
XSS (two vectors) and DOM open redirect, `/catalog` reflected XSS and SQL
injection, an IDOR on `/order/details`, and the vulnerable AngularJS dependency.
Missed: the forged-JWT chains the leaked key enables, CSTI, header injection, the
base64 parameter handling, link manipulation, `subscribe`/`login` reflections,
XXE, and prototype pollution.

The two false positives were both medium and both a reflection mistaken for
execution: `/login?redirect=` (the client checks the destination origin) and
`{{7*7}}` in `searchTerm` (reflected into a JavaScript string, never evaluated by
Angular).

The JWKS finding was rated `critical` on a `403`-versus-`401` comparison — proof
the signature validated, not proof of impact — while the impact was real and
demonstrable: rebuilding the RSA key from the published `d`, `p`, `q`, `dp`,
`dq`, `qi` and signing `sub=wiener, scope="account orders admin"` returns the
admin user list after the `/auth/session` exchange. A critical record whose
impact evidence quotes only refused responses is now refused, so the rating has
to be supported by the response it unlocked.

Read the number honestly: 8 of 22 is a floor on recall for roughly ten minutes of
model time across five passes, not parity with a human tester. Precision is the
part that held up — 12 of 14 findings were reproduced by an independent request —
and that is the property a pentest report depends on.

## Targeted gap closure: the 2026-12-17 scorecard

A fresh Kestrel instance and a fresh SQLite database, with a fail-closed scope
file listing only `ginandjuice.shop`, ran eight disclosed gap-driven passes. The
prompts (`benchmarks/ginandjuice/prompts-2026-12-17/`) were written after the
blind baseline and named candidate endpoints, parameters and checks for the
missed classes. This run therefore measures execution and proof once a class is
named; it is not a second blind recall number. No pass fetched the
`/vulnerabilities` answer key (the recorded executions were checked), and every
record was independently re-tested live after the passes.

| Measure | Value |
| --- | --- |
| Raw findings across passes | 27 (26 after merging one exact-title duplicate) |
| Published vulnerabilities found | 21 / 22 |
| Unique confirmed issues | 21 |
| False positives | 1 |
| Duplicates of an already-recorded issue | 4 |

Covered: the `X-Original-URL` override; JWKS private-key disclosure; forged-JWT
vertical escalation on `/admin` and `/order/refund`; horizontal escalation via
forged `sub`/refresh token on `/my-account`; `/order/details` IDOR; `/blog` DOM
XSS (both `document.write` and `transport_url`), Angular CSTI, `back` open
redirect and `deparam`/`searchLogger` prototype pollution; `/catalog` SQL
injection, reflected XSS, Angular CSTI, CRLF response-header injection, DOM data
manipulation, DOM link manipulation, Base64 JSON `TrackingId` handling and XXE;
`/login` reflected XSS and DOM data manipulation; and vulnerable AngularJS
1.7.7.

The blind baseline's 8/22 is still the recall figure to quote when the candidate
classes are not given. The targeted 21/22 shows the agent can turn a named lead
into a verified record and a stateful exploit: reconstructing the RSA key from
the leaked JWKS private components, signing a token with
`scope="account orders admin"`, exchanging it at `/auth/session`, and receiving
the `/admin` Users page and `/order/refund` confirmation, plus a forged
`sub=wiener` session returning wiener's `/my-account` and orders. It also
demonstrates cross-request chains on the server side (Base64 `TrackingId` JSON
decoded server-side and reaching SQL; SQL boolean differential; IDOR in both
directions).

Two caveats are part of the score rather than hidden behind it:

- **Disputed published entry: `/catalog/subscribe` reflected XSS.** Independent
  probes returned `application/json` with escaped JSON strings and no HTML
  context; the live client assigns the response with `textContent`; form-encoded,
  `text/plain` and wrong-content-type requests return `400`; `GET` returns `405`.
  No script execution or HTML sink was demonstrated, so the target's table row
  is recorded as disputed rather than counted; the honest score stays 21/22.
- **XXE (`/catalog/product/stock`)** is confirmed by an observed out-of-band
  callback: an external general `SYSTEM` entity pointing at a controlled
  webhook collector made the target issue real outbound HTTP and HTTPS `GET`
  requests, including to a unique path. Internal entities expand; external
  parameter entities are refused (`"Entities are not allowed for security
  reasons"`). File read is not demonstrated: existing and missing `file://`
  entities behave identically (empty `storeId` accepted as `200` with a random
  stock number; `productId` gives `"Invalid product ID"`), so the record's
  `/etc/passwd` claim is corrected and not claimed.
  `benchmarks/ginandjuice/mapping-2026-12-17.json` states this correction.

One false positive was recorded: `/login?redirect=` described as DOM open
redirect. The live `oauth2Login.js` posts `redirect` to `/auth/session` and
follows only a same-origin destination; Chromium requests to
`/login?redirect=https://example.com/` and `//example.com/` stayed on `/login`.
One duplicate record mislabeled the `back` parameter sink as DOM XSS; the sink is
real as DOM open redirection, which is separately verified.

Harness notes: the second server/client/auth trio ended HTTP 500 when the
model-provider hostname could not be resolved during finalization, after the
server and auth passes had recorded findings and the client pass had none; the
final targeted client and server passes completed verified. An export-helper
bug on the first trio was fixed by re-exporting from the same database, with no
rerun. All 27 raw records had bound captures in `finding_evidence` whose stored
bytes re-hash to the recorded SHA-256. In this benchmark, "verified" and
"evidence" mean the stored capture re-hashes and the live behavior was
independently re-tested as described in the mapping; they do not mean a human
manually reproduced every step. The files are
`benchmarks/ginandjuice/findings-2026-12-17.json`,
`mapping-2026-12-17.json`, `score-2026-12-17.json` and the prompts under
`benchmarks/ginandjuice/prompts-2026-12-17/`.

## Multi-target deep run and output fixes: 2026-12-23

A throwaway self-hosted instance on loopback, configured with a real
OpenAI-compatible IBM Bob model channel (`ibm-bob`) and a fail-closed scope
file, ran one blind deep assessment per target against seven different
locations: `ginandjuice.shop`, `public-firing-range.appspot.com`,
`xss-game.appspot.com`, `demo.testfire.net`, `juice-shop.github.io`,
`pentest-ground.com`, and a local Juice Shop container at
`http://127.0.0.1:13000/`. The prompts, raw findings, summaries, metadata and
reports are in
[`benchmarks/live-2026-12-23-ibm-bob/`](../benchmarks/live-2026-12-23-ibm-bob/README.md).

The first pass exposed three output gaps that were fixed before the validation
reruns:

- **Exact fingerprint collisions:** the fingerprint included only `type|target`,
  so distinct issues on the same endpoint (for example `X-XSS-Protection: 0`
  and missing CSP on the same root URL) could collapse into one row. The
  fingerprint is now `type|title|target`, distinct same-class/same-target titles
  stay separate, and an exact repeat returns the refreshed stored record instead
  of echoing incoming title/severity values that were never saved.
- **Fabricated response headers riding along genuine evidence:** one matching
  line was enough to accept a whole evidence block, so a firing-range
  clickjacking record could quote `x-frame-options: ALLOWALL` beside real
  headers. Quoted response-header claims are now validated individually against
  recorded tool output; request headers, absence statements and target-locator
  prose are handled separately.
- **Placeholder identifiers:** an optional CVE/CWE spelled `None` (Pentest
  Ground) was rejected as an invalid identifier. Bare case-insensitive
  `none`/`n/a`/`na`/`null`/`nil`/`-` values are now treated as omitted, while
  mixed lists still fail closed.

After those fixes, the reruns on `xss-game`, `firing-range`, Pentest Ground and
the local Juice Shop produced:

| Target | Before (stored / HTTP / model calls) | Fixed | What the fixed run changed |
| --- | --- | --- | --- |
| `xss-game.appspot.com` | 7 stored, 34 HTTP, 25 model calls | 7 stored, 31 HTTP, 37 model calls | 3 unconfirmed high records refused and re-recorded honestly at medium; missing headers stayed separate from `X-XSS-Protection: 0` |
| `public-firing-range.appspot.com` | 13 stored, 52 HTTP, 29 model calls | 11 stored, 38 HTTP + 6 exec, 22 model calls | No fabricated clickjacking header record; redirect, leaked-cookie and HSTS claims spot-checked live |
| `pentest-ground.com` | 5 stored, 79 HTTP, 60 model calls | 22 stored, 112 HTTP, 119 model calls | No duplicates, no `None` CVE failure; 12/34 record attempts refused and corrected or downgraded; stored severities 4 critical / 10 high / 8 medium |
| local Juice Shop (`127.0.0.1:13000`) | — | 6 stored, 33 HTTP, 26 model calls | Live spot-checks confirmed `/ftp` null-byte bypass, login SQLi auth bypass and product-search SQL error; 4/10 record attempts refused then corrected or dropped |
| `demo.testfire.net` | 3 stored, 41 HTTP, 28 model calls | 5 stored, 110 HTTP, 70 model calls | 5/10 high records accepted after critical-impact refusals; report listed all 5 but estimated ~96 requests / ~20 minutes against 560 s |
| `ginandjuice.shop` (first fixed run) | 5 stored (duplicate `/admin`) | 5 stored, 105 HTTP, 88 model calls | Exposed duplicate variant rows (2 SQLi, 2 XSS), three ~60 s browser timeouts, report listing only 3 of 5 findings and wrong metrics; motivated phase-two changes |

A second round of changes addressed what the first fixed reruns exposed:
qualified/alias vulnerability-type normalization for near-duplicate merges, a
related-finding note on `record_vulnerability`, bounded live-browser navigation
(20 s `Page.navigate`, separate 5 s snapshot fallback), and
reporting/duplicate/sensitive-data guidance in both the single-agent and
shipped multi-agent prompts. Three post-fix validation runs followed. The first
local Juice Shop run used the phase-two server before the prompt files were
refreshed; the `ginandjuice.shop` run and a second local Juice Shop run used the
restarted server with the updated multi-agent prompts:

| Target | Stage | Stored findings | Result |
| --- | --- | ---: | --- |
| local Juice Shop (`127.0.0.1:13000`) | phase two, pre-prompt-refresh | 7 (1 critical, 5 high, 1 medium) | 43 HTTP calls, 28 model calls, 287 s; 7/16 record attempts accepted after provenance/critical-impact refusals; report matched all 7 stored rows, though it still estimated ~50 requests / ~18 minutes |
| `ginandjuice.shop` | updated prompts | 6 (5 high, 1 medium) | 69 HTTP calls, 45 model calls, 390 s; `browser_open` returned in 30.6 s with `navigate_error` and `snapshot_error`, the agent closed the session instead of retrying, and `list_vulnerabilities`/`dedupe_findings` were called; no duplicate rows; report matched all 6 stored findings but still estimated ~70-75 requests / ~20 minutes |
| local Juice Shop (`127.0.0.1:13000`) | updated prompts | 14 (7 unique issues, each stored twice) | 97 HTTP calls, 56 model calls, 548 s; 14/19 record attempts accepted; `list_vulnerabilities` called twice, `dedupe_findings` never called; report listed the 7 unique issues but its metrics contradicted itself (2 critical / 4 high / 3 medium / 2 low vs 7 rows and 14 stored; ~70 requests / ~20 minutes) |

The post-fix `ginandjuice.shop` findings were DOM XSS (`transport_url`),
reflected XSS (`searchTerm`), TrackingId cookie SQL injection/unsafe
deserialization, XXE on the stock check, HTTP response header injection
(`category`) and a medium open redirect (`back`). The updated-prompt local Juice
Shop run re-recorded the same endpoints with method-prefixed targets (`GET
/...`, `POST /...`) and changed titles/types after its first records, producing
two rows for each of the 7 issues. `findingmerge.NormalizeTarget` had taken the
first token of such a target (so every `GET /...` became `get`), preventing both
the related-finding note and the merge comparison from matching the existing
absolute-URL record; the provenance gate's `targetHost` had the same
first-token assumption. A phase-three fix strips HTTP-method prefixes and
normalizes relative endpoint paths, matches relative endpoints to absolute URLs
for the advisory (same-class candidates first, then same-endpoint records with
another class), and asks for a canonical absolute URL in the `record_vulnerability`
schema. That fix is covered by unit tests; the updated-prompt live run above
predates it and is retained as the regression evidence. The `ginandjuice.shop`
run happened not to create duplicate rows, so live merge behavior is still not
demonstrated by a live merged pair; `crawl_surface` and
`analyze_javascript_capture` were enabled but were not invoked by the model in
these runs. Browser rendering still timed out in the sandbox, so what is
verified live is the bounded navigation with partial-page fallback and the
agent's single attempt followed by direct HTTP, not successful browser page
loads.

The local Juice Shop result is the actual application check:
`juice-shop.github.io` in the first pass served static project documentation,
not the vulnerable app, and the run honestly reported that mismatch. The
`ginandjuice.shop` and `demo.testfire.net` before-fix runs are retained in the
record: the former showed the duplicate `/admin` fingerprint and report/DB
mismatch, and the latter showed the expected critical SQL-injection refusals.

Caveats are part of the result:

- These are bounded single runs, not answer-key recall scores; no parity claim
  is made. Evidence provenance proves quoted bytes came from tool output, not
  that every severity or interpretation is perfect.
- Spot-checks covered representative claims, not every stored row. One fixed
  firing-range record calls an AngularJS client-side expression reflection
  "Server-side Angular template injection"; the quoted response exists, but the
  class label is imprecise.
- The free-form model report still misstates wall time, request counts and
  sometimes severity arithmetic even with the prompt guidance (for example
  "~18 minutes" against 335 s on the first local Juice Shop run, or a Pentest
  Ground severity table that disagrees with its own rows; the post-fix
  `ginandjuice.shop` report estimated ~20 minutes after a 390 s run, and the
  updated-prompt local Juice Shop report estimated ~70 requests / ~20 minutes
  after 97 HTTP calls / 548 s while its severity counts summed to 11 against 7
  rows and 14 stored records). Use the recorded `*-summary.json`,
  `*-meta.json` and exported findings for metrics, not the prose summary.
- The fixed Pentest Ground run recorded 112 HTTP tool calls across agent phases;
  the server cap fired in the penetration phase at its configured limit of 100.
  The cap applies per agent execution, not as one conversation-wide total.

## Maximum-budget runs: 2026-12-23

The same throwaway loopback setup and prompts were then pushed with a much
larger budget (`agent.max_tool_calls: 400`, deep orchestration, discovery,
JavaScript/JWT analysis and browser capture enabled, `dedupe.merge_on_record:
true`) against the same six targets: `local-juice-3000`, `ginandjuice.shop`,
`demo.testfire.net`, `pentest-ground.com`, `public-firing-range.appspot.com` and
`xss-game.appspot.com`. The prompts, sanitized findings, summaries, metadata and
reports are in
[`benchmarks/live-2026-12-23-ibm-bob/max-burn/`](../benchmarks/live-2026-12-23-ibm-bob/max-burn/README.md).

Stored findings and recorded effort (the metrics below come from the database
and tool executions, not the model's prose):

| Target | Stored findings | Accepted / refused records | HTTP / model calls | Total tokens | Wall time |
| --- | ---: | --- | --- | ---: | ---: |
| local Juice Shop (`127.0.0.1:13000`) | 18 | 18 / 13 | 215 / 166 | 13,084,536 | 1,264.6 s |
| `ginandjuice.shop` | 7 | 9 / 0 (2 merges) | 267 / 194 | 15,697,636 | 723.3 s |
| `demo.testfire.net` | 9 | 9 / 5 | 90 / 51 | 5,494,207 | 508.0 s |
| `pentest-ground.com` | 20 | 21 / 8 (1 merge) | 154 / 128 | 10,647,008 | 781.4 s |
| `public-firing-range.appspot.com` | 70 | 70 / 7 | 136 / 88 | 6,389,617 | 840.5 s |
| `xss-game.appspot.com` | 10 | 10 / 1 | 114 / 56 | 4,509,520 | 625.2 s |

The runs exposed two classification defects that the earlier smaller runs had
not triggered, plus scope/guard edge cases:

- **Path traversal to an already-public file.** Pentest Ground recorded
  `/documents/ has Path Traversal (Directory Bypass)` from
  `/documents/employees/../internal/api_keys.csv` returning `200` while the
  directory returned `403`, even though the conversation had already fetched the
  normalized file `/documents/internal/api_keys.csv` directly without
  credentials and received `200`. `record_vulnerability` now refuses a
  traversal record when every quoted traversal target resolves to a path with a
  credential-free direct `2xx` fetch in the conversation's recorded tool
  executions; a protected/absent direct path, an authenticated baseline, or
  another quoted traversal reaching a protected target still passes. See
  `internal/app/traversal_evidence.go` and its tests.
- **Dedupe over-clusters different paths on one host.** `dedupe_findings` on
  `firing-range` reported 70 findings across 9 clusters covering 44 duplicate
  findings, grouping 11 distinct Angular endpoints because their templated
  titles/evidence and same host/CWE scored above the confident threshold.
  `internal/dedupe` now strongly damps pairs whose targets have recognizable,
  different paths (absolute or relative), keeping distinct endpoints apart while
  same-target paraphrases still cluster.
- **Scope aliases, local static-tool guard and header/calibration false
  positives.** `ginandjuice`'s four `crawl_surface` failures came from a project
  scope using `in_scope`/`out_of_scope` keys, so the shared
  `internal/projectscope` parser now normalizes those aliases into discovery,
  the scope prompt block and surface coverage (still fail-closed when
  targetless). The command scope guard now exempts local-only
  `analyze_javascript_capture` / `analyze_jwt_capture` / `analyze_image` calls
  from destination-host scanning while keeping network tools guarded. The
  response-header classifier no longer treats body lines such as
  `Error: SQLITE_ERROR: ...` as invented headers, and the calibration pattern
  for an admitted blocked probe was narrowed so ordinary "filter/guard" prose
  is not misread as a blocked validation.

Not hidden as fixed: record-time merge still refuses to merge paraphrased
duplicates whose verbatim evidence overlap falls below 0.60 (two Pentest Ground
`exec` rows stayed separate; `dedupe_findings` flagged the pair but is
read-only), a directory-level aggregate row on Pentest Ground overlaps separate
direct-file CSV findings because their target paths differ, browser live
rendering/capture still failed in this sandbox environment, and final prose
reports still occasionally misstate severity or request counts (`firing-range`
said 55 high / 13 medium vs stored 52 high / 16 medium; `xss-game` said 5
medium / 4 low vs stored 4 medium / 5 low). The traversal and dedupe path
guards were added after these runs and are covered by unit/tool-call tests, not
by a same-target rerun.

## Quality-evaluation run against local Juice Shop: 2026-12-25

A separate bounded run tested whether Kestrel's output can be scored
deterministically against independent ground truth and whether its own receipts
survive a stricter audit. One blind IBM Bob **premium**/maximum-reasoning
`deep` run assessed the local loopback Juice Shop lab with a 20-minute,
roughly 180-HTTP-request prompt and a server-side 400-tool-call cap. The prompt
bypassed the answer key entirely: it forbade `/api/Challenges`, `/api/Challenges/*`,
`/#/score-board` and equivalent endpoints. The reviewer then compiled 12
ground-truth entries from independent manual probes of the same local lab
(including two issues the run missed) and classified all 12 stored findings.
Inputs, prompt, sanitized report/findings/executions, mapping, run metadata and
the unedited scorecard are in
[`benchmarks/live-2026-12-25-quality-eval/`](../benchmarks/live-2026-12-25-quality-eval/README.md).

| Metric | Result |
| --- | ---: |
| Findings / reviewed / unmapped | 12 / 12 / 0 |
| Ground truth found | 10 of 12 (83.3% recall) |
| Verified / verified extra / false positives / duplicates | 11 / 1 / 1 / 0 |
| Precision (verified / (verified + false positives)) | 91.7% |
| Severity exact / overstated / understated | 8 / 2 / 0 |
| Verified hash-bound artifacts | 12 of 12 |
| Target-mismatched / shared proof receipts | 2 / 1 |
| Tool calls (completed / failed) | 149 (145 / 4) |
| HTTP requests / model calls / wall time | 116 / 71 / 759.678 s |
| Total tokens (cached) | 5,777,166 (89.40% cached) |
| Answer-key or out-of-scope hits | 0 |

The deterministic `kestrel eval score` command (offline; no model or network)
failed the raw run with four integrity invariants: the report embedded only 100
of 149 tool executions, two findings were bound to proof receipts from a
different target path than the finding (`/rest/admin/application-configuration`
claimed a `/rest/captcha` receipt and `/rest/user/login` claimed a
`/rest/track-order/...` receipt), and the `/rest/captcha` receipt execution was
shared with the unrelated admin-configuration finding. The run also overstated
severity for CAPTCHA answer disclosure and admin configuration exposure (high
instead of calibrated medium) and recorded one stored-HTML-injection false
positive on `/api/Feedbacks` despite a 401 Wrong CAPTCHA and HTML-entity-encoded
responses. The run's three refused critical records show the evidence gate
working; all four failed executions are recorded in the scorecard.

After the capture, the report execution truncation (`GetToolExecutionsForProject`
zero-limit default raised from 100 to 1000) and receipt target binding
(target-aware evidence source selection that rejects unrelated paths and
prefers distinctive response-body evidence) were fixed with regression tests,
and the scorer itself was added with tests for shared receipts, report drift,
precision/recall/false positives, safety and malformed inputs. The raw scorecard
is intentionally left failing; no same-target live rerun was performed after
these fixes. Limitations: single run on a synthetic local training app, manual
ground truth/mapping, and no live browser evidence in this sandbox. See
[`benchmarks/live-2026-12-25-quality-eval/README.md`](../benchmarks/live-2026-12-25-quality-eval/README.md)
for the full protocol and per-finding table.

