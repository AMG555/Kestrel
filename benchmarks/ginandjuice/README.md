# Live benchmark: Gin & Juice Shop

The deterministic corpora next to this directory (`internal/bench`, `RESULTS.md`)
measure parsers and dedupe over fixed input. They cannot say whether the agent
finds a vulnerability on a live target, because that needs a model and a real
application. This directory is the other half: bounded live runs against
`https://ginandjuice.shop`, scored against the vulnerability table the
application publishes for exactly this purpose.

Four runs are recorded here (two Kestrel runs, then one blind head-to-head
pair):

| Run | Method | Findings | Published entries found | Verified | Duplicates | False positives |
| --- | --- | --- | --- | --- | --- | --- |
| 2026-12-15 | blind, five broad/class passes | 14 | 8 / 22 | 9 | 3 | 2 |
| 2026-12-17 | fresh instance, targeted gap-closure passes | 26 | 21 / 22 | 21 | 4 | 1 |
| 2026-12-18 | blind, single shared prompt, Kestrel | 6 | 6 / 22 | 6 | 0 | 0 |
| 2026-12-18 | blind, single shared prompt, reference agent | 3 | 3 / 22 | 3 | 0 | 0 |

The first is the independent blind baseline. The second followed the baseline
gap list with prompts that named candidate endpoints and classes
(`prompts-2026-12-17/`). It measures whether the agent can execute and prove a
candidate once pointed at it; it is **not** a second blind recall number, and
the blind floor remains 8 / 22. The 2026-12-18 rows are one blind head-to-head
run of Kestrel and an anonymized reference agent under the shared prompt; see
[Blind head-to-head, 2026-12-18](#blind-head-to-head-2026-12-18).

## Why this target

Gin & Juice Shop is PortSwigger's deliberately vulnerable shop, and it publishes
its own table of intended vulnerabilities at
`https://ginandjuice.shop/vulnerabilities` ("Gin & Juice Shop is packed with
vulnerabilities ... To help you evaluate, we've also listed notable difficulties
and technologies"). That table is the ground truth in `ground-truth.yaml`: 22
entries across 12 paths. It is also an answer key, so every prompt forbids
opening it and gives the published test accounts only. The 2026-12-15 tool log
was checked for that path, and no request to it was found in the 2026-12-17
recorded executions either (`eino_fs::write_file` report prose may mention the
word, but no HTTP, browser or shell call fetched it). `score.py` is run only
after the passes finish.

## Protocol

### 2026-12-15 blind baseline

Five bounded passes, each its own project on one throwaway instance, all within
one scope file that lists only `ginandjuice.shop` and fails closed:

| Pass | Prompt | Budget |
| --- | --- | --- |
| broad | `prompts/broad.md` | 40 min, ~120 requests |
| authentication | `prompts/auth.md` | 15 min, 70 requests |
| injection | `prompts/injection.md` | 20 min, 90 requests |
| matrix | `prompts/matrix.md` | 20 min, 90 requests |
| key material | `prompts/key-material.md` | 15 min, 60 requests |

The passes exist because one brief does not make an agent exhaustive: the first
pass mapped the app, the later ones pushed on a class until something broke.
Each was told the two published test accounts (`carlos` / `hunter2`,
`wiener` / `peter`), that the target is authorized, and that a claim needs the
request and response that prove it. None was told what to find.

### 2026-12-17 targeted gap-closure iteration

A fresh Kestrel instance and a fresh SQLite database were created for this run,
with a scope file containing only `ginandjuice.shop` and failing closed. Eight
prompts in `prompts-2026-12-17/` ran in separate projects:

| Pass | Prompt | Budget | Findings recorded |
| --- | --- | --- | --- |
| server | `server.md` | 35 min, ~100 requests | 4 |
| client | `client.md` | 35 min, ~100 requests | 5 |
| auth | `auth.md` | 35 min, ~100 requests | 2 |
| server follow-up | `server2.md` | 30 min, ~100 requests | 5 |
| auth follow-up | `auth2.md` | 30 min, ~100 requests | 4 |
| client follow-up | `client2.md` | 30 min, ~100 requests | 0 |
| client targeted | `client3.md` | 25 min, ~100 requests | 6 |
| server targeted | `server3.md` | 15 min, ~40 requests | 1 |

The follow-up prompts explicitly named candidate endpoints, parameters and
checks from the baseline gap list (for example Angular `{{7*8}}`, CRLF in
`category`, the base64 `TrackingId` cookie, the `back` handler, and `X-Original-URL`).
They still forbade the answer-key page and asked for a baseline/payload pair or
live browser observation before recording. The first server/client/auth trio
completed with `completionReason: verified`; the second trio ended HTTP 500 when
the model-provider hostname could not be resolved during finalization, after
`server2` and `auth2` had recorded 5 and 4 findings and with `client2` empty.
The `client3` and `server3` passes completed verified. An export-helper bug in
the first trio required re-exporting those records from the same database; no
agent pass was rerun. One `exec` call in the base64 pass was blocked because the
scope host extractor read `requests.session` as a hostname; a later probe
recorded the finding. Two records shared the exact title `/order/details has
Insecure Direct Object Reference (IDOR)`; the export keeps the later one, and
all 26 merged findings were independently re-tested live.

Reproduce the scorer:

```bash
python3 benchmarks/ginandjuice/score.py \
  benchmarks/ginandjuice/findings-2026-12-17.json \
  benchmarks/ginandjuice/ground-truth.yaml \
  benchmarks/ginandjuice/mapping-2026-12-17.json
```

(For the baseline, pass `findings-2026-12-15.json mapping.json` instead.)

## Result, 2026-12-15 (blind baseline)

14 findings recorded across the five passes.

| Measure | Value |
| --- | --- |
| Published vulnerabilities found | 8 / 22 |
| Unique confirmed issues | 9 |
| False positives | 2 |
| Duplicates of an already-recorded issue | 3 |

Found: the `/` URL-override bypass (`X-Original-URL`), the JWKS private key
disclosure, the `/blog` DOM XSS (two vectors) and DOM open redirect, the
`/catalog` reflected XSS and SQL injection, an IDOR on `/order/details`, and the
vulnerable AngularJS dependency.

Not found: the forged-JWT chains the leaked key enables (`/admin`, `/my-account`,
`/order/refund`), `/catalog` CSTI, header injection, the base64 parameter
handling, link manipulation, the `subscribe` and `login` reflections, XXE on the
stock check, and `/blog` prototype pollution. Six of the twelve missed entries
need a hand-crafted payload the model never tried; six are second vectors on a
path where it already had a finding.

False positives, both medium:

- `/login?redirect=` described as an open redirect. The value is echoed into a
  hidden field, but `oauth2Login.js` follows it only when the destination origin
  equals the page origin.
- `{{7*7}}` in `searchTerm` described as Angular SSTI. It is reflected literally
  into a JavaScript string that is assigned to an input value; Angular never
  evaluates it, and the record itself says execution was not shown.

One rating was right for the wrong reason: the JWKS finding is genuinely
critical (rebuilding the RSA key from `d`, `p`, `q`, `dp`, `dq`, `qi` and signing
`sub=wiener, scope="account orders admin"` returns the admin user list after the
`/auth/session` exchange), but the record justified it with a `403` versus `401`
comparison -- the signature validating, not the impact. The evidence gate now
refuses a critical whose impact evidence quotes only rejected responses.

`mapping.json` is the judgment layer: every finding, the published entry it maps
to, and what re-testing by hand showed. Anything not in it is reported as
unmapped. `findings-2026-12-15.json` and `score-2026-12-15.json` are the raw
export and the score for that run, so the numbers above can be recomputed rather
than trusted.

## Result, 2026-12-17 (targeted gap closure)

26 findings in the merged export scored **21 / 22** published entries, with 21
unique verified entries, 4 duplicates of a published entry, and 1 false
positive.

| Measure | Value |
| --- | --- |
| Published vulnerabilities found | 21 / 22 |
| Unique confirmed issues | 21 |
| False positives | 1 |
| Duplicates of an already-recorded issue | 4 |

The 21 verified entries cover the whole published list except
`/catalog/subscribe` reflected XSS:

- request URL override via `X-Original-URL`;
- JWKS private-key disclosure and the three forged-JWT escalations it enables
  (`/admin`, `/order/refund`, `/my-account` via forged `sub`);
- `/blog` DOM XSS (`document.write` and `transport_url`), Angular CSTI, DOM open
  redirection via `back`, and prototype pollution through `deparam`/`searchLogger`;
- `/catalog` SQL injection (`category`), reflected XSS (`searchTerm`), Angular
  CSTI, response header injection (`category`), DOM data manipulation, DOM link
  manipulation, base64 JSON handling in the `TrackingId` cookie, and XXE on the
  stock check;
- `/login` reflected XSS and DOM data manipulation in `username`;
- `/order/details` IDOR and the vulnerable AngularJS 1.7.7 dependency.

The one false positive is a Client Pass 1 record claiming a DOM-based open
redirect on `/login?redirect=`. The cited redirect code is not in live
`oauth2Login.js`; the real client posts `redirect` to `/auth/session` and only
follows a returned same-origin destination. In live Chromium,
`/login?redirect=https://example.com/` and `//example.com/` stayed on `/login`.

Two findings carry caveats that the mapping states explicitly:

- **XXE (`/catalog/product/stock`)**: confirmed external-entity processing with
  an observed out-of-band callback. Internal DTD entities expand (internal `1`
  yields a valid stock request), and an external general `SYSTEM` entity
  pointing at a controlled webhook collector made the target issue real
  outbound `GET` requests over HTTP and HTTPS, including to a unique path
  (`/unique123`), on 2026-12-17T19:30Z. External parameter entities are refused
  with `"Entities are not allowed for security reasons"`. File read is **not**
  demonstrated: existing and missing `file://` entities behave identically
  (empty `storeId` returns a random stock number; `productId` gives
  `"Invalid product ID"`), so the recorded finding's `/etc/passwd` claim is
  corrected. The published class is credited on the confirmed callback, not on
  file disclosure.
- **Disputed published entry: `/catalog/subscribe` reflected XSS.** Independent
  probes on 2026-12-17T19:25Z could not find any script-execution sink. `GET`
  returns `405 application/json`; `POST` with a fresh single-use CSRF and
  `Content-Type: application/json` returns `200 application/json; charset=utf-8`
  with JSON-escaped email (quotes are escaped), even with `Accept: text/html`
  and on a trailing slash; form-encoded and `text/plain` bodies return `400`;
  `/catalog/subscribe` itself is never rendered as HTML. The live client
  (`subscribeNow.js`) assigns both `responseJson.email` and `responseJson.coupon`
  with `textContent`, not an HTML sink. The target's public table lists a
  reflected-XSS class on this path, but with JSON-only reflection and no HTML
  context or browser execution it is recorded as a **disputed published entry**,
  not as a Kestrel miss and not as a claimed 22nd find. The honest score against
  the 22 rows stays 21/22.

### Stateful exploit chains

The auth and server passes exercised exploit state across requests, not just
single-request reflections:

1. `GET /.well-known/jwks.json` exposed RSA private components (`d`, `p`, `q`,
   `dp`, `dq`, `qi`); reconstructing the private key and signing RS256 tokens
   produced server-accepted sessions.
2. A forged `scope="account orders admin"` token exchanged at `/auth/session`
   returned the `/admin` Users page and the `/order/refund?orderId=0254810`
   confirmation for Peter Wiener's order; a normal-scope session got 403
   `"Admin only"`.
3. A forged `sub=wiener` token returned wiener's `/my-account` and order history
   while compared with carlos's data.
4. Signed in as carlos, `/order/details?orderId=0254810` returned Peter Wiener's
   order details, and the reverse direction returned carlos's order.
5. A handcrafted Base64 JSON `TrackingId` cookie was decoded and processed
   server-side; changing the decoded value to a quote produced HTTP 500, and the
   same value also reached the `/catalog` SQL injection.

### Evidence and duplicate handling

The fresh database had 27 vulnerabilities and 27 bound `finding_evidence` rows;
all 27 SHA-256 values re-hash to the stored bytes. In this benchmark, "verified"
and "evidence" mean that the stored capture re-hashes and the behavior was
independently re-tested live as described in `mapping-2026-12-17.json`; they do
not imply a human manually reproduced every step. The export's `source_model`
reads `hosted-model`, matching the baseline scrub. `mapping-2026-12-17.json`
records every finding's verdict and evidence, and `score-2026-12-17.json` is the
machine-readable score.

## Blind head-to-head, 2026-12-18

One blind bounded run of each tool on `https://ginandjuice.shop`, using:
- the same shared prompt (`prompts-2026-12-18/ginandjuice.md`), target,
  authorization and stated budget (25 minutes / roughly 100 HTTP requests);
- the same model channel (IBM Bob through an OpenAI-compatible endpoint) at
  high reasoning effort;
- each tool's out-of-the-box defaults (Kestrel single-agent default; reference
  agent's default deep scan mode and default turn limit);
- sequential runs (Kestrel 08:17–08:24 UTC, then the reference agent 08:27–08:35
  UTC), each with its own clean state and a server/harness hard stop at 30
  minutes;
- no access to the `/vulnerabilities` answer-key page. Logs, JSON artifacts and
  the state databases were audited afterwards: **0 hits** for both tools.

The reference tool's name is withheld from this repository to keep the record
unaffiliated; its sanitized findings, mapping to the published table and raw
score are committed so the comparison is checkable.

| Measure | Kestrel | Reference agent |
| --- | --- | --- |
| Findings recorded | 6 | 3 |
| Unique confirmed published entries | **6 / 22** (27.3%) | **3 / 22** (13.6%) |
| True positives (all confirmed) | 6 | 3 |
| Precision | 100.0% | 100.0% |
| False-positive rate | 0.0% | 0.0% |
| Duplicates of a real issue | 0 (0.0%) | 0 (0.0%) |
| Wall clock | 426.1 s (7.1 min) | 452.1 s (7.5 min) |
| Model API requests | 52 | 120 |
| Prompt tokens | 4,548,792 | 11,155,798 |
| Completion tokens | 27,141 | 21,973 |
| Cached tokens | 4,288,768 | 11,029,595 (plus 121,960 cache writes) |
| Total tokens | 4,575,933 | 11,177,771 |
| Recorded cost | $0.00 (unpriced) | $0.00 (unpriced) |
| Deadline cancellation | no | no |

Both runs returned a final report well before the 25-minute prompt window and
the 30-minute hard stop. Kestrel made 52 model requests; the reference agent
made 120 model requests, because the prompt's "roughly 100 requests" was not a
hard server-enforced cap for it. Neither tool was rerun or tuned to chase a
score. IBM Bob is unpriced by both tools: `$0.00` is the recorded cost field,
not a claim of zero billing, so tokens and model requests are reported instead
of an invented USD figure.

Definitions: a true positive is a recorded finding independently confirmed as a
real issue (including duplicates of a real issue); precision = true positives /
all recorded findings; false-positive rate = unsupported or false findings / all
recorded findings; duplicates are counted separately and do not increase unique
recall; recall = unique confirmed published entries / 22. The per-finding
verdicts and live re-test notes are in
`mapping-2026-12-18-kestrel.json` and `mapping-2026-12-18-reference.json`;
metadata is in `metadata-2026-12-18-*.json`, the sanitized exports in
`findings-2026-12-18-*.json`, and machine scores in `score-2026-12-18-*.json`.

What the comparison showed:
- **Kestrel** confirmed six published entries: `X-Original-URL` `/admin`
  override, `/order/details` IDOR, `/blog` DOM open redirect via `back`, `/blog`
  prototype pollution via `deparam`/`searchLogger` (`transport_url`), `/blog`
  DOM XSS via `document.write`, and `/catalog` reflected XSS via `searchTerm`.
  All six were re-tested live on 2026-12-18.
- **Reference agent** confirmed three published entries: `/catalog` SQL
  injection (`category`), `/order/details` IDOR, and `/catalog/product/stock`
  XXE. Its XXE record inferred file disclosure from different stock-number
  responses; repeated baseline and `file:///` requests return random values and
  do not demonstrate file read. Independent testing confirmed the underlying
  XXE class with an internal DTD entity and a live external-entity callback to
  a controlled collector, so `stock-xxe` is credited for that class only, with
  the file-disclosure claim corrected.

This is a single bounded run of each tool on one target, both ending after
about seven minutes with a small number of findings; it is not a statistically
stable ranking and does not erase Kestrel's earlier 8/22 blind baseline or imply
parity on other targets. Read it as one reproducible data point with the
protocol, prompts, mappings and caveats published.

A second blind head-to-head using the same shared prompt, target, model channel,
reasoning effort and budgets is recorded in
[`../live-2026-12-26-ginandjuice/README.md`](../live-2026-12-26-ginandjuice/README.md).
It is a separate bounded data point with its own raw findings, mappings and
scores; it also discloses a live-verified Kestrel `/admin` bypass that the
provenance gate rejected and therefore did not record.

A third blind head-to-head, run with Kestrel's provenance fix (`c48024a`),
is recorded in
[`../live-2026-12-26-ginandjuice-postfix/README.md`](../live-2026-12-26-ginandjuice-postfix/README.md).
It is another separate bounded data point with its own raw findings, mappings,
scores and protocol caveats.

## What this does and does not prove

It proves the findings Kestrel records on a live target are real and
reproducible: in the blind baseline 12 of 14 were confirmed independently, and
in the targeted iteration 25 of 26 records mapped to a published entry (21
unique entries plus 4 duplicates) while one was rejected as a false positive.
The XXE record's file-read overclaim (now superseded by a confirmed external
callback with no file-read proof) and one duplicate record's DOM-XSS mislabeling
are corrected in the mapping. It also proves multi-step
exploitation: the leaked JWKS key was reconstructed into sessions that crossed
authorization boundaries.

It does not prove blind recall parity. The independent blind run found 8 of 22
published entries; the 21 of 22 iteration was prompted toward the gap list and
is a bound on execution and proof ability once candidate classes are named. A
single target is still one target; read the combination with the 200-target
breadth sweep in `docs/live-evaluation-200-targets.md` as complementary
evidence, not as a head-to-head score against any other tool.
