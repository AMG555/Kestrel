# Live benchmark: Gin & Juice Shop

The deterministic corpora next to this directory (`internal/bench`, `RESULTS.md`)
measure parsers and dedupe over fixed input. They cannot say whether the agent
finds a vulnerability on a live target, because that needs a model and a real
application. This directory is the other half: a bounded live run against
`https://ginandjuice.shop`, scored against the vulnerability table the
application publishes for exactly this purpose.

## Why this target

Gin & Juice Shop is PortSwigger's deliberately vulnerable shop, and it publishes
its own table of intended vulnerabilities at
`https://ginandjuice.shop/vulnerabilities` ("Gin & Juice Shop is packed with
vulnerabilities ... To help you evaluate, we've also listed notable difficulties
and technologies"). That table is the ground truth in `ground-truth.yaml`: 22
entries across 12 paths. It is also an answer key, so every prompt forbids
opening it, and `score.py` is run only after the passes finish. The 2026-12-15
run made no request to that path -- the tool-call log was checked.

## Protocol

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

Reproduce:

```bash
# a Kestrel instance bound to a scope file that allows only ginandjuice.shop
python3 benchmarks/ginandjuice/run.py http://127.0.0.1:18120 "Broad pass" benchmarks/ginandjuice/prompts/broad.md /tmp/broad
curl -s "$BASE/api/vulnerabilities?project_id=$PROJECT" -H "Authorization: Bearer $TOKEN" > findings.json
python3 benchmarks/ginandjuice/score.py findings.json
```

## Result, 2026-12-15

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

The export's `source_model` field reads `hosted-model`: the identifier was
removed so a public benchmark cannot be used to learn which model the hosted
demo runs. Nothing else in the file was touched — titles, evidence, hashes and
timestamps are exactly as captured.

## What this does and does not prove

It proves the findings Kestrel records on a live target are real and
reproducible: 12 of 14 were confirmed by an independent request, and the two
that were not are named. It does not prove coverage: 8 of 22 published
vulnerabilities in roughly ten minutes of model time is not parity with a human
tester or with a larger autonomous system, and a single target, however
convenient, is one target. Read this as a floor on precision with a measured
recall, not as a benchmark win.
