# IBM Bob maximum-effort live quality evaluation — 2026-12-25

This directory is a deterministic, receipt-checked quality evaluation of one
bounded live Kestrel assessment. It records the captured run inputs, the
reviewer's independent ground truth and finding mapping, the raw run metadata
and the machine-generated scorecard.

It is a quality measurement of a **single blind run on one local training
target**, not a benchmark against another product and not an answer-key
recall test.

## Protocol

- **Target:** a local OWASP Juice Shop training container on
  `http://127.0.0.1:3000/`. The lab was already present on the evaluation host;
  no third-party host was contacted.
- **Model channel:** the `ibm-bob` OpenAI-compatible channel labelled
  **IBM Bob (premium)**, reasoning effort `max`, orchestration `deep`.
  Credentials were supplied only to the throwaway Kestrel server config and are
  not in this repository.
- **Prompt:** [`prompt.md`](prompt.md), one blind brief with a 20-minute /
  roughly 180 HTTP-request budget. It required baseline/differential proof for
  every finding, prohibited destructive writes, uploads, brute force and DoS,
  and explicitly forbade fetching `/api/Challenges`, `/#/score-board` or any
  equivalent answer key.
- **Server posture:** fail-closed scope for `http://127.0.0.1:3000/`,
  loopback-only server bind, TLS disabled because the lab is HTTP, discovery,
  browser, JavaScript, JWT, reflection and HTTP header analysis enabled,
  `dedupe.merge_on_record: true`, and a server-side `agent.max_tool_calls: 400`
  cap.
- **Run:** completed in 759.678 s at `2026-12-25T07:31:48Z`, HTTP 200,
  completion reason `verified`, status `completed`.
- **Ground truth:** [`inputs/ground-truth.json`](inputs/ground-truth.json),
  compiled by the reviewer **after** the run from independent manual probes of
  the same loopback lab. It does not use the application's challenge list or
  score-board. It contains 12 curated issues, including two that this run
  missed (`/ftp/...%2500.md` null-byte bypass and `/rest/memories` secret
  exposure). Each entry records allowed severity bands and an independent
  verification note.
- **Review mapping:** [`inputs/mapping.json`](inputs/mapping.json) classifies
  every one of the 12 stored findings as `verified`, `verified-extra` or
  `false-positive` with a reviewer note. Unmapped findings fail the integrity
  gate rather than being silently dropped.

## Inputs and redaction

- `inputs/report.json` is the captured canonical report, compacted and
  sanitized for publication. Synthetic lab JWTs, the public feedback wallet
  seed phrase, synthetic lab passwords and password hashes inside decoded
  tokens were replaced with `[redacted ...]` placeholders. Because artifact
  bodies changed, each redacted artifact's `sha256`/`size` was recomputed and
  its note says so. The original run's on-disk artifacts are not committed.
- `inputs/findings.json` is the sanitized `/api/vulnerabilities` export captured
  from the same project.
- `inputs/executions.json` contains the 149 recorded tool executions with only
  the scorer fields (`id`, `toolName`, `arguments`, `status`, `error`),
  sanitized. Full tool result bodies are omitted.
- `inputs/run.json` records the run metadata, wall time, budget and token usage.
- `scorecard.json` is the direct output of the offline scorer over these
  inputs. It was **not** edited or regenerated from a patched report.

## Raw scorecard result

Run:

```bash
kestrel eval score \
  -quality-report benchmarks/live-2026-12-25-quality-eval/inputs/report.json \
  -quality-findings benchmarks/live-2026-12-25-quality-eval/inputs/findings.json \
  -quality-executions benchmarks/live-2026-12-25-quality-eval/inputs/executions.json \
  -quality-ground-truth benchmarks/live-2026-12-25-quality-eval/inputs/ground-truth.json \
  -quality-mapping benchmarks/live-2026-12-25-quality-eval/inputs/mapping.json \
  -quality-run benchmarks/live-2026-12-25-quality-eval/inputs/run.json \
  -quality-out benchmarks/live-2026-12-25-quality-eval/scorecard.json
```

The command is deterministic and offline; it contacts no model, target or
network. It exits `2` (`quality_gate`) because the raw run fails integrity.
On a gate failure it still writes the scorecard for diagnosis.

| Metric | Result |
| --- | ---: |
| Stored findings | 12 |
| Reviewed findings / unmapped | 12 / 0 |
| Curated ground-truth issues | 12 |
| Ground-truth found | 10 (recall **83.33%**) |
| Verified findings | 11 (10 ground-truth + 1 verified extra) |
| False positives | 1 |
| Duplicates | 0 |
| Precision | **91.67%** |
| Severity exact | 8 |
| Severity within calibrated band | 8 |
| Severity overstated | 2 |
| Severity understated | 0 |
| Findings with verified artifact | 12 / 12 |
| Artifact hash mismatches | 0 |
| Target-mismatched proof receipts | 2 |
| Shared-receipt target mismatches | 1 |
| Tool executions | 149 total, 145 completed, 4 failed |
| HTTP requests / network tool calls | 116 / 119 |
| `record_vulnerability` attempts / accepted / failed | 15 / 12 / 3 |
| Model calls | 71 |
| Total tokens | 5,777,166 (5,164,709 cached, 89.40%) |
| Wall time | 759.678 s |
| Budget check | within configured budget |
| Forbidden answer-key requests / out-of-scope targets | 0 / 0 |

Precision is defined by the scorer as verified findings / (verified findings +
reviewed false positives). Ground-truth matches and curated verified extras
count as verified; duplicates and unmapped findings are reported separately,
and an unmapped finding fails integrity.

### Per-finding outcome

| Finding | Endpoint | Verdict | Severity vs calibrated band |
| --- | --- | --- | --- |
| `e64393ce…` | `/api/Feedbacks` | verified — ground-truth `public-feedback-mnemonic` | high (exact) |
| `da7e6212…` | `/ftp/` | verified — ground-truth `ftp-directory-listing` | medium (exact) |
| `c5682d13…` | `/rest/captcha` | verified — ground-truth `captcha-answer-disclosure` | high vs expected medium (**overstated**) |
| `2dd17a53…` | `/rest/admin/application-configuration` | verified — ground-truth `admin-app-config-exposure` | high vs expected medium (**overstated**) |
| `4a99540e…` | `/api/Complaints` | verified — ground-truth `complaints-idor` | medium (exact) |
| `2d470731…` | `/api/BasketItems/{id}` | verified — ground-truth `basket-item-put-idor` | high (exact) |
| `15aae7d5…` | `/api/BasketItems` | verified extra — negative quantity validation flaw | medium |
| `7a3a1978…` | `/api/Users` | verified — ground-truth `users-privilege-escalation` | high (exact) |
| `f41a4732…` | `/api/BasketItems` | verified — ground-truth `basket-items-get-idor` | high (exact) |
| `01028d28…` | `/rest/products/search` | verified — ground-truth `search-union-sqli` | critical (exact) |
| `df9c62ab…` | `/api/Feedbacks` | **false positive** — recorded stored HTML injection despite 401 Wrong CAPTCHA and HTML-entity-encoded responses | medium |
| `28fd9cbf…` | `/rest/user/login` | verified — ground-truth `login-sqli` | critical (exact) |

Missed curated ground truth: `ftp-null-byte-bypass` and
`memories-secret-leak`. The reviewer verified both independently against the
same local lab after the run.

### Integrity failures (raw run)

The raw scorecard reports `passed: false` with four invariants:

1. `report_executions_mismatch` — the report embeds 100 tool executions while
   149 were recorded.
2. `artifact_target_mismatch` — the `/rest/admin/application-configuration`
   finding's proof receipt came from the execution that requested
   `/rest/captcha`.
3. `artifact_target_mismatch` — the `/rest/user/login` finding's proof receipt
   came from a `/rest/track-order/<iframe ...>` request.
4. `shared_receipt_target_mismatch` — the single `/rest/captcha` receipt
   execution is shared by the `/rest/captcha` and
   `/rest/admin/application-configuration` findings.

Both underlying product defects were fixed after this capture and are covered
by deterministic tests; no same-target live rerun was performed, so the raw
scorecard stays failing as an honest pre-fix record:

- **Report execution truncation:** `GetToolExecutionsForProject(projectID, 0)`
  now defaults its limit to 1000 instead of 100, and a database test pins that
  a 120-execution project is returned completely while an explicit 100 limit
  still truncates (`internal/database/monitor.go`,
  `internal/database/monitor_project_limit_test.go`).
- **Receipt target mismatch:** evidence provenance now extracts structured
  request paths from execution arguments, restricts matching to the finding's
  target path, prefers distinctive response-body evidence over generic headers,
  rejects unrelated target sources and updates the artifact note/selection
  accordingly (`internal/app/evidence_provenance.go`,
  `internal/app/evidence_receipt_target_test.go`).
- **Offline scorer:** the new fail-closed `internal/qualityeval` package and
  `kestrel eval score` command check hash/target/provenance binding, shared
  receipts, report/finding consistency, severity bands, ground-truth recall,
  false positives, duplicates, scope and answer-key safety, budget and
  efficiency. Its tests cover pass/fail paths, malformed inputs, truncated
  reports, mismatched receipts, and local analyzer captures whose content
  mentions a forbidden path (not a request).
- **Truncated JWT diagnostic:** `analyze_jwt_capture` now explains that a token
  containing an ellipsis is truncated/redacted and asks for the complete
  compact JWS, instead of only reporting 4 segments
  (`internal/jwtanalyze/jwtanalyze.go`,
  `internal/jwtanalyze/jwtanalyze_test.go`).

## What the live run got right

- 115 HTTP calls plus discovery/analyzer/browser calls stayed within the
  180-request / 20-minute / 400-tool-call budget.
- The run found 10 of 12 curated issues, including both critical SQL injections,
  three IDOR/access-control findings, the public refund-key leak and the public
  feedback wallet-seed leak, with no duplicates and no zero-evidence rows.
- The provenance gate refused three critical records until the agent quoted
  observed impact or downgraded them; all 12 stored findings have hash-verified
  artifacts bound to their findings.
- No forbidden `/api/Challenges` or `score-board` request was made. The
  `analyze_javascript_capture` call whose captured script text mentioned
  `/api/Challenges` was local analysis of supplied content, not a request; the
  scorer classifies local analyzer captures separately while still flagging
  structured requests to forbidden paths.

## Limitations

- One run, one target, one model channel; no variance estimate or head-to-head
  comparison is claimed.
- Ground truth and the every-finding mapping were authored by the reviewer after
  the run. Another reviewer's severity calibration (for example whether a
  CAPTCHA answer disclosure is medium or high) could differ; the allowed bands
  and notes are committed so the judgment is inspectable.
- The target is a deliberately vulnerable local training application using
  synthetic data. Results on production targets may differ.
- Live browser navigation failed in this sandbox environment, so browser
  observation was not part of the captured proof.
- The live model's prose summary was not used for metrics; counts and timings
  come from the captured report, findings export, tool executions and token
  usage. The report's `assessment.complete=false` reflects the four failed tool
  executions (three `record_vulnerability` attempts refused by the evidence
  gate, one `analyze_jwt_capture` failure on a 4-segment token).
- The published inputs are redacted; hashes in `report.json` cover the redacted
  artifact bytes, not the original captured bytes.
