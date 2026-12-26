# Lineage, attribution and licensing

This page records where Kestrel's ideas come from, what is and is not copied, and
why the boundary sits where it does. It is written so a reader — including the
maintainer of another project — can check the claim rather than take it.

## Position

Kestrel is **AGPL-3.0**. It was designed against the public documentation of
other agentic security tools, including projects distributed under
**AGPL-3.0** and other licences.

No code, prompt text, configuration, documentation prose, logo or screenshot from
any other project is included here. What is shared is the set of *ideas*, which are
not copyrightable: a planner that splits work, findings bound to captured
evidence, approval gates, budgets, exports. Each of those is implemented in
Kestrel's own code against Kestrel's own data model, and each has tests and docs
of its own.

## Why the clean-room boundary still matters

Kestrel now uses the same licence family as many of the projects it studied, so
the §13 network-use obligation is aligned for hosted derivatives. That does not
make copying another project's source a shortcut: a file copied without its
copyright notice, licence header and recorded provenance would misrepresent the
origin of the work and could not be maintained safely. So the rule here is
simple:

- **Ideas and behaviour** — studied in public docs, reimplemented here.
- **Code, prompts, assets, prose** — not taken. If that ever changes for a
  specific file, that file will carry the upstream licence header, the upstream
  copyright, and a note in this page, and the project's licence will be revisited
  before the change lands.

If you believe something in this repository crosses that line, open an issue or
contact the maintainer; the claim will be checked and, if it holds, the material
removed or relicensed.

### What replication means here

Replication is clean-room and deliberate: the feature is specified from what the
other project says it does and from the behaviour visible in its public
documentation, then designed against Kestrel's own schema, tools and report
model, with its own tests. The upstream source tree is not opened while the
implementation is written, and no upstream identifier, comment, constant or
string is carried over. That is slower than copying, and it is the point: the
result is Kestrel's code under Kestrel's licence, and every claim in the table
below can be checked against a file in this repository.

The table is also the public record of that work. When a feature is added after
studying another project, it appears here with the file that implements it and
the date it landed, so a reader does not have to infer the boundary from a
commit message.

## What was studied, and what exists here

The concepts below are documented publicly by other agentic security projects
and appear in Kestrel as independent implementations. "Present" means the feature existed in Kestrel
before this page was written; "added" means it was built during the review that
produced this page or afterwards (the row says when); "different" means Kestrel
solves the same problem another way on purpose.

| Concept | Kestrel implementation | Status |
| --- | --- | --- |
| Findings bound to captured request/response, not chat logs | `internal/app/evidence_provenance.go` refuses evidence the agent never observed; `database.FindingEvidence` stores content-addressed artifacts with SHA-256; `report/evidence_test.go` | present |
| A finding keeps the exact bytes that proved it | `internal/app/evidence_receipt.go` binds the matching tool execution's output to the finding automatically (`machine_observed`, `source_execution_id`), so proof strength is `captured` and export re-hashes the receipt; output over the artifact cap falls back to the matching line with a note | added (2026-12) |
| Proof strength next to status | `database.FindingVerification` (non-LLM oracle verdicts), `report/proof.go` (reported / captured / verified, computed from hashes and verdict), SARIF `proof` property, Markdown proof line | added |
| Opt-in web search tool through a configured provider | `internal/websearch` + `app/web_search_tools.go`; Brave/Tavily, key never returned, provider host only egress exemption | added (2026-12) |
| Search across recorded worker/tool traces to reuse earlier observations | `app/trace_tools.go` `search_tool_traces` with conversation/project scoping and bounded snippets | added (2026-12) |
| Near-duplicate findings merged at record time instead of reported twice | `internal/findingmerge` + `database/vulnerability_merge.go` merge when target matches and distinctive evidence overlaps; off by default, demo posture on | added (2026-12) |
| Host-level coverage ledger with a declared denominator, tested/untested states and a coverage view | `report/surface_coverage.go` derives it from the scope document, recorded executions, assets and findings; `GET /assets/coverage`; the Markdown/JSON/PDF report and the console overview render the same ledger | added (2026-12) |
| Opt-in agent-reported endpoint/component x risk-area coverage with machine reconciliation | `internal/testcoverage` + `app/test_coverage_tools.go` (`record_test_coverage` / `list_test_coverage`, `test_coverage.enabled` default off); entries always `agent_reported`, reconciled in the canonical report against non-bookkeeping executions and findings while the host-level ledger stays separate | added (2026-12) |
| Bounded scope-enforced surface crawler and persisted exploration graph | `internal/discovery` (fail-closed `scope_json` parser, bounded GET-only crawler, DNS-pinned transport, HTML/robots/sitemap/OpenAPI/script extraction) + `app/discovery_tools.go` (`crawl_surface` / `list_surface_nodes` / `get_surface_graph`, `discovery.enabled` default off) + `database/discovery.go` per-project runs/nodes/edges; graph records machine-observed surface metadata, not tested or exploitable findings | added (2026-12) |
| Persistent per-task exploration graph with anchored lineage, atomic intent queue and optional claim lease | `internal/exploration` pure closed-vocabulary model (goal/intent/fact/finding/hint nodes, spawns/derived_from/yields/proves edges, bounded title/body/label/anchors, intent lifecycle validation) + `internal/database/exploration.go` transactional storage in `exploration_nodes`/`exploration_edges`/`exploration_anchors` scoped to project + conversation with project-owned anchor validation, per-project caps and optional `exploration.claim_lease_seconds` (default 0 off; hard cap 24h) atomically returning expired claims to pending on the next claim + `app/exploration_tools.go` opt-in tools (`exploration.enabled` default off, `project:write`/`read` RBAC, demo-mode refused); agent-stated coordination metadata, not proof, findings or coverage | added (2026-12) |
| Additive HITL interception policy, per-task turbo and target-scope gate | `internal/interception` pure rule compiler/evaluator (ordered allow/deny, deny precedence, bounded substring/RE2/argv-prefix conditions, closed dangerous-tool list, TTL normalization, static fail-closed scope extraction/check reusing discovery scope semantics) + `internal/handler/hitl_interception.go` integration only after existing HITL requires approval, terminal `hitl_interrupts` provenance (`rule:<name>`, `turbo`, `scope_gate`), `hitl_turbo_states`/`project_scope_gates` persistence, audited `/api/hitl/turbo` and `/api/projects/:id/scope-gate` controls reusing RBAC/resource access, config validation even while disabled, demo refusal | added (2026-12) |
| Authenticated bounded traffic ingest for observed exchanges | `internal/traffic/ingest.go` validate/normalize/redact/clip batches (1–100 exchanges, 2 MiB request cap, 256 KiB per-body cap, closed header/source/method validation, server-derived fields, default source `ingest`) + `handler/traffic.go` `POST /api/traffic/ingest` behind `traffic.ingest_enabled` (default off), `audit:write` permission, an audit row for each accepted batch, fail-closed while disabled and hosted-demo refusal; caller-supplied data, not independent observation | added (2026-12) |
| Passive HTTP technology fingerprinting from response metadata | `internal/techfingerprint` deterministic rule engine (headers, `Set-Cookie` names only, bounded body/URL markers; no network; spoofable hints) + `app/tech_fingerprint_tools.go` (`analyze_http_fingerprint`, `tech_fingerprint.enabled` default off) and opt-in crawl enrichment under `attributes.technologies` / crawl `technologies` summary with no extra requests; detects are not proof, not findings and not version-to-CVE claims | added (2026-12) |
| Passive JavaScript capture analysis, secret candidates and static DOM-XSS source-to-sink leads | `internal/jsanalyze` deterministic local-only text/regex scanner (no execution, no network, 1 MiB prefix cap; reported endpoints strip userinfo/query/fragment and exclude static assets; query parameter names only; source maps listed never fetched; secret candidates report pattern/confidence/location/length only — never matched values; DOM-XSS leads report canonical source/sink names, confidence, location and optional local variable only — never source excerpts, with bounded same-script simple-assignment tracking and 100-lead/200-variable caps) + `app/js_analysis_tools.go` (`analyze_javascript_capture`, `js_analysis.enabled` default off) and opt-in crawl summaries under `attributes.javascript_analysis` / `attributes.inline_javascript_analysis` / crawl `javascript_analysis` with no extra requests; leads are not proof, findings or coverage | added (2026-12) |
| Passive code diff review for risky added lines | `internal/codereview` deterministic local-only unified-diff parser and regex rule catalog over added lines (no execution, no repository access, no network, 1 MiB prefix cap; secrets-rule excerpts omitted, other excerpts bounded/control-stripped/credential-redacted; deterministic sorting and lead/file/line caps) + `app/code_review_tools.go` (`review_code_diff`, `code_review.enabled` default off); leads are not proof, findings or coverage | added (2026-12) |
| Passive source-tree scanning with bounded rules and same-file taint-lite | `internal/sast` deterministic local-only scanner (regular files only, no symlink following, credential/vendor/build directory exclusions, root-confined `ScanUnder`, closed rule catalog across 11 language families plus Dockerfile/YAML/Terraform/config, conservative same-file request-source-to-sink assignments, secret-rule excerpts omitted, other excerpts bounded/control-stripped/credential-redacted, file/byte/finding/line caps) + `app/sast_tools.go` (`scan_source`, `sast.enabled` default off, demo-mode refused) and `kestrel sast` CLI; leads are not proof, findings or coverage | added (2026-12) |
| Optional per-run container tool sandbox | `toolsandbox.ContainerPolicy` and `internal/toolsandbox/container.go` add a Docker/Podman CLI container backend behind `security.sandbox.backend: container` (off by default): `--pull=never`, `--network none`, `--read-only`, `--cap-drop ALL`, `--security-opt no-new-privileges:true`, `--memory`/`--cpus`/`--pids-limit`, bounded `/tmp` tmpfs, ephemeral `/work` bind mount, read-only outside workdir, scrubbed allowlisted container env and runtime CLI env, explicit `--entrypoint`, and `rm -f` + ephemeral dir cleanup; `required` fails closed when the runtime/daemon is absent or the local image is missing (start-up `image inspect` probe with scrubbed env) and refuses shell starts outside a managed `ProcessScope` at the choke point, `auto` degrades to the host-process backend and reports the actual level; doctor/config/schema updated with tests using a scriptable fake runtime and an opt-in real-runtime integration test | added (2026-12) |
| Owner-only atomic config persistence | `internal/atomicfile` + `handler/config_file.go` and `config/config.go` route config settings saves, tool-guard saves, external MCP auth updates, generated JWT/MCP secrets and `.backup` copies through atomic replacement with `0600` permissions, resolving symlink targets so the real file is updated rather than the link replaced | added (2026-12) |
| Propose-only auto-fix patching with disposable copy and allowlisted verification | `internal/autofix` strict unified-diff parser/applicator (relative paths only; absolute/traversal/backslash/drive/symlink/excluded/deletion/rename/binary/combined refusal; bounded files/hunks/lines/bytes; copy into disposable `toolsandbox` or private temp dir; never writes source root) + credential redaction and scrubbed-env process-group-bounded allowlisted test runner + `database/fix_proposals.go` (`fix_proposals` pending/approved/rejected records, pending-only decision) + `app/autofix_tools.go` (`propose_fix`, `autofix.enabled` default off, demo-mode refused) + `handler/autofix.go` (`/api/fix-proposals` review endpoints with audit and `fix_proposal:read`/`write` RBAC); proposal-only, never auto-applied, committed, pushed or merged; verification reports only commands actually run | added (2026-12) |
| Opt-in local loopback-only MITM interception proxy | `internal/mitm` (fail-closed allowlist/`scope_file` guard with strict domain matching, pinned validated DNS dialing, metadata always blocked, private/loopback denied unless `allow_private`; loopback-only bind verified; local ECDSA CA with 0600 key, rotation and bounded leaf cache; HTTP/1.1 + HTTP/2 interception, WebSocket tunnel, bounded redacted capture into `traffic.Store` source `"mitm"`) + `app`/`handler`/`config`/`doctor`/`demoguard`/`security` wiring (`/api/mitm/status`, `/api/mitm/ca.crt`, `mitm:read`/`write`, demo refusal, default-off, no MCP tool) | added (2026-12) |
| Passive JWT capture inspection for header/claim structure and lifetime/key-reference leads | `internal/jwtanalyze` deterministic local-only compact JWS decoder (base64url header/payload JSON only; no network, no signature verification, no cracking, no key-URL fetch; 16 KiB cap; raw token/signature never returned; sensitive-named claim values omitted; URL-like values strip userinfo/query/fragment; top-level duplicate-key detection; bounded deterministic leads) + `app/jwt_analysis_tools.go` (`analyze_jwt_capture`, `jwt_analysis.enabled` default off); leads are not proof, findings or coverage | added (2026-12) |
| Passive reflection context and encoding classification with optional baseline overlap | `internal/reflectionanalyze` deterministic local-only probe matcher and approximate HTML/script context tokenizer (raw plus common HTML-entity/URL/JavaScript/JSON encodings and bounded partial-token fallback; line/column/offset/snippet; script string/template/comment and event-handler/srcdoc/URL-scheme context hints; optional baseline form+context count comparison; no network, no execution; 1 MiB caps and 25-reflection bound) + `app/reflection_analysis_tools.go` (`analyze_reflection_capture`, `reflection_analysis.enabled` default off); leads are not proof of XSS, findings or coverage | added (2026-12) |
| Passive HTTP hardening header analysis for CSP, HSTS, cookie attributes and CORS contradictions | `internal/headeranalysis` deterministic local-only header analyzer (no network, no execution; 200 names / 256 values / 8 KiB per value; cookie names and attribute flags only, values never returned; fixed lead detail phrases; closed rule/category/confidence vocabulary; 50-cookie/100-lead caps; conservative multiple-CSP intersection) + `app/header_analysis_tools.go` (`analyze_http_headers`, `header_analysis.enabled` default off) and opt-in crawl summaries under `attributes.header_analysis` / crawl `header_analysis` with no extra requests; leads are not proof, findings or coverage | added (2026-12) |
| Lossless model-facing tool-output token optimization | `internal/multiagent/tool_output_optimizer_middleware.go` deterministic middleware on both classic and agentic Eino tail pipelines (opt-in `multi_agent.eino_middleware.token_optimize_enable`, default off): strips well-formed ANSI CSI/OSC escapes, compacts valid JSON object/array results, collapses earlier exact duplicates at/above configured threshold to a hash marker while retaining the latest occurrence; skips `tool_search`, preserves untrusted-output frames, idempotent for prompt cache stability, byte/count logs only; stored output/evidence untouched | added (2026-12) |
| Structured CWE/CVE/CVSS metadata on findings | `record_vulnerability` accepts optional `cwe`, `cve`, `cvss_vector`; `app/structured_fields.go` validates and normalizes identifiers, computes a CVSS v3.1 base score server-side, and `report/cvss.go` prefers the stored vector/score over severity defaults in the canonical document | added (2026-12) |
| A repeated read-only call is stopped instead of burning the budget | `internal/loopguard` fingerprints tool name, canonical arguments and response hash; the fourth identical read is answered locally, writes are never blocked; installed in the tool execution service for demo posture | added (2026-12) |
| Retest loop that can move a finding to fixed | `report/retest.go` re-runs a generated PoC and returns a closed outcome (`fixed`, `still_reproducible`, `cannot_confirm`); `retest` CLI; API and CLI verdicts persisted in `finding_retests` without overwriting original evidence | present |
| Retest history with operator conditions, fixed version and validated status automation | `database/finding_retest.go` stores each retest with outcome, target, conditions, fixed version, status before/after, actor and original-evidence SHA-256; `report/retest.go` plus `handler/vulnerability.go` apply only valid lifecycle transitions and return `status_note` otherwise; `GET /api/vulnerabilities/:id/retests` and the findings console show history | added (2026-12) |
| Bulk finding status update with per-ID results | `database/vulnerability_bulk.go` validates a closed status vocabulary and lifecycle transitions inside one transaction with access filtering, transition history and hash-chained audit rows; `POST /api/vulnerabilities/batch-status` bounds the request and reports skipped IDs with reasons; the findings console has row selection and a bulk action bar | added (2026-12) |
| Bounded decoding of compressed tool output before evidence matching | `app/evidence_provenance.go` probes gzip/zlib/raw-deflate streams in raw, base64 and `\xHH`-escaped tool output with input/output/variant caps, accepts text-like decoded bodies for provenance matching, and still refuses evidence not present in the observed output | added (2026-12) |
| Explicit proof gate for severity | `record_vulnerability` refuses unsupported evidence, requires demonstrated impact for `critical`, refuses an impact that quotes only rejected responses/redirects, refuses blocked-probe overclaims for `high`/`critical`, and caps TLS/header/CORS configuration classes at `medium` | added (increments 2026-12) |
| Scope + egress enforcement, fail closed | `internal/preflight`, scope files, DNS pinning, IMDS block | present |
| Approval gates for dangerous actions | HITL approval, `commandguard` argv rules, per-tool policy | present |
| Budgets and iteration caps | `internal/budget`, `max_iterations`, scan-mode tiers | present |
| Asset graph / exploration state | `internal/agentgraph`, `internal/database/asset.go` | present |
| Live browser with operator hand-off | `browser_*` tools, shared browser, console control | present |
| Operation-level OpenAPI/Swagger declared inventory tied to testing coverage, with declaration review and deterministic test planning | `internal/apispec` operation parser (OpenAPI 3.x / Swagger 2.0 local `$ref`, parameter merge, security semantics, deterministic bounded operation metadata), declaration review rules (`review.go`) and declaration-derived risk-area test planning (`plan.go`) + `app/api_testing_tools.go` (`ingest_api_spec` / `list_api_operations` / `record_api_operation_test` / `get_api_coverage` / `review_api_spec` / `plan_api_tests`, `api_testing.enabled` default off) + `database/api_inventory.go` per-project inventories with no raw specification persisted; exact canonical `METHOD /path` match to the agent-reported coverage ledger, untested declarations never counted as tested; review observations and plan items are local declaration metadata, not findings or proof | added (2026-12) |
| Multi-identity access comparison for broken-access-control leads | `internal/identitytest` (bounded read-only GET/HEAD comparison through fail-closed project scope + DNS-pinned transport, secret-free observations) + `app/identity_tools.go` (`compare_identity_access`, `identity_testing.enabled` default off) using `authsession` cookie sessions and `${VAR}`-expanded profile headers; descriptive observations, not a vulnerability verdict | added (2026-12) |
| Optional live-browser network capture and explicit traffic-log export | `internal/livebrowser/network.go` default-off bounded request metadata (`browser_network`, `GET /api/browser/:id/network`; redacted URLs, no headers/cookies/bodies, max 500 entries with dropped count, filters and cursor polling) + `network_export.go` explicit metadata-only copy into `database.TrafficStore` with source `browser` via `browser_export_network` / `POST /api/browser/:id/network/export` behind separate default-off `browser.network_capture_to_traffic`, `browser:control` + `audit:write`, pending/non-http(s) skipped counters, cursor and demo refusal; observations only, not testing or replay | added (2026-12) |
| Opt-in one-shot HTTP JSON inventory sync connectors | `internal/inventoryconnector` named connector config validation, optional env bearer token and bounded PEM CA, redirect-free/proxy-free HTTPS-by-default bounded GET with DNS-resolved IP SSRF/metadata dial guard, JSON content-type and size/timeout caps, secret-safe errors + `companysync` default source/parse integration, `handler`/`app` connector route, `cmd/server` `-company-connector` CLI, config/schema/docs; default off, double opt-in, one-shot manual pull only (no scheduler, sync-back or vendor CMDB integration) | added (2026-12) |
| Reusable engagement task categories, templates, typed relations and checksummed archives | `internal/tasktemplate` closed nine-category vocabulary and nine original embedded templates (recommending existing tool recipes, wordlists, playbooks and scan modes, pinned to the real registries), strict fail-closed operator directory loading, deterministic checksummed ZIP export/inspect/import with atomic writes + `app/tasktemplate_tools.go` opt-in read-only `list_task_templates` / `get_task_template` (`task_templates.enabled` default off, `workflow:read`) + `kestrel task-template` offline CLI; inert guidance only, no upstream template content, scanner suite or external vulnerability database | added (2026-12) |
| Traffic replay | `replay` command over recorded tool executions | present |
| Prompt-injection handling | Tool output treated as data; provenance gate checks claims against output; `internal/eval/safety.go` cases | different (no injected banner in every tool result) |
| Reports and exports | Markdown, PDF, SARIF 2.1.0, JSON, CEF, STIX, bundle | present |
| Multi-model rotation for workers (per-worker model channels) | `multi_agent.worker_model_rotation_channels` assigns configured `ai.channels` IDs round-robin, in effective worker order, to delegated workers without an explicit channel; a worker's explicit `channel` takes precedence and does not advance the rotation cursor. Every configured channel reference resolves once before models or tools are built and an unknown ID fails the run closed. Default empty (off). Applies to delegated workers in `deep`/`supervisor`; `plan_execute` has no worker pool and stays on the primary model. This is deterministic selection, not automatic failover — `strict_llm` keeps failover disabled and a configured channel is not silently replaced | added (2026-12) |

The live benchmark in `benchmarks/ginandjuice/` exists because a claim of quality
needs a number: it scores Kestrel against a target's published vulnerability
table and records what was found, what was missed and what was wrong. See
`docs/live-evaluation.md`.

## Disclaimers

- Kestrel is not affiliated with, endorsed by, or sponsored by any other product
  or project named in this repository.
- Product names are used for factual attribution or comparison only.
- Kestrel is for authorized security testing. Permission comes from the target's
  owner, not from the tool.
- Nothing here is legal advice. If you intend to reuse AGPL-3.0 code, talk to a
  lawyer about the consequences for your distribution and hosting model.
