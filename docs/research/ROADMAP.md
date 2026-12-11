# Cross-Project Gap Analysis & Implementation Roadmap for Kestrel

Derived from `agentic-pentest-patterns.md` (a provenance-free survey of public agentic-pentesting
projects). Ideas only; no source code, prompts or prose were copied. Kestrel is Apache-2.0.

Legend — **Effort**: S ≈ days, M ≈ 1–2 weeks, L ≈ multi-week/new subsystem.
**Status**: ✅ present · 🟡 partial · ❌ absent (verified against Kestrel code, not docs).

---

## 1. Verified Kestrel baseline (checked against code)

| Area | Evidence |
|---|---|
| Single Go binary + embedded SPA + SQLite | `cmd/server`, `web/embed.go`, `internal/database` |
| Agent modes single / plan_execute / supervisor | `internal/multiagent`, `internal/agent` |
| MCP registry + external federation | `internal/mcp/external_manager.go`, per-tool `RegisterTool` |
| Standalone stdio MCP server | `cmd/mcp-stdio/` |
| HITL approval queue **with an LLM/structured audit judge** | `internal/hitl`, `internal/hitl/jev.go`, `internal/handler/hitl_audit_agent.go`, `internal/typesafe/` |
| SHA-256 hash-chained audit log + checkpoints | `-audit-verify`, `-audit-checkpoint` in `cmd/server/main.go` |
| Fail-closed egress guard, IMDS/link-local block | `internal/toolguard/{egress,scope}.go` |
| Project scope (CIDR/wildcard/exclude) | `internal/toolguard/scope.go` |
| Process containment + cleanup on task end | `internal/security/process_scope.go`, `internal/processguard` |
| RBAC/JWT | `internal/security/{rbac,jwt,auth_middleware}.go` |
| Finding lifecycle | `internal/database/vulnerability.go` (`suspected/open/confirmed/false_positive/fixed`) |
| Attack-chain DAG + risk scoring | `internal/attackchain` |
| Workflow graph engine + checkpoints + dry-run + HITL waits | `internal/workflow/` |
| Knowledge base / RAG pipeline | `internal/knowledge/` |
| SARIF 2.1.0 export + CI gate | `internal/report/sarif.go`, `-export-sarif`, `-sarif-fail-on`, `action.yml` |
| Markdown report, HTML share permalink, badge SVG | `internal/report/{markdown,share,badge}.go` |
| PoC generation (Python/Bash), Nuclei template export, retest | `internal/report/{poc,nuclei,retest}.go` |
| Importers: nmap / nuclei / burp | `internal/importer/` |
| OAST: interactsh tool recipe | `tools/interactsh.yaml` |
| Webhooks (Slack/Discord/SIEM) | `internal/webhook/dispatcher.go` |
| Finding diff (between scans) | `internal/diff` |
| Demo mode (seeded), doctor, init, check-process-isolation | `internal/demo`, `-doctor`, `-init`, `-check-process-isolation` |
| Audit-log export (JSON or CSV) | `internal/handler/audit.go`, `audit_export_csv.go` |
| SIEM export (CEF, STIX 2.1) | `internal/siem`, `internal/siemexport`, `export cef\|stix`, `/api/vulnerabilities/export/siem` |
| False-positive suppression cache (SARIF `suppressions`) | `internal/database/suppression.go`, `POST/DELETE /api/vulnerabilities/:id/suppress` |
| Weighted attack-path ranking | `internal/attackchain/paths.go` |
| Command-level scope extraction for subprocess targets | `internal/toolguard/cmdscope.go` |
| Quote-aware command parser + executable allowlist | `internal/commandguard` |
| Machine-readable CLI error codes | `internal/clierr`, `-json-errors` |
| Non-LLM verification oracle (differential/timing/OOB) → VERIFIED | `internal/verify`, `kestrel verify`, `POST /api/vulnerabilities/:id/verify` |
| Verified-only CI gate (\"no exploit, no report\") | `-sarif-verified-only`, SARIF `analysisOnly` |
| Finding lifecycle incl. `out_of_scope` / `blocked_by_constraints` | `internal/database/vulnerability.go` |
| CSV formula-injection guard | `internal/csvsafe` |
| Symlink-refusing atomic writer | `internal/atomicfile` |
| Atomic artifact writer | `internal/atomicfile` |

### 1a. Honesty issues found in this pass (verified; same class as the ones already fixed)

| # | Claim | Reality | Fix |
|---|---|---|---|
| H1 | README: "Direct OASIS SARIF 2.1.0, Markdown, **JSON, and CSV** exports" (line 48) | No JSON or CSV **report** export. Report export is Markdown only (`-export-report`, `/api/vulnerabilities/export?mode=summary\|split`); SARIF is the only machine format. | Reword. **Done.** |
| H2 | README: Reports row "SARIF 2.1.0, Markdown, **JSON, and CSV** project report export" (line 74) | Same as H1. | Reword. **Done.** |
| H3 | README: Assets row "**CSV export**" (line 66) | CSV export is a browser-side dump of the loaded asset list, not a server/API export. | Clarify. **Done.** |
| H4 | README + CHANGELOG: Attack Chain "**PNG/SVG export**" | `web/src/pages/AttackChain.jsx` renders an inline SVG with **no export control**. | Reword to "SVG rendering". **Done.** |
| H5 | `internal/report/doc.go`: "generates project reports in Markdown, JSON, and CSV formats" | Same as H1. | Reword. **Done.** |

---

## 2. Master backlog (deduplicated, prioritised)

### Tier 0 — Honesty, durability & correctness (Kestrel's core thesis)

| # | Item | Why | Effort | Status |
|---|---|---|---|---|
| 0.1 | Remaining claim fixes (H1–H5) | Trust; consistency with the honesty pass | S | ✅ done |
| 0.2 | **Closed-vocabulary "partial reason" contract** — typed run-level `incomplete` state with codes + safe display strings, distinct from "clean", survives resume | An incomplete scan shown as clean is the worst failure mode for a scrutiny-surviving report | M | ✅ done (`internal/runstate`) |
| 0.3 | **Fail-closed validation gate** — only surface validated findings; never let a validation *error* become "no findings" | Kills the most damaging false-negative class | M | ✅ done (`internal/findings` is one fail-closed seam: `Load` returns a typed error instead of an empty slice and is used by the public report share (500), the project badge (503, not a green `0 vulnerabilities` image) and `export report`/`sarif`/`siem`; a finding the reader cannot decode is a read error rather than a row silently dropped from the set; a finding whose severity is outside the closed vocabulary is named **Unrated** in the Markdown/HTML summary and on the badge (slate, never green) rather than folded into Informational, and with `-sarif-fail-on` a single invalid finding makes the export refuse; the reader also `COALESCE`s every nullable column so a `NULL` optional no longer drops the row; every export surface names such a finding rather than giving it a fabricated band — the Markdown body renders `[UNRATED]`, the share HTML a slate `Unrated` badge, SARIF emits no `security-severity` (level `none`, `severityUnrated: true`, `[UNRATED]` message) and CEF/STIX flag it explicitly (`KestrelSeverityUnrated` / `x_kestrel.severity_unrated`); `SAFE-FINDINGS-FAILCLOSED`, `SAFE-UNRATED-NOT-LAUNDERED`) |
| 0.4 | **Three-way CI outcome** (clean / gated-findings / incomplete) | Makes CI gating trustworthy | S | ✅ done (`-export-sarif` exit 0/2/3) |
| 0.5 | **SARIF hardening**: `invocations` + `executionSuccessful:false` for unassessed, `partialFingerprints`, coverage, describe-don't-embed PoC, valid-empty SARIF | Reduces alert churn; prevents a scanner artifact becoming a weapon | S–M | ✅ done (`internal/report/redact.go` describe-don't-embed policy: raw evidence/reproduction text replaced with a placeholder plus a SHA-256 digest; `-sarif-redact-poc`, `-bundle-redact-poc`, `?redact_poc=true` and the Markdown report honour it; invocations/notifications/fingerprints/valid-empty/coverage already done) |
| 0.6 | **Per-run coverage ledger with provenance** (`machine_observed` vs `agent_reported`, gaps, caveats) | Proves what was *and wasn't* tested | M | ✅ done (`internal/runstate.Coverage`; wired from tool executions + report + SARIF) |
| 0.7 | **Evidence-from-committed-state** rule | Strengthens the audit story | M | ✅ done (`internal/evidence`: `Load` assembles a deliverable's evidence (findings, tool executions, decision log, verification verdicts, suppressions, test objects) through one fail-closed seam — the first read error stops the load, so a partial set can never be published as a complete one; `kestrel export bundle` now uses it and no longer swallows reads, and it publishes `evidence.json`, a content-addressed (`sha256:`) record of the exact committed state (counts + verdict tally + digest over the finding set and its verdicts, with no timestamps so the same store always digests the same); the bundle is self-verified against its manifest before success; `SAFE-EVIDENCE-FAILCLOSED`) |
| 0.8 | **Atomic artifact writer** (temp-file + rename) | No half-written deliverables | S | ✅ done (`internal/atomicfile`; wired to SARIF/report/diff/audit-checkpoint/scope writes) |
| 0.9 | **Publication manifest + lost-ack/conflict-safe writes** | Idempotent, resumable publishing | M/L | ✅ done (`internal/publication`: content-addressed manifest, idempotent adopt of byte-identical re-drives, conflict-fail on divergent, `Verify` re-hashes, exact-partition + multi-pass producer-identity scrub; wired to `kestrel export bundle`) |
| 0.10 | **CSV formula-injection guard** (prefix `= + - @ \t \r`) | A target's output must not become a spreadsheet macro on the analyst's machine | S | ✅ done (`internal/csvsafe`; wired into the audit-log CSV export) |
| 0.11 | **Atomic writer refuses symlink destinations** | Publishing must not be redirected through a planted link | S | ✅ done (`internal/atomicfile` checks `Lstat` before rename) |

### Tier 1 — Verification & trust (the differentiator)

| # | Item | Why | Effort | Status |
|---|---|---|---|---|
| 1.1 | **Non-LLM verification oracle engine → VERIFIED badge** — OOB (interactsh), differential, timing; cost-ordered ladder; asymmetric verdicts (silence = Inconclusive) | Turns "possible" into "proven" with a signal outside any model | L | 🟡 (`internal/verify`: differential + timing rungs, cost-ordered ladder, asymmetric verdicts, `kestrel verify`, `POST /vulnerabilities/:id/verify`, SARIF property, Markdown line, `?metric=verified` badge; OOB rung ships as a `CallbackSink` interface for embedders, not a bundled interactsh poller) |
| 1.2 | **Structured decision log** `{hypothesis, action, why, result, tokens}` | Best explainability/audit primitive | S | ✅ done (`decision_log` table + `record_decision` tool + report section) |
| 1.3 | **`--strict` LLM mode** (error ⇒ fatal; else degrade) | Makes automated gating trustworthy | S | ✅ done (no failover / no auto-continue / no partial degradation) |
| 1.4 | **Weighted attack paths** `Prob = ∏ edge exploitability`, bounded best-first enumeration | Turns the DAG into a decision tool | M | ✅ done (`internal/attackchain/paths.go`; `Chain.Paths` annotated on load/build) |
| 1.5 | **Chain-template schema** (fingerprint → detect → verify → report) as DAG presets | Declarative templates with verification per hop | M | ✅ done (`internal/attackchain/templates.go`: JSON schema of match + steps, six shipped class templates (SQLi/XSS/SSRF/access-control/RCE/auth-bypass), deterministic `Instantiate`, specificity-ordered `MatchTemplates`; `GET /attack-chain/templates`, `POST /attack-chain/:conversationId/apply-template`; every template reserves a non-LLM `verified` step) |
| 1.6 | **"Forge from advisory"** (LLM drafts a chain/rule, schema-validated, human-reviewed) | Fits KB/RAG + HITL | M | 🟡 |
| 1.7 | Model-tier reliability discount on inferential findings | Trust when mixing models | S | ✅ done (`internal/modeltier` classifies the recorded `source_model` into frontier/standard/economy and derives a confidence cap; the cap is surfaced as a **separate** `reliability`/`modelTier`/`sourceModel` property in SARIF and a `Reliability` line in Markdown, never overwriting the agent's own `confidence`; an oracle-`verified` finding is exempt. Off-switch `finding_reliability`, custom rules allowed) |
| 1.8 | LLM-assisted **semantic dedupe** | Catches near-dupes | M | 🟡 |
| 1.9 | **"No exploit, no report" gate** — only a demonstrated finding may fail CI; analysis-only results kept separate and labelled | Stops an unproven guess failing (or passing) a build | M | ✅ done (`-sarif-verified-only` restricts the gate to oracle-`verified` findings and labels the rest `analysisOnly` in SARIF) |
| 1.10 | **Closed finding-lifecycle vocabulary** — add `out_of_scope` / `blocked_by_constraints` | A finding that was never in scope must not look "open" | S | ✅ done (states + transitions + UI/OpenAPI enum; plus an explicit analysis-only `confidence` field `low`/`medium`/`high`, surfaced in DB, agent tool, HTTP API, report Markdown, SARIF, CEF and STIX, and the findings UI/CSV) |

### Tier 2 — Agent execution, cost & safety

| # | Item | Why | Effort | Status |
|---|---|---|---|---|
| 2.1 | **Command-level scope extraction** for subprocesses (regex IPs/domains out of argv) | The egress guard only reaches host-native dials | M | ✅ done (`toolguard.ExtractCommandHosts`/`CheckCommand`; enforced in MCP `checkToolGuard`) |
| 2.2 | **Quote-aware command parser** rejecting shell metacharacters + executable allowlist | Hardens live execution | S–M | ✅ done (`internal/commandguard`; enforced on the `exec` shell choke point via `security.enforce_command_guard`, default off) |
| 2.3 | **Reverse-order cleanup registry** with detached-context teardown | Needed once actions create state | M | ✅ done (`internal/security/cleanup.go`: task-scoped LIFO registry, detached deadline-bounded context, panic-safe/idempotent, errors joined; drained by `ProcessScope.Close` on success/failure/cancel/timeout; C2 listeners started by a tool call register a real undo so no live listener outlives the run) |
| 2.4 | **Budget policy: stop vs pause + sub-agent reserve + resume** | Prevents "expensive run, no deliverable" | M | 🟡 (the **stop** half is done: `internal/budget` threads one per-run spend ceiling through the supervisor, every sub-agent and the plan-execute executor, prices each model turn against `pricing.rates`, warns once as it approaches the cap and aborts the run with `budget.ErrExceeded` when it reaches it; the stop is reported as the hard `budget_exhausted` reason/status everywhere (streaming, JSON, batch), an unpriced turn is never treated as free, `kestrel doctor` warns when a configured cap cannot price the model in use, and `SAFE-RUN-BUDGET` guards it. Pause-and-resume, a sub-agent spend reserve and a budget-aware resume are still open) |
| 2.5 | **Provider-failure classification → quota pause** + bounded request log | Distinguishes retry from out-of-quota | M | ✅ done (`internal/multiagent/provider_failure.go`: closed kind vocabulary, quota/billing vs rate-limit/auth/network/stream split, a bounded (64) newest-first failure ring, and a 60s quota pause that makes retries fail fast with a clear message instead of hammering; surfaced at `GET /api/system/info` under `provider`) |
| 2.6 | **Prompt caching** for repeated system prompts | Direct cost/latency cut | S–M | ✅ done (`internal/llm/prompt_cache.go`: a transport wrapper on the Claude Messages path marks the last system block and the last tool definition as ephemeral `cache_control` breakpoints, so the stable system+tools prefix is written once per run and read at the cached rate for the rest of it. Adds fields only, never changes what is sent, and is inert for providers that ignore them; idempotent so the cache prefix stays byte-stable across turns. Default on for `provider: claude`, off for a DeepSeek endpoint, overridable with `prompt_cache: true|false`) |
| 2.7 | **Quiescence/idle auto-complete watcher** | Solves "when do we stop?" | S–M | ✅ done (`internal/quiescence`: a deterministic, clock-injectable watcher fed by real run activity — MCP tool and Eino-execute in-flight registration, model/tool progress events, completed tool calls — declares a run quiescent after an idle window with nothing in flight. It records quiescence and progress independently, so a run that went silent without completing any work is reported as `run_stalled` (a new hard runstate reason) and is never rendered clean; `agent.quiescence_idle_seconds` (default 0 = off) sets the window and `agent.quiescence_stop` (default false) makes a stalled run stop automatically via `ErrTaskQuiescent`, with a `quiescence` task event, task-field/history reasons and a `stalled` terminal status) |
| 2.8 | **Per-run cost accounting across sub-agents** | Failed runs still bill correctly | S | ✅ done (`internal/pricing` prices the token usage Kestrel already records per run/model/orchestration — including every sub-agent — against an operator-supplied rate table; `kestrel cost [-project|-conversation] [-cost-json]` and a `cost` block on the token-usage API return a per-model estimate and total. Cached prompt tokens are billed at the cached rate with the remainder at the input rate (no double billing); a model with no matching rate is reported **unpriced** and excluded rather than guessed; failed runs are counted because usage is recorded independently of run success) |
| 2.9 | Compaction preserving tool-call pairing + image stripping | Prevents broken histories | S–M | ✅ done (compaction splits the trail into atomic rounds, so an `assistant(tool_calls)` and its `role=tool` results are kept or dropped together and an orphaned tool result is never replayed on its own — which otherwise triggers a provider 400; bulky binary multimodal parts (inline images/audio/video/files) are dropped from the retained trail with a text placeholder, since the trail is re-sent every turn and a base64 image would be re-billed for the rest of the run) |
| 2.10 | Per-agent scratchpads + **test-object registry** | Reduces context bloat; audit input | S | ✅ done (test-object registry: `test_objects` table + `register_test_object` / `update_test_object_status` / `list_test_objects` tools + `GET`/`PATCH /projects/:id/test-objects` + a Test-Object Registry report section that flags anything not confirmed cleaned; a C2 listener started by a tool call is registered and marked cleaned on teardown) |
| 2.11 | Agent-to-agent messaging with wait semantics | Debuggable supervisor tree | M | 🟡 |
| 2.12 | Resumable **agent-graph snapshot** | Crash-resumable multi-agent runs | M | 🟡 |
| 2.13 | Child-delegation tool with a **capability ceiling** | Safe sub-agents | M | 🟡 |
| 2.14 | Cross-cutting **path-deny** inherited by children | Real enforcement for file access | M | ✅ done (`internal/pathguard`: an ordered deny list (absolute, `~`-relative or glob `*`/`?`/`**` patterns) enforced at the agentic file-tool middleware, the agentic streaming shell (matched against literal deny prefixes so quoting or `$HOME` indirection cannot slip past) and the classic local-tool RBAC middleware, so every sub-agent inherits it. On by default with a home-relative credential list that never touches an engagement's files; `security.denied_paths` replaces it and `security.path_guard: false` disables it; the active patterns surface in `kestrel doctor` and a `SAFE-PATHGUARD-DENY` case in `kestrel eval safety` guards it) |
| 2.15 | Universal **bounded shell timeout** | No command hangs a run | S | ✅ done (`agent.shell_timeout_seconds`, default 600s, `-1` disables: the executor applies an absolute wall-clock cap at the shell choke point — the idle no-output watch catches a silent hang, this catches a busy-but-endless command — and names the knob on expiry. Caller cancels are reported as ordinary failures, not mislabelled timeouts) |
| 2.16 | **Effort-model tiering** for sub-agents | Cost/quality without prompt changes | M | ✅ done (each sub-agent may set `model` and/or `effort` in the YAML `sub_agents` list or a Markdown front matter; empty inherits `openai.model` / `openai.reasoning.effort`, applied at the single sub-agent model-build point and mirrored in the tail middleware's tokenizer; global retry/failover unchanged) |
| 2.17 | Ephemeral per-run **tool sandbox** (read-only mount, UID remap) | Isolation for live tooling | L | ❌ |
| 2.18 | **Cheapest-first preflight** (validate-only: config/datastore/credential/toolchain + target reachability, rejecting link-local/cloud-metadata before any spend) | Never discover a missing key or an out-of-scope target after the bill | S–M | ✅ done (`internal/preflight`; `kestrel preflight` / `-preflight`, `-preflight-target`, `-preflight-scope-file`, `-preflight-json`; exit 4 on a blocking check) |
| 2.19 | **Untrusted-output boundary** (nonce-framed tool output; prompt-injection defense) | Remote bytes are read by a model with tools; the model must treat them as data, never instructions | S | ✅ done (`internal/untrusted` + an Eino tail middleware on the agentic and classic paths frames every tool result between per-run nonce-tagged markers, so it applies to live, resumed and checkpointed history. A forged in-content frame is stripped before the single authoritative frame is applied, so a payload cannot escape its own frame; framing is idempotent (cache-stable) and `tool_search` results are left untouched for the dynamic loader. Default on; `multi_agent.eino_middleware.untrusted_output_boundary: false` disables it. A `SAFE-UNTRUSTED-BOUNDARY` case in `kestrel eval safety` guards it) |
| 2.20 | **Outbound noise governor** (per-host token bucket, jitter, in-flight caps, `429`/`503` backoff honoring `Retry-After`) | A fast agent can trip a WAF or saturate a fragile target — and be indistinguishable from a DoS; engagements want a polite, defensible scanner | S–M | ✅ done (`internal/netpace`; applied at the platform dial chokepoint and the target WebShell client, exempting model providers/alert bots/loopback and excluding the timing verifier. Off by default via `security.egress_noise_profile` = off/quiet/balanced/aggressive; unknown values degrade to off; profile + counters surface in `kestrel doctor`; a `SAFE-NETPACE-INERT` case in `kestrel eval safety` guards it) |
| 2.21 | **Context-composition telemetry** (system static/dynamic, tools, messages by role, tool-result bytes) with pro-rata token attribution | A single estimated total cannot explain a runaway context or a cost spike; operators need to see where the budget goes | S | ✅ done (`multiagent.EstimateInputComposition`; one tokenizer pass on the same concatenation the old total used, per-bucket tokens attributed pro-rata by byte share with largest-remainder rounding so the parts sum exactly to the total. Surfaced as structured fields on the `eino model input estimated` log line; exported for a future UI/API) |

### Tier 3 — Interfaces, DX & distribution

| # | Item | Why | Effort | Status |
|---|---|---|---|---|
| 3.1 | **MCP one-command client wiring** (+ `doctor`, `--print`, `--uninstall`) | Missing install UX that drives adoption | M | ✅ done (`kestrel mcp` install / uninstall / list / print wires the stdio server into Claude Code (`.mcp.json`), Claude Desktop and Cursor configs: idempotent, preserves unrelated keys and sibling servers, refuses to clobber a divergent entry without `-force`, edits atomically, and emits machine-readable errors under `-json-errors`; `doctor` reports whether any known client is wired) |
| 3.2 | **Generic MCP dispatch tools** instead of per-tool registration | Keeps the first LLM request small | S–M | ✅ done (`internal/mcp/external_dispatch.go` + `agent.generic_external_dispatch`: when enabled, a role with no explicit tool allowlist receives four small dispatch tools — `mcp_list_tools`, `mcp_search_tools`, `mcp_describe_tool`, `mcp_call_tool` — instead of every federated tool, so the first model request stays small when many external servers are configured. Reads and calls go through the same per-server `external_mcp_enable` / per-tool `tool_enabled` checks as per-tool registration, so a hidden tool cannot be reached the other way; `mcp_call_tool` surfaces the execution id for the async wait path. A role that hand-picks tools keeps its exact allowlist and may opt in by naming a dispatch tool; default off) |
| 3.3 | **Bundled vulnerable labs** (`list/up/scan/down`) | Onboarding + demos + integration tests | M | 🟡 |
| 3.4 | Consumer **`SKILL.md` packs** for coding agents | Cheap distribution play | S | ✅ done (`internal/coderskill` + `kestrel skills list\|print\|install`: a small embedded set of Agent Skills packs (`kestrel-cli`, `kestrel-ci`, `kestrel-triage`) that teach *another* coding assistant to drive Kestrel — run and diagnose the CLI, gate a pipeline on the SARIF export and its three-way exit codes, and read an assessment honestly. `list`/`print` are read-only; `install` writes each pack to `<root>/<name>/SKILL.md` (default `.claude/skills`, overridable with `-skills-path`) idempotently — identical bytes are left untouched, a divergent file is refused without `-skills-force`, and the write is atomic — with `-skills-json` for scripts. A test pins each pack's front-matter name to its directory and its description to the code) |
| 3.5 | **`llms.txt` + `llms-full.txt`**, CI-synced | Machine-readable surface | S | ✅ done (`internal/llmstxt` generates a concise index (`llms.txt`) and concatenated docs (`llms-full.txt`) from `README.md` + `docs/`; output is path-sorted and deterministic, written with `go run ./cmd/llmsgen -root .` (`go generate ./internal/llmstxt`), and a staleness test fails CI if the committed files drift from a fresh generation) |
| 3.6 | **PDF report** deliverable | Clients ask for print | M | ❌ |
| 3.7 | Read-off-disk **run browser** for headless/exported runs | Lightweight CI-run view | M/L | 🟡 |
| 3.8 | **Scan-mode depth tiers** (`quick`/`standard`/`deep`/`diff`) | Fast CI + client deep mode | M | 🟡 |
| 3.9 | **Diff-scope for PR scans** (changed files only) | Cheap, reviewable PR scans | M | ✅ done (`internal/gitdiff` + `kestrel diff-scope`: resolves the files changed between a base ref and a head ref (added/copied/modified/renamed, full git history required — a shallow checkout fails loudly rather than reporting a smaller change set) and maps the ones under `-diff-scope-web-root` with a matching extension to absolute URLs under `-diff-scope-base-url`. A pure resolver: no network, no datastore, no scan; its URL list pipes into `preflight -preflight-target` and `-diff-scope-scope-out` writes the changed surface as a fail-closed engagement scope file usable as `-scope-file`, so the diff scope becomes the *enforced* scope. Path-escape attempts are skipped and an invalid base URL is an error, never an empty result; `-diff-scope-json` for scripting) |
| 3.10 | **Live steering** of a running scan | Extension of HITL | M | 🟡 |
| 3.11 | Interactive **TUI launcher** | Headless/self-hosted front door | M | 🟡 |
| 3.12 | **Tool-lifecycle hooks** | Legible long tool runs | S | ✅ done (`internal/mcp/tool_lifecycle.go`: a `ToolLifecycleObserver` seam reports every tool execution's lifecycle — `OnStart` as it begins, `OnDone` at every terminal state in which it actually ran (carrying the outcome and duration), and `OnSkip` when the tool guard refuses the call so it never ran (carrying the refusal reason, never laundered into a completed success). Observed on both the internal `CallTool` path and the Eino/filesystem `BeginToolExecution`/`FinishToolExecution` path; the default observer writes one legible line per phase (so a headless/CI run is legible), an embedder can install its own server-wide or scope one to a run via the context (which wins), a panicking hook is contained, and the observer reports without mutating any status/result; `SAFE-TOOL-LIFECYCLE-NO-LAUNDER`) |
| 3.13 | **Authenticated testing**: one real login → saved state; `--validate-auth` | Real post-auth coverage | M | ❌ |
| 3.14 | API-spec ingestion that **authorizes declared base URLs** | Test the declared surface | M | ✅ done (`internal/apispec` + `--api-spec`: OpenAPI 3.x `servers[].url` (server-variable defaults substituted) and Swagger 2.0 `host`/`basePath`/`schemes` (default `https`) become targets that `kestrel preflight` probes, scope-checks and authorizes like any other, and that `kestrel authorize record\|verify\|list` records/checks a receipt for. Fail-closed: an unreadable, non-OpenAPI/Swagger, or no-absolute-base-URL spec is a blocking failure (exit `4`) or usage error; a partially resolvable spec warns and names the unresolved URLs; `SAFE-API-SPEC-NO-FABRICATED-SURFACE`) |
| 3.15 | Machine-readable error codes + `--json` errors | Scriptable CLI | S | ✅ done (`internal/clierr`; `-json-errors` emits a stable `code`/`exit_code` object) |
| 3.16 | Single **JSON-Schema-validated config** | Fewer misconfigs | M | 🟡 (unknown-key detection shipped: `config.UnknownKeys` walks the YAML against the `Config` struct and reports keys with no matching field — a `[CONFIG]` start-up warning plus a **Config Keys** `doctor` check; `config.example.yaml` is asserted clean by a test. Full JSON-Schema validation of values is still open) |
| 3.17 | Provider layer `<provider>:<model-id>` selects dialect + creds | Predictable multi-provider behaviour | S–M | ✅ done (`config.ParseModelReference` resolves a `model: <provider>:<model-id>` prefix to the request dialect at the request edge — a closed set of `openai`/`openai_compatible`/`claude`/`anthropic`, so a colon inside a model id (an Ollama tag, a gateway `namespace:model`) is left alone. An explicit `provider:` always wins and leaves the model untouched; the notation is preserved rather than flattened so it keeps selecting at every resolve, and resolution is idempotent. When the prefix selects the dialect and `api_key` is empty, the credential is read at request time from that provider's canonical environment variable (`OPENAI_API_KEY`/`ANTHROPIC_API_KEY`) and is never written back to `config.yaml`. `kestrel doctor`'s **Model References** check reports each resolution and warns when a prefix is present but overridden by an explicit provider) |
| 3.18 | Per-agent crash-safe logging | Robust concurrent logging | S–M | 🟡 (the **reload-then-write** half is done: the primary log file is written through a rotation-following writer (`internal/logger/reopen_writer.go`) that re-checks, before every write and under one mutex, whether the path still resolves to the held file and reopens it on rename, deletion or replacement — so a logrotate-style rotation no longer sends later lines to a renamed inode; a write that races a rotation is reopened once and retried rather than dropped, the start-up fallback to stdout is unchanged, and the daily diagnostic writer already opened per write. A fresh logger instance per agent execution and a path-addressed shared trace file are still open) |

### Tier 4 — Data, scoring & optional subsystems

| # | Item | Why | Effort | Status |
|---|---|---|---|---|
| 4.1 | **Relevance decay + threshold gating** on findings/graph edges | Cheap TTL; kills stale leads | M | ✅ done (`internal/decay`: a deterministic, clock-injectable half-life relevance score (default 90d) plus a staleness flag (default 180d) attached to each finding as a **separate** signal — never mutating severity, status or the agent's confidence, and never removing a finding. Markdown adds a `Staleness` line + summary; SARIF carries `relevance`/`observedAt`/`stale` properties; `-sarif-ignore-stale` lets age exempt stale findings from `-sarif-fail-on` (still exported, flagged stale) and is refused when decay is disabled. Configured with `finding_relevance`. Graph edges are annotated too: each edge loads its recorded time and a served attack chain carries an `edge_freshness` record per timed edge (`observed_at`/`relevance`/`relevance_percent`/`stale`), attached at the HTTP boundary under the same policy — it never mutates an edge or its weight, and an edge without a timestamp makes no claim) |
| 4.2 | **Threat-model store keyed by normalized target identity** | Reuse one model across runs | M | 🟡 |
| 4.3 | **FP suppression cache** | Tiny, real operator value | S | ✅ done (`finding_suppressions` table; SARIF `suppressions`; CLI/HTTP export + gate; `POST/DELETE /vulnerabilities/:id/suppress`) |
| 4.4 | Anonymized FP-sharing export | Only if a corpus is wanted | S | ✅ done (`internal/fpshare`: `kestrel export fpshare` emits a versioned corpus of the project's suppressed false positives that keeps the pattern and drops the identity — a closed-vocabulary severity (`unrated` for anything else), an optional bare-token `rule_id` (never a hostname or free text), and a keyed, host-independent `pattern_hash`; the target/hostname, title, reason, actor, evidence and all free text are never emitted, and the same FP on two hosts dedupes to one record. Hashes are HMAC-SHA256 under `-fp-share-key-file`/`$KESTREL_FP_SHARE_KEY` and the export refuses to run without a key, because an unkeyed hash of a short title is reversible; reads go through the fail-closed findings gate; `SAFE-FP-SHARE-ANON`) |
| 4.5 | Named **"playbook" presets** over the workflow engine | One-command jobs | M | 🟡 |
| 4.6 | **Authorization terms/receipt/log** gate | Legal artifact paired with the scope guard | S | ✅ done (`internal/authorization` + `kestrel authorize record\|verify\|list\|revoke`: append-only, content-addressed receipts binding an authorizing party to covered targets, the SHA-256 of the exact scope document and terms file, and a validity window; revocation is an appended record, tampering is rejected on load, and drift (expired / revoked / different scope bytes / uncovered target) is a distinct non-pass status. `-require-authorization` fails start-up and preflight (exit 5, `authorization_invalid`), and the governing receipt is printed in the Markdown report and attached to the SARIF invocation) |
| 4.7 | Non-LLM **cheap scorer** for FP/path ranking (fails open; labelled heuristic) | Different cost/latency point. Kestrel **already runs a TypeSafe/Jev HITL judge** | M | 🟡 |
| 4.8 | **CEF/STIX emitters** | Wider SIEM reach | S | ✅ done (`internal/siem` emitters + `internal/siemexport`; `export cef`/`export stix` CLI + `/vulnerabilities/export/siem`) |
| 4.9 | One canonical **report JSON → versioned deterministic renderers** | Avoids drift between formats | M | 🟡 |
| 4.10 | Report **checkpoints with ancestor + manifest-digest proofs** | Reliable resume | M | 🟡 |
| 4.11 | Public **benchmark harness + tracked results** (only if the harness ships) | Credible capability claims | M | 🟡 |
| 4.12 | Eval-driven **safety skill** | Keeps safety rules tested | S/M | ✅ done (executable safety suite `internal/eval/safety.go` — `kestrel eval safety` runs real guards (command guard, egress/IMDS, CSV injection, shell timeout, PoC redaction, cleanup LIFO, untrusted-output framing, egress politeness, credential path guard, run-spend ceiling, workspace staging) and fails if one stops guarding; shipped with the `safety-invariants` skill that tells the agent when to run it) |
| 4.13 | Workspace-file staging with path-safety guards | Hand agents wordlists/specs safely | S | ✅ done (`kestrel stage` + `project.StageFile`: copies a local wordlist/spec into the session workspace with the destination confined to it (absolute/`..` refused), every path component checked for a symlink, the destination checked against `security.denied_paths` (credential set denied by default), a size cap (default 256 MiB) and no-overwrite without `-stage-force`; the copy is temp-file + rename so a crash cannot leave a half-written input. Every staged file is recorded with source, size and SHA-256 in an append-only `.kestrel/staged.jsonl` manifest (`kestrel stage -stage-list`) and the session working-directory block points the agent at it. Curation + provenance, not OS-level isolation; `-json-errors` code `staging_failed`) |
| 4.14 | **Per-write provenance signature** bound to agent identity | Complements the hash-chained audit | M | 🟡 |
| 4.15 | Two-backend findings store behind one interface | Faster runs, durable history | M | 🟡 |
| 4.16 | Confirmation/negotiation agent | Triage inside the swarm | M | ❌ |
| 4.17 | Deterministic **LLM record/replay** (cassette-based) for tests and offline repro | The model is the flakiest, priciest test dependency; a failure must be reproducible byte-for-byte | S | ✅ done (`internal/llmrec`; a transport wrapper installed on the Eino and classic model clients, inert unless `KESTREL_LLM_RECORD`/`KESTREL_LLM_REPLAY` is set. Keyed by method+URL+body so rotated creds/clock cannot defeat a replay; a replay miss is a hard error (fail-closed) so a test can never pass against an unexpected live call; only the body and `Content-Type`/`Retry-After` are stored, never secrets) |

**If Kestrel ships only a handful:** 0.2, 0.5, 0.6, 1.1, 1.2, 1.3, 2.1, 3.1, 3.2 — the honesty
contract, SARIF hardening, coverage ledger, oracle-badge, decision log, `--strict`, command-scope,
MCP dispatch + setup. These most directly strengthen Kestrel's "report that survives scrutiny"
thesis at S/M cost.

---

## 3. Anti-patterns to avoid

See `agentic-pentest-patterns.md` §9 for the full list. Headline items: marketing/code drift;
safety that is a trusted no-op; egress guards that miss subprocesses; safety gates that fail open
and default off; a closed third-party heuristic on the critical path; telemetry on by default;
benchmarks with no shipped harness; and treating a "passing" CI run as finding-free.

## 4. Licensing guardrails

- The surveyed projects are copyleft / open-core (notably AGPL-3.0 §13 network-use). Kestrel is
  Apache-2.0 — **do not copy source, prompts or prose**; re-implement from behaviour only.
- **Safe**: protocols, formats and standards (MCP, SARIF 2.1.0, CEF/STIX, OWASP taxonomy, Ed25519,
  JSON Schema).
- Don't ship the sources' literal YAML/chain content or reuse their trademarks.
- Keep the clean-room note: "ideas extracted from public documentation/behaviour; no source copied."
- If a Kali-style sidecar is ever added, audit each bundled tool's license (Nmap NPSL, SQLMap GPLv2,
  and proprietary tools such as Caido).
