<div align="center">

<img src="docs/assets/logo.svg" width="84" alt="Kestrel logo" />

# Kestrel

**Self-hosted AI penetration testing with evidence you can verify.**

Kestrel is an open-source, single-binary pentest workbench for authorized
security testing, AppSec review, bug-bounty triage and recurring DevSecOps
scans. An AI agent drives the MCP servers and command-line tools you configure,
binds accepted findings to captured tool output, and keeps scope, approvals and
the audit trail on your own infrastructure.

[![Release](https://badgen.net/github/release/AMG555/Kestrel?label=release)](https://github.com/AMG555/Kestrel/releases)
[![License](https://img.shields.io/badge/license-AGPL%203.0-blue)](LICENSE)
[![CI](https://github.com/AMG555/Kestrel/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/AMG555/Kestrel/actions/workflows/ci.yml)
[![Go](https://img.shields.io/github/go-mod/go-version/AMG555/Kestrel)](go.mod)
[![Node](https://img.shields.io/badge/Node-22%2B-339933?logo=node.js&logoColor=white)](web/package.json)
[![Live Demo](https://img.shields.io/badge/demo-live-success?style=flat)](https://demo.kestrel.run.place)
[![Website](https://img.shields.io/badge/website-kestrel.run.place-1d4ed8?style=flat)](https://kestrel.run.place)

[Website](https://kestrel.run.place) · [Demo](#demo) · [Quick start](#quick-start) · [Install guide](INSTALL.md) · [Screenshots](#screenshots) · [How it works](#how-it-works) · [Features](#features-at-a-glance) · [Configuration](#configuration) · [Security](#security)

[![Try the live demo](https://img.shields.io/badge/TRY%20THE%20LIVE%20DEMO-success?style=for-the-badge)](https://demo.kestrel.run.place)

</div>

---

Kestrel is a self-hosted workbench for authorized penetration testing. It is
not a bundled scanner suite or a thin chat layer: the agent plans work, runs the
tools you connect over MCP or the shell, and turns observed output into findings
that can be re-verified. Scope rules, approval gates, spend ceilings and an
append-only audit chain surround every run.

- **Findings that carry proof.** Accepted findings can be bound byte-for-byte to
  captured tool output, content-addressed with SHA-256 and re-hashed on read and
  export. Claims the run did not observe are refused or capped at record time.
- **Scope is enforced, not suggested.** Kestrel's Go HTTP transports enforce a
  CIDR/domain allow-list with DNS pinning, egress checks and cloud-metadata
  blocking. Spawned commands get a static argument scope check, and optional
  authorization receipts bind a run to exact scope and terms documents.
- **An empty report is never assumed clean.** Every assessment is explicitly
  complete or incomplete with named reasons. Reports carry coverage,
  completeness and proof strength beside each finding.
- **Autonomy with brakes.** Human-in-the-loop approvals, opt-in interception
  policies, run spend ceilings with sub-agent reserves, live steering,
  credential-path denial, untrusted-output framing and optional sandbox backends
  keep agent runs bounded.
- **One binary, your infrastructure.** The Go server embeds the React console
  and uses SQLite. Models are OpenAI-compatible or Anthropic channels; tools are
  federated over MCP. AGPL-3.0, implemented clean-room.

---

> **First-time install?** [INSTALL.md](INSTALL.md) has the verified source,
> prebuilt archive, Docker/Compose, TLS, first-login, AI-channel and upgrade
> steps.

> **Authorized use only.** Kestrel is for systems you own or have explicit
> written permission to test. Scope controls enforce and record boundaries; they
> cannot grant permission. See [Security](#security) and
> [Disclaimers](#disclaimers).

## Demo

[![Animated demo: Kestrel runs an authorized assessment, records an evidence-bound finding, blocks an out-of-scope request, exports a canonical report and verifies the audit chain](docs/assets/kestrel-demo.gif)](docs/assets/kestrel-demo.mp4)

[Watch the 60-second full demo (1080p, with sound)](docs/assets/kestrel-demo.mp4) · [Try the live demo](https://demo.kestrel.run.place) · [Poster](docs/assets/kestrel-demo-poster.png)

## Quick start

### Run from source

Needs **Go 1.26+**, a **C compiler** (CGO is required for SQLite) and network
access for the first module download. Node.js 22+ is only needed to edit the
React console; the production bundle in `web/dist/` is already embedded in the
binary.

```bash
git clone https://github.com/AMG555/Kestrel.git
cd Kestrel
./run.sh
```

On first start `./run.sh` builds `cmd/server`, creates `config.yaml` (mode
`0600`) from `config.example.yaml`, generates a JWT secret, and serves HTTPS
with an in-memory self-signed certificate on `:8080`. The terminal prints a
one-time `admin` password.

Open **https://127.0.0.1:8080/**, accept the self-signed certificate warning
once, sign in as `admin` and change the password when prompted. For plain HTTP
locally use `./run.sh --http`.

### Run with Docker Compose

```bash
git clone https://github.com/AMG555/Kestrel.git
cd Kestrel
docker compose up -d
docker compose logs -f kestrel     # first-start admin password and URL
```

Open **https://127.0.0.1:8080/** and accept the self-signed certificate warning.
Named volumes keep `config.yaml`, data and diagnostic logs across restarts. For
plain HTTP on one run, see [INSTALL.md](INSTALL.md#docker-and-docker-compose).

### Try the hosted demo

<https://demo.kestrel.run.place> runs the real agent on a hosted model against a
fixed public test target. Open it and select **Enter the demo**; no account is
needed.

> **The hosted demo is a bounded showcase, not the full tool.** It has ephemeral
> storage, one server-side target, a read-only console outside a run, one bounded
> run at a time and shared hourly budgets (60 rounds / 2000 characters per run).
> It never names its model or exposes deployment settings. Self-hosting gives
> you any authorized target, long runs, your models and tools, persistent
> projects, exports, retests and no shared budgets. What the demo enforces is in
> [docs/demo.md](docs/demo.md).

### Local demo with OWASP Juice Shop

```bash
# Kestrel + Juice Shop in Docker:
docker compose -f docker-compose.demo.yml up

# Or from a local build, with Juice Shop reachable on :3000:
./run.sh demo
```

The seed uses `admin` / `kestrel-demo-admin` (local demo only) and serves plain
HTTP on `:8080`. The seed needs no model, but agent runs do: set
`KESTREL_DEMO_AI_KEY`, `KESTREL_DEMO_AI_BASE_URL` and
`KESTREL_DEMO_AI_MODEL` (plus optionally `KESTREL_DEMO_CHANNEL`, default `demo`)
before starting. Without them the shipped placeholder channel cannot call a
model. The local demo target can be overridden with `KESTREL_DEMO_TARGET` and
`KESTREL_DEMO_TARGET_NAME`; it exposes a direct login URL, read-only report
share and live status badge, and writes to `data/demo.db` when the default
database path is configured.

## Screenshots

Stills from the [60-second product demo](docs/assets/kestrel-demo.mp4), rendered
for Kestrel v2.5.0.

| Dashboard | Agent run |
| :---: | :---: |
| ![Dashboard: findings, evidence verification, assessment activity and guardrails](docs/screenshots/dashboard.png) | ![Agent run: security intent, live execution stream and run guardrails](docs/screenshots/agent-chat.png) |

| Evidence-bound finding | Reports and audit trail |
| :---: | :---: |
| ![Evidence-bound finding: captured output, SHA-256 receipt, independent verification and proof-gated severity](docs/screenshots/finding-detail.png) | ![Canonical report formats and append-only hash-chained audit trail](docs/screenshots/report-audit.png) |

---

## How it works

Kestrel is one Go service with an embedded React console and SQLite
persistence. The server owns authentication, the agent runner, MCP tool
registration, scope and approval checks, finding provenance, reporting and the
audit chain. External tools stay external: connect the MCP servers and CLIs you
trust instead of relying on a fixed scanner bundle.

```mermaid
flowchart TB
  subgraph UI["React console - embedded via go:embed"]
    PAGES["Dashboard - Agent - Projects - Findings - Evidence - Audit - Traffic - Workflows"]
  end
  subgraph SERVER["Go server (Gin)"]
    API["REST API - SSE - JWT/RBAC"]
    AGENT["Agent runner - single / plan-execute / supervisor"]
    GUARD["Scope guard - HITL policy - command guard - budgets"]
    REPORT["Canonical report document"]
  end
  subgraph DATA["SQLite (WAL) + local artifacts"]
    DB[("projects - assets - findings - evidence receipts - audit chain - retests")]
  end
  subgraph TOOLING["Tools and models"]
    MCP["MCP servers + built-in management tools"]
    CLI["Configured CLIs + live browser + bundled labs"]
    MODEL["OpenAI-compatible or Anthropic channel"]
  end
  PAGES -->|HTTPS + SSE| API
  API --> AGENT
  API --> REPORT
  AGENT --> GUARD
  GUARD -->|allowed call| MCP
  GUARD -->|allowed call| CLI
  AGENT <-->|planning and tool loop| MODEL
  AGENT --> DB
  API --> DB
  MCP --> AGENT
  CLI --> AGENT
  DB --> REPORT
```

### One bounded run

```mermaid
sequenceDiagram
  autonumber
  actor OP as Operator
  participant UI as Console / API
  participant AG as Agent loop
  participant GD as Scope + approval guards
  participant TL as MCP tools / CLIs
  participant EV as Provenance + audit
  participant RP as Report builder
  OP->>UI: project, target scope, scan mode, task
  UI->>AG: start run
  loop until complete, stopped or capped
    AG->>GD: proposed tool call
    GD-->>AG: allow, require approval, or refuse
    AG->>TL: execute within enforced scope
    TL-->>AG: tool output
    AG->>EV: quote check, evidence receipt, audit row
  end
  AG->>RP: canonical document
  RP-->>OP: Markdown / SARIF / PDF / HTML / JSON + receipts
```

- **Plan and execute.** Single-agent, plan-execute and supervisor modes share
  MCP tools, project facts, roles and skills. Sub-agents can be tiered to a
  different model or effort, or assigned a specific configured AI channel;
  optional per-worker model rotation spreads delegated workers across configured
  channels round-robin (default off, unknown channels fail closed), bounded by a
  capability ceiling and a spend reserve for the root agent.
- **Guard every call.** In-scope HTTP destinations are checked in the transport
  with pinned DNS answers; spawned commands are checked for out-of-scope hosts;
  HITL and optional interception rules can hold or deny calls before execution.
  External CLIs and MCP servers open their own sockets, so pair them with a
  network namespace or container egress policy when hard isolation is required.
- **Bind evidence before recording.** `record_vulnerability` checks quoted
  evidence against this run's captured tool output, including bounded decoding
  of compressed gzip/zlib bodies, then stores a content-addressed receipt. The
  proof level travels with the finding into every report.
- **Render once, export consistently.** Markdown, SARIF 2.1.0, PDF, HTML
  shares, JSON, CEF and STIX read one canonical report document, so severity
  counts, proof state and completeness cannot drift between formats.

## Who it is for

Kestrel is built for authorized security work where scope, evidence and a
reproducible record matter as much as the finding:

- **Independent pentesters and consultants** can run recurring engagements from
  one self-hosted workbench, enforce target scope, keep evidence attached to
  findings, preserve retest history and hand over client-ready Markdown, PDF,
  HTML or SARIF reports.
- **Small security teams** can replace brittle scripts and scattered notes with
  one Go binary or Docker Compose deployment, an embedded React console and
  SQLite, with no mandatory cloud service or external database.
- **AppSec and DevSecOps engineers** can map pull-request changes to scoped
  targets with diff-scope, gate CI on OASIS SARIF 2.1.0, and keep fixes
  traceable through retest history and the append-only audit chain.
- **Bug bounty researchers and lab learners** can practice and work inside a
  fail-closed scope with bundled loopback-only labs such as OWASP Juice Shop,
  DVWA and WebGoat, plus MCP and shell access to tools they already trust.

## Features at a glance

The complete capability inventory, including every configuration key and limit,
is in [docs/features.md](docs/features.md).

### Evidence, findings and reports

- **Verifiable evidence receipts.** `bind_finding_evidence` and
  `get_finding_evidence` store role-tagged proof artifacts with SHA-256
  receipts, marked `machine_observed` when sourced from a recorded execution or
  `agent_reported` otherwise. Reads and exports re-hash bytes and flag
  tampering. `kestrel evidence list|get|verify` verifies them offline.
- **Proof-gated claims.** High and critical findings must quote demonstrated
  impact from this run's tool output; claims that admit a blocked, skipped,
  unconfirmed, source-only or configuration-only check are refused or capped.
  TLS, header, cookie, CORS and version-hygiene observations are capped at
  `medium` without demonstrated impact.
- **Retest history and bulk lifecycle.** Retests use closed outcomes
  (`still_reproducible`, `fixed`, `cannot_confirm`), record optional target,
  conditions and fixed version, append notes without overwriting original
  evidence, and apply only valid status transitions.
  `GET /api/vulnerabilities/:id/retests` returns history;
  `POST /api/vulnerabilities/batch-status` updates up to 500 findings with
  access filtering, per-ID skip reasons, transition history and audit rows.
- **Independent checks and triage.** A non-LLM verification oracle selects
  conservative class-aware probes (XSS, SQL injection, traversal, bounded timing,
  OAST callback, explicit XXE recipe); an adversarial confirmation agent returns
  `confirmed` / `refuted` / `unresolved`; deterministic near-duplicate grouping
  and cheap triage are annotations that never suppress a finding.
- **One canonical report document.** A versioned JSON document drives OASIS SARIF
  2.1.0, Markdown, printable PDF, HTML permalinks, JSON, CEF, STIX and
  content-addressed evidence bundles with manifest and lineage checkpoints.
  Browser-side CSV exports the current findings table.
- **Signed shares and CI gates.** Read-only report permalinks and Shields.io
  status badges are HMAC-signed and can require a passphrase. SARIF exports
  distinguish clean (0), gated findings (2) and incomplete assessment (3), with
  `--sarif-fail-on`, `--sarif-require-complete` and `--sarif-ignore-stale`.

### Agent, models and automation

- **Orchestration modes.** Single-agent, plan-execute and supervisor modes via
  Eino ADK; persisted per-run agent graphs; agent-to-agent mailbox; additive
  live steering directives (`focus`, `exclude`, `note`) that can narrow or
  prioritise but never widen scope.
- **Model channels.** Any OpenAI-compatible endpoint (gateways, vLLM, LM Studio,
  Ollama `/v1`) or Anthropic's Messages API. There is **no offline stub
  provider**. `<provider>:` model prefixes can pin a dialect and read
  `OPENAI_API_KEY` / `ANTHROPIC_API_KEY` at request time without writing the
  secret back to disk.
- **Budgets and scan depth.** Per-run spend ceilings with a sub-agent reserve,
  optional pause-and-resume at the cap, iteration and tool-call limits, and named
  scan modes (`quick`, `standard`, `deep`, `diff`) over run knobs.
- **Companies and cross-task asset hierarchy.** Group existing projects under a
  company without granting project access: RBAC-filtered company overviews,
  project/asset/vulnerability listings, audit-logged attach/detach and four
  read-only MCP tools. Opt-in inventory sync imports bounded JSON offline or
  performs one-shot HTTP JSON GETs from operator-configured, SSRF-guarded
  connectors with optional env bearer auth (`companies.inventory_sync_enabled`,
  `companies.sync_connectors.enabled`; both default off, no scheduler or
  vendor-specific CMDB integration).
- **Tool federation and extensibility.** Built-in project/asset/finding/evidence
  management tools, external MCP servers, per-role allowlists, generic
  tool-search/describe/call dispatch, `kestrel mcp` client wiring, consumable
  skill packs, workspace staging with SHA-256 provenance, playbooks, workflow
  graphs, reusable engagement task templates (closed categories, typed
  relations and checksummed archives), batch tasks, threat models and
  attack-chain DAG templates.
- **Token efficiency.** Anthropic prompt-prefix caching, on-demand tool search,
  tool-output reduction/spill, context summarization and soft budgets, plus
  opt-in lossless model-facing tool-output optimization (ANSI stripping, JSON
  compaction, exact-duplicate collapse) that never changes stored evidence.
- **CI and automation.** `kestrel diff-scope` maps pull-request changes to
  served URLs and an enforced scope file; the composite GitHub Action and GitLab
  CI pipeline export SARIF; `kestrel bench` tracks deterministic import/dedupe
  fixtures against a committed baseline and `kestrel bench synthetic` runs a
  bounded loopback-only discovery/safety/performance lab; `kestrel runs` verifies
  exported run bundles offline.

### Web testing and optional local analysis

- **Authenticated browser testing.** Shared live Chromium sessions with console
  streaming, operator take-over/hand-back lease and optional bounded
  `browser.network_capture` metadata (default off). Conversation-bound sessions
  enforce the project's fail-closed `scope_json` before launch, and every
  session uses request-stage Fetch interception to check navigation, redirects
  and Fetch-visible page-target HTTP(S) requests against project scope, URL
  safety and the process-wide egress guard (unbound sessions keep
  URL-safety/egress checks; a browser-level target guard pauses and closes new
  page targets such as `window.open`/`target=_blank` before load, and Fetch
  preflight is not a network sandbox — browser DNS is not pinned, and WebSocket
  handshakes, worker/service-worker traffic, WebRTC/UDP and targets on a shared
  `browser.remote_url` browser beyond the attached session page are outside it,
  so hard isolation uses host/container policy). `kestrel auth login` saves a
  cookie-only session `0600` and `kestrel auth validate` re-proves it before a
  run (both enforce the process-wide egress guard and honor `-scope-file`); the
  session can feed live web tools through the
  `${KESTREL_AUTH_COOKIES}` placeholder, and the default-off
  `browser.auth_capture_enabled` option injects it into a turnkey
  authenticated one-shot browser capture or an existing session
  (`browser_capture_authenticated`, `POST /api/browser/auth-capture`,
  `POST /api/browser/:id/auth`) with login-host scoping, expired-cookie
  skipping, fail-closed empty/invalid refusal, value-free summaries and
  optional metadata-only traffic export (hosted demo refused; off by default).
- **Access-control and out-of-band testing.** Opt-in multi-identity comparison
  (default off) sends the same read-only request under configured identities and
  returns descriptive observations, never verdicts. A native Interactsh client
  (`kestrel oob register|poll`) provides callback evidence for the oracle's
  out-of-band rung, and bundled loopback-only labs (OWASP Juice Shop, DVWA,
  WebGoat) generate fail-closed scopes for onboarding and integration tests.
- **Discovery, exploration and API inventory.** Opt-in surface crawler and
  per-project discovery graph (`discovery.enabled`, default off, GET-only,
  fail-closed scope); opt-in per-task exploration graph with anchored lineage,
  dependency-aware intent prerequisites (`blocked_by`, `any_of`,
  `required_fact_keys`), a derived ready frontier and fact-revocation
  invalidation over an atomic intent queue (`exploration.enabled`, default off —
  coordination metadata only, never proof or coverage); opt-in OpenAPI 3.x /
  Swagger 2.0 / Postman Collection v2.1 operation inventory, declaration review
  and test planning (`api_testing`,
  default off), matched to the agent-reported coverage ledger by exact canonical
  `METHOD /path`.
- **Traffic recording and interception proxy.** Opt-in outbound traffic log with
  redaction, replay and HAR export (`traffic.enabled`, default off), plus an
  authenticated bounded ingest endpoint (`traffic.ingest_enabled`, default off).
  The opt-in local loopback MITM proxy (`mitm.enabled`, default off,
  self-hosted only) enforces a fail-closed allowlist/scope file with pinned DNS,
  keeps its CA key `0600` and never exposes it, captures bounded redacted
  exchanges, has no MCP tool and is refused by the hosted demo.
- **Passive analyzers — local-only leads, not findings.** All default off and
  network-free: HTTP technology fingerprinting (`tech_fingerprint`), JavaScript
  capture analysis (`js_analysis`), JWT header/claim inspection
  (`jwt_analysis`), reflection context/encoding classification
  (`reflection_analysis`), HTTP hardening header analysis
  (`header_analysis`), WordPress surface inventory (`wordpress_surface`),
  unified-diff code review (`code_review`) and
  source-tree scanning with `kestrel sast` (`sast`). Where applicable, matched
  secret values or excerpts are omitted or redacted; reflection snippets are
  bounded, control-stripped excerpts of the caller-supplied capture and should
  be treated as untrusted data. Header analysis never returns cookie values or
  raw header content. WordPress inventory reports passive component/version
  references, shared REST namespace candidates and optional offline
  caller-supplied advisory-catalog correlation (no bundled/external vulnerability
  database or automatic CVE lookup, no network fetch). None executes code,
  follows symlinks or records a finding.
- **Propose-only auto-fix.** `propose_fix` and `/api/fix-proposals`
  (`autofix.enabled`, default off) apply a strict unified diff only to a
  disposable bounded copy, optionally run operator-allowlisted tests, and persist
  a pending human-review proposal. The source tree is never mutated and nothing
  is auto-applied, committed, pushed or merged; the hosted demo does not register
  it.

### Guardrails, audit and operations

- **Scope and authorization.** Fail-closed HTTP transport egress guard with DNS
  pinning and IMDS/link-local denial; static command-scope host checks;
  append-only content-addressed authorization receipts bound to byte-exact scope
  and terms files; `-require-authorization` makes missing, expired, revoked or
  mismatched grants a hard failure. Reports carry the governing receipt and its
  real state.
- **Approval and isolation.** HITL approval queue; opt-in interception policy
  (default off) with deny-over-allow argument rules, bounded per-task TTL turbo
  that excludes dangerous tools and a fail-closed project scope gate. Untrusted
  tool output is nonce-framed on by default; the credential-path guard denies
  operator secret paths by default. Opt-in tool sandboxing supports process
  confinement (Landlock read-only filesystem on Linux) or a container backend
  (`--network none`, read-only root, dropped capabilities, resource limits,
  scrubbed env). `required` fails closed at startup; `auto` reports the posture
  it actually achieved.
- **Tamper-evident audit.** Append-only hash-chained audit ledger with
  immutability triggers, pinned-head verification, external signed checkpoints
  and optional per-write Ed25519 provenance signatures. Finding evidence is
  re-hashed on export; test-object cleanup is tracked and audited.
- **Identity and configuration.** JWT + bcrypt authentication, forced password
  change, session revocation, four built-in RBAC roles plus custom roles and
  resource assignments; TLS with self-signed defaults or configured cert/key;
  reflected JSON Schema validation, unknown-key warnings and
  `kestrel config validate`.
- **Operated, not just launched.** Preflight checks, `doctor`, dependency-free
  TUI launcher, scan modes, signed SSRF-guarded webhooks, email alerts, SIEM
  exports, robot integrations, knowledge-base retrieval, wordlists, engagement
  task templates with checksummed archives, trace search,
  opt-in web search, run bundle browser and backup/upgrade helpers. All
  safety-sensitive capabilities ship off by default unless an operator explicitly
  enables them; required modes fail closed.

## Built-in tools

Kestrel ships built-in **management** tools — asset/vulnerability CRUD
(`create_asset`, `query_assets`, `record_vulnerability`, …), project facts, the
structured decision log (`record_decision`), knowledge-base search,
tool-execution control, batch tasks, opt-in C2/WebShell tool sets, workflow
preset and workspace-staging tools (`list_playbooks` / `get_playbook` /
`install_playbook`, `stage_workspace_file`), opt-in read-only task-template
tools (`list_task_templates` / `get_task_template`, registered only when
`task_templates.enabled` is set), and content-addressed finding evidence tools
(`bind_finding_evidence` / `get_finding_evidence`).

The core process exposes **no built-in network reconnaissance or exploitation
tools**; those capabilities come from **external tools registered through MCP
servers** (see `mcp-servers/` and `tools/*.yaml`). Exploitation, credential-dumping
and remote-shell classes are deliberately excluded from the default tool set.
Opt-in C2/WebShell emulation modules are disabled by default for authorized
red-team labs.

## System roles

RBAC roles control platform permissions and data scope. The four built-in roles
are seeded on first start and cannot be edited or deleted; create custom roles
from the **Roles** page or the RBAC API.

| Role | Scope | Default capability |
|------|-------|--------------------|
| `admin` | `all` | Every known permission, including RBAC, configuration, terminal, audit management and global definition writes |
| `operator` | `assigned` | Normal read/write/execute work; excludes RBAC, core configuration, terminal, audit management, external MCP execution and several global definition writes |
| `auditor` | `all` | Read permissions across modules plus `audit:read`; no writes |
| `viewer` | `assigned` | Read-only access to authorized resources |

AI testing roles (`roles/*.yaml`, the `/api/roles` API) are separate: they shape
the agent prompt and may bind a workflow for role-based chat execution. They are
not authorization boundaries. See [docs/rbac.md](docs/rbac.md) and
[docs/workflow-graph.md](docs/workflow-graph.md).

## Live results and benchmarks

Kestrel publishes its evaluation record instead of a slogan. Read the full
method, caveats and raw files in [docs/benchmarks.md](docs/benchmarks.md).

| Evaluation | Scope | Result |
| --- | --- | --- |
| [Gin & Juice Shop blind baseline](benchmarks/ginandjuice/README.md) | 5 broad/class passes, answer key forbidden | **8 / 22** published entries; 12 of 14 findings independently reproduced, 2 false positives |
| [Gin & Juice Shop targeted gap closure](benchmarks/ginandjuice/README.md) | Fresh DB, 8 disclosed gap-driven passes | **21 / 22** published entries; 21 unique verified, 4 duplicates, 1 false positive |
| [Gin & Juice Shop blind head-to-head](benchmarks/ginandjuice/README.md#blind-head-to-head-2026-12-18) | One shared blind prompt, same hosted model channel/high reasoning effort, sequential runs | **Kestrel 6 / 22** (6 findings, precision 100%); anonymized reference agent 3 / 22 (3 findings, precision 100%); same run window, disclosed unpriced cost and token/request counts |
| [Gin & Juice Shop blind head-to-head, second run](benchmarks/live-2026-12-26-ginandjuice/README.md) | Same shared blind prompt/target/model/budgets, sequential runs | **Kestrel 2 / 22** (2 findings, precision 100%); anonymized reference agent 3 / 22 (4 findings, precision 75%, 1 false positive); 0 answer-key hits; Kestrel's live-verified `/admin` bypass was rejected by provenance (disclosed separately, not in score) |
| [Gin & Juice Shop blind head-to-head after provenance fix](benchmarks/live-2026-12-26-ginandjuice-postfix/README.md) | Same shared blind prompt/target/model/budgets, sequential runs; Kestrel commit `c48024a` | **Kestrel 3 / 22** (8 findings, 3 unique verified, 4 false positives, 1 duplicate, precision 50%); anonymized reference agent 2 / 22 (2 findings, precision 100%); 0 answer-key hits; reference run's third-party script-tag load attempt disclosed as a protocol caveat |
| [200-target read-only sweep](docs/live-evaluation-200-targets.md) | 200 production training URLs on 195 hostnames | **382 findings** — 14 critical, 63 high, 230 medium, 62 low, 13 informational; 382/382 captures re-hashed |
| [Ten-target breadth run](docs/live-evaluation-10-sites.md) | 10 published test apps, 20-call budget each | 33 findings across 10 targets; 2 critical, 11 high |
| [Deterministic capability corpus](docs/cli-reference.md#65-capability-benchmark-kestrel-bench) | Fixed in-repo import/dedupe fixtures | Precision/recall/F1 tracked against baseline; explicitly not a detection claim |
| [Local synthetic lab benchmark](benchmarks/synthetic-local.md) | 2,000 loopback-only synthetic mini-sites, 100 batches x 20 seeds | **16/16 checks** — 2,000/2,000 target coverage, planted node/edge P/R/F1 1.0, 0 canary/non-GET/duplicate requests, exact persisted graph; local fidelity/performance only, not a detection or live-target claim |

**Read the numbers honestly:** the 8/22 blind baseline is the recall figure to
quote when candidate classes are not given; the 21/22 run was prompted toward the
known gap list and demonstrates execution and proof once a class is named. The
one unmatched row, `/catalog/subscribe` reflected XSS, is recorded as a
**disputed published entry**: independent probes found JSON-only reflection, a
JSON response content type, escaped JSON strings and a client that uses
`textContent`; no script-execution or HTML sink was demonstrated, so it is not
claimed as a 22nd find. "Captured/verified" in the sweeps means the stored bytes
re-hash and (for the answer-key benchmark) were independently re-tested live as
recorded in the mapping — not that a human manually reproduced every record. All
reruns, timeouts and provider failures are disclosed in the per-run write-ups.

## Installation

[INSTALL.md](INSTALL.md) is the verified full guide. Pick the path that fits the
environment:

| Option | Best for | What you get |
| --- | --- | --- |
| **Hosted demo** | Seeing the workflow before installing | Bounded shared showcase at <https://demo.kestrel.run.place>; fixed target, ephemeral storage, read-only console outside a run and hourly budgets. Not the full tool. |
| **Source run** | Development, evaluation, a quick self-hosted instance | `./run.sh` builds `cmd/server` and starts the full server with the embedded UI. |
| **Prebuilt archive** | Installing without a Go toolchain | Native `kestrel-server` and `kestrel-mcp` binaries, config example, docs and runtime resources, verified with `SHA256SUMS`. |
| **Docker / Compose** | Repeatable deployment | Self-contained image with helpers, non-root user and persistent named volumes. |

### Source and helper modes

```bash
git clone https://github.com/AMG555/Kestrel.git
cd Kestrel
chmod +x run.sh
./run.sh                    # HTTPS self-signed on :8080 by default
./run.sh --http             # force plain HTTP for this process
./run.sh --https            # force HTTPS (configured cert/key, else self-signed)
./run.sh demo               # local seeded demo, plain HTTP on :8080
./run.sh doctor             # diagnostics; non-zero exit on FAIL
./run.sh --reset-admin-password  # interactive admin password reset
./run.sh --scope-file scope.yaml # extra flags pass through to the binary
```

Put flags before a bare subcommand (`./run.sh --http demo`). Manual start is
also supported:

```bash
go build -o kestrel ./cmd/server
./kestrel -config config.yaml
```

`--http` and `--https` are mutually exclusive. Useful startup flags include
`--demo`, `--strict`, `--scope-file <yaml>`, `--doctor` and `--eval`; the full
CLI is in [docs/cli-reference.md](docs/cli-reference.md).

### Prebuilt release archives

Tagged releases publish native archives for Linux and macOS on `amd64` and
`arm64`, with per-archive `.sha256` files and a consolidated `SHA256SUMS`
manifest. Replace `v2.5.0` with the current release tag.

```bash
# Linux amd64 example
VERSION=v2.5.0
curl -fLO "https://github.com/AMG555/Kestrel/releases/download/${VERSION}/kestrel-${VERSION}-linux-amd64.tar.gz"
curl -fLO "https://github.com/AMG555/Kestrel/releases/download/${VERSION}/SHA256SUMS"
sha256sum -c SHA256SUMS --ignore-missing

mkdir kestrel && tar -xzf "kestrel-${VERSION}-linux-amd64.tar.gz" -C kestrel
cd kestrel
./kestrel-server -config config.yaml   # first run creates config.yaml (0600)
```

On macOS use `shasum -a 256 -c SHA256SUMS --ignore-missing` and the `darwin`
archive. The archive contains `kestrel-server` (with the embedded SPA),
`kestrel-mcp`, `config.example.yaml`, `README.md`, `INSTALL.md`, `LICENSE`,
`NOTICE`, `requirements.txt` and runtime resources (`agents/`, `roles/`,
`skills/`, `tools/`, `knowledge_base/`, `mcp-servers/`, `plugins/`). Keep
`config.yaml` and the resource directories together.

### Docker and Docker Compose

```bash
docker compose up -d
```

`docker-compose.yml` builds the image, maps `8080:8080`, sets
`no-new-privileges` and persists `kestrel-config` (`/opt/kestrel/config` with
`config.yaml` and resources), `kestrel-data` (`/opt/kestrel/data`) and
`kestrel-log` (`/opt/kestrel/log`). The container runs as non-root user
`kestrel`; edit config inside the config volume and restart.

The published image is also available at
`ghcr.io/amg555/kestrel:latest` (or a version tag):

```bash
docker run --rm -p 8080:8080 \
  -v kestrel-config:/opt/kestrel/config \
  -v kestrel-data:/opt/kestrel/data \
  -v kestrel-log:/opt/kestrel/log \
  --security-opt no-new-privileges:true \
  ghcr.io/amg555/kestrel:latest
```

`kestrel-config` is seeded on first use with `config.yaml` and the bundled
resource directories; do not mount a single `config.example.yaml` file over
`/opt/kestrel/config.yaml`. For plain HTTP on one run without editing config:

```bash
docker compose run --rm --service-ports kestrel \
  -config /opt/kestrel/config/config.yaml --http
```

See [INSTALL.md](INSTALL.md#docker-and-docker-compose) for bind mounts and
local demo-compose details. Releases are built by
`.github/workflows/release.yml` on tag pushes (or manual dispatch for an existing
tag); verify checksums and release notes before upgrading. See
[docs/release-process.md](docs/release-process.md).

### First login and TLS

On first startup the terminal prints:

```text
ADMIN SETUP REQUIRED
────────────────────────────────
  Username  admin
  Password  <auto-generated>

  ! Store this password securely. It is shown only once.
    Change it immediately after signing in.
```

Open the printed URL — by default `https://127.0.0.1:8080/` (or
`http://127.0.0.1:8080/` with `--http`). Accept the self-signed TLS warning
(**Advanced → Continue**), sign in with `admin` and the printed password, and
change it when prompted. Reset a forgotten password with
`./run.sh --reset-admin-password`; see [INSTALL.md](INSTALL.md) for TLS
certificate paths, reverse-proxy guidance and upgrades.

### Local vulnerable labs

```bash
kestrel labs list
kestrel labs up juice-shop      # loopback-only, readiness-checked
kestrel labs scan juice-shop    # preflight + generated fail-closed scope
kestrel labs down juice-shop
```

## Configuration

Kestrel is configured primarily through `config.yaml`; a subset of settings can
also be changed through the console or config API. Unknown keys are reported at
start-up and by `kestrel doctor` rather than silently ignored. Full reference:
[`config.example.yaml`](config.example.yaml) and
[docs/configuration.md](docs/configuration.md).

### LLM configuration

Kestrel has **no offline rule-based stub provider**. A channel must point at a
real reachable endpoint to run the agent. The shipped `config.example.yaml`
ships a **placeholder** `qwen-max` channel (`api_key: sk-xxxxxxx`) — replace it
or add your own:

```yaml
# config.yaml
ai:
  default_channel: openai-main
  channels:
    openai-main:
      provider: openai_compatible      # default dialect
      base_url: https://api.openai.com/v1
      api_key: "sk-..."                # keep this file 0600 and out of git
      model: gpt-4.1
    claude-main:
      provider: claude                 # Eino native Anthropic Messages API
      base_url: https://api.anthropic.com   # no /v1: the SDK appends /v1/messages
      api_key: "sk-ant-..."
      model: claude-sonnet-4-5
    local-ollama:
      provider: openai_compatible      # Ollama via its OpenAI-compatible /v1 API
      base_url: http://localhost:11434/v1
      api_key: "ollama"                # any non-empty value for local servers
      model: llama3.2
```

Supported dialects are `openai_compatible` (any OpenAI-compatible endpoint,
including gateways, vLLM, LM Studio and Ollama `/v1`) and `claude` (alias
`anthropic`). There is no separate Ollama provider.

A `model:` may carry a `<provider>:` prefix — `model: openai:gpt-4.1`,
`model: claude:claude-sonnet-4-5` — to pin the request dialect from one string.
When the prefix selects the dialect and `api_key` is empty, the credential is
read from that provider's canonical environment variable
(`OPENAI_API_KEY` / `ANTHROPIC_API_KEY`) at request time and is never written
back to `config.yaml`; an explicit `provider:` field always wins and leaves the
model untouched. Generic `${VAR}` expansion applies only to `external_mcp`
string fields and `identity_testing` headers — do not put `${OPENAI_API_KEY}`
into `ai.channels.*.api_key`.

The shipped `config.yaml` does not have a config-file UI form for AI channels:
edit the file and restart, or use the admin config API (`PUT /api/config`,
`POST /api/config/apply`, `POST /api/config/test-openai`). See
[INSTALL.md](INSTALL.md#configure-a-real-ai-channel),
[Configuration Reference](docs/configuration.md) and
[docs/configuration-profiles.md](docs/configuration-profiles.md) for the full
schema, per-role channels and local-model setup.

### Core settings reference

```yaml
server:
  host: 0.0.0.0
  port: 8080
  tls_enabled: true          # shipped default
  tls_auto_self_sign: true   # in-memory self-signed cert when no cert/key paths are set

auth:
  jwt_secret: ""             # or JWT_SECRET env; generated and saved (0600) if empty
  session_duration_hours: 12

ai:
  default_channel: qwen-max  # placeholder channel in config.example.yaml; replace it
  channels:
    qwen-max:
      provider: openai_compatible
      base_url: https://dashscope.aliyuncs.com/compatible-mode/v1
      api_key: sk-xxxxxxx
      model: qwen3-max
  # claude dialect: provider: claude, base_url: https://api.anthropic.com (no /v1)

mcp:
  worker_pool_size: 4
  call_timeout_seconds: 120
  output_cap_bytes: 102400

hitl:
  enabled: true
  default_mode: auto  # auto | require_approval
  approval_timeout_seconds: 300

knowledge:
  enabled: false
  chunk_size: 512
  chunk_overlap: 64
  top_k: 5
```

New safety and behaviour switches default to off unless explicitly enabled by an
operator (or by the local demo posture). Required modes fail closed instead of
silently degrading.

## Security

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).
Operational boundaries are detailed in
[docs/security-model.md](docs/security-model.md),
[docs/security-hardening.md](docs/security-hardening.md) and, for the hosted
service, [docs/demo.md](docs/demo.md).

- **Fail-closed scope.** Kestrel's Go HTTP transports refuse off-scope
  destinations before connecting, pin one validated DNS answer, and block
  cloud-metadata and link-local ranges by default. `scope.yaml` is enforced by
  the transport; spawned commands also get a static argument host check.
  External CLIs and MCP servers open their own sockets, so use a network
  namespace or container egress policy for hard isolation.
- **Recorded authorization.** `kestrel authorize record|verify|revoke` stores
  append-only receipts naming who authorized a target, the SHA-256 of the scope
  and terms documents and the validity window. One receipt must cover every
  target of a run; expiry, revocation, edits to scope bytes or target mismatch
  fail verification and are printed honestly in reports.
- **Approval and injection defense.** HITL approval gates sit before risky tool
  calls; opt-in interception rules add deny-over-allow argument policy, scoped
  turbo with TTL and a fail-closed project target gate. Tool output is framed
  as untrusted data with per-run nonces, and the credential-path guard denies
  operator secret locations by default.
- **Isolation options.** The process tool sandbox adds an ephemeral workspace
  and Linux Landlock read-only confinement; the optional container backend adds
  `--network none`, read-only root, dropped capabilities, resource limits and a
  scrubbed environment. `required` fails closed when unavailable; `auto`
  degrades honestly and `doctor` reports the actual level. The hosted demo
  exposes no arbitrary local or container execution.
- **Tamper-evident records.** The audit log is append-only with hash chaining
  and database triggers, supports pinned-head checks, external signed
  checkpoints and optional Ed25519 per-write signatures. Evidence artifacts are
  content-addressed and re-hashed on read/export; tampered or truncated bytes
  lower proof strength instead of being trusted.
- **Bounded showcase.** The hosted demo pins one server-side model channel,
  refuses configuration, terminal, C2, WebShell, MCP/OSINT admin, MITM,
  auto-fix and source-scan routes, trims telemetry and scrubs model, vendor and
  endpoint identifiers from every response. It is a demonstration, not a
  hardened multi-tenant service.

## CI/CD and headless quality gate

### GitHub Action (`uses: AMG555/Kestrel@v2.5.0`)

The composite action in [`action.yml`](action.yml) exports findings already
stored in Kestrel as SARIF 2.1.0 and uploads them to GitHub Code Scanning,
failing the build when a finding meets `fail_on`. It is a **reporting / quality
gate**, not a scanner — the findings have to be in Kestrel first (via
`kestrel import` or agent runs). Pin to a release tag; use `./` to consume the
copy in your own checkout.

```yaml
- name: Kestrel Security Scan
  uses: AMG555/Kestrel@v2.5.0
  with:
    fail_on: 'high'                   # Fail CI if severity >= high
    sarif_file: 'kestrel.sarif'       # Output destination
    upload_sarif: 'true'              # Upload alerts to GitHub Security tab
```

### Enforced scope guard (`scope.yaml`)

Unlike advisory string filters, Kestrel enforces target authorization in its
Go HTTP transport: off-scope destinations are refused before a connection is
made, DNS answers are pinned, and cloud-metadata/link-local ranges are blocked
by default. A command-scope guard also extracts hosts from tool arguments and
refuses out-of-scope commands before spawning them.

Spawned CLIs and external MCP servers open their own sockets, which an
in-process guard cannot see; for hard isolation, run them in a network
namespace or container whose egress policy matches the same scope file.

```bash
./kestrel --scope-file scope.yaml
```

See [`scope.example.yaml`](scope.example.yaml) for in-scope CIDRs, domain
wildcards, excluded production subnets, cloud-metadata blocking and fail-closed
policies.

A recorded **authorization receipt** says *who* allowed it, over *which
byte-exact scope document*, and until when — a run can refuse to start without
one:

```bash
# Record permission (targets may be hosts, *.wildcards or CIDRs; the scope and
# terms-of-engagement files are referenced by SHA-256, never copied)
./kestrel authorize record -authorized-by "jane@client.example" -organization "Client Ltd" \
  -engagement "SOW-2026-14" -target example.com -target "*.example.org" \
  -scope-file scope.yaml -terms-file roe.pdf -expires 720h

# Verify the engagement is authorized for a target and the scope text in force
./kestrel authorize verify -target api.example.com -scope-file scope.yaml   # exit 5 if not

# Refuse to start (or pass preflight) without a valid receipt
./kestrel --http -require-authorization -authorization-receipts authorization-receipts.jsonl
./kestrel preflight --preflight-target api.example.com -authorization-receipts authorization-receipts.jsonl
```

A single receipt must cover every target of a run, so the artifact always names
one governing authorization. Receipts are append-only and content-addressed: any
edit changes the id, a malformed line makes the log fail closed, and a
revocation is another appended record (`kestrel authorize revoke -receipt <id>`).
A receipt that expired, was revoked, or was granted against different scope
bytes is a distinct status — never quietly treated as authorized — and the
governing receipt (with its real state) is printed in the Markdown report's
**Authorization** section and on the SARIF invocation.

### Signed read-only report permalinks and status badges

Generate cryptographic HMAC-signed read-only assessment links with OpenGraph
unfurl cards and Shields.io status badges:

```bash
# Generate 30-day share permalink with optional passphrase
./kestrel -report-share <project-id> -share-ttl 720h -share-passphrase "client-secret"
```

Live status badges can be embedded in your project README:

```markdown
[![Security Status](https://kestrel.internal/badge/proj-id?token=...)](https://kestrel.internal/r/...)
```

### CLI quality gate and automated retest

```bash
# Export findings as OASIS SARIF 2.1.0 and fail build if severity >= HIGH
./kestrel export sarif results.sarif --sarif-fail-on=high

# Headless automated PoC retest verification (exit 0=resolved/fixed, 1=vulnerable, 2=error)
./kestrel replay <vuln-id> --retest-target=https://staging.example.com
```

Exports fail closed: a store that cannot be read, or a finding whose severity is
outside the closed vocabulary while a `--sarif-fail-on` gate is set, makes the
export error rather than pass a build it could not actually evaluate (see
[Finding-Validation Gate](docs/cli-reference.md#40-finding-validation-gate-no-finding-silently-disappears)).

Findings also carry an age-based freshness signal — a half-life relevance score
and a staleness flag — and a stale finding can be exempted from the CI gate with
`--sarif-ignore-stale` while still being exported (see
[Finding Relevance Decay](docs/cli-reference.md#41-finding-relevance-decay-a-stale-lead-is-not-a-fresh-one)).

The published evidence bundle is assembled from committed state through one
fail-closed seam and records the exact finding set it was built from (see
[Evidence From Committed State](docs/cli-reference.md#42-evidence-from-committed-state-kestrel-export-bundle)).

A finding whose severity is outside the closed vocabulary is *named* unrated in
every export — no fabricated Informational band, SARIF `security-severity` or CEF
severity is invented for it (see
[Unrated Findings Are Named, Never Laundered](docs/cli-reference.md#43-unrated-findings-are-named-never-laundered-exports)).

Pre-configured CI workflows:
- [GitHub Actions Security Scan](.github/workflows/kestrel-scan.yml)
- [GitLab CI Pipeline](.gitlab-ci.yml)

## Eval self-test

> [!IMPORTANT]
> `kestrel eval` is a **self-test, not a scanner or a benchmark.** It replays
> fixed fixture payloads through the signature matcher (`internal/eval`) to
> prove the eval → report plumbing still works. It sends **no traffic** to OWASP
> Juice Shop, DVWA, VAmPI or any target, and it prints **no
> precision/recall/detection rates** — numbers like that on a fixed corpus would
> measure the fixtures, not Kestrel.

The self-test ships two suites:

| Suite | Cases | Purpose |
| :--- | :---: | :--- |
| **juice-shop-fixtures** (`fixtures`) | 5 | Verify the signature matcher and Markdown/JSON report path on fixed payloads |
| **safety** | 28 | Run each safety control for real (command guard, egress/IMDS, CSV formula injection, bounded shell timeout, PoC redaction, cleanup, untrusted framing, egress politeness, credential path guard, run budget, workspace staging, finding-validation gate, evidence fail-closed, audit provenance, capability ceiling, triage/confirm/dedupe non-suppression, labs loopback, anonymized FP sharing, API-spec surface, and more) and fail if one has become a trusted no-op |

Kestrel's core ships **management, orchestration and reporting** tools rather
than a monolithic scanner suite. The agent drives external tools you configure
through MCP servers or the shell (Nmap, Nuclei, Burp imports and custom MCP
tools), and every recorded finding is still checked against the provenance gate.
See [docs/features.md](docs/features.md) and [docs/mcp-federation.md](docs/mcp-federation.md).

### Run the self-test locally

```bash
# Run the fixture self-test (static payloads, no network, no target)
./kestrel eval

# Run the executable safety suite (a failing case means a guard became a no-op)
./kestrel eval safety
./kestrel eval all

# Run pre-flight diagnostic suite (storage, port, process containment, tools, MCP wiring)
./kestrel doctor
```

## Development

```bash
make test         # Run all Go tests (CGO_ENABLED=1, requires gcc)
make test-js      # Verify the frontend SPA builds (Vite production build)
make test-all     # Alias of `make test` (Go tests only)
make test-short   # Skip network-dependent tests
make vet          # go vet
make fmt          # go fmt
make lint         # golangci-lint (install separately)
make dev          # air hot-reload backend
make web-dev      # Vite dev server (HMR)
make clean        # Remove build artifacts
```

> **Windows note:** Database tests require CGO. Install
> [TDM-GCC](https://jmeubank.github.io/tdm-gcc/) and run
> `$env:CGO_ENABLED=1; go test ./...`. Shell tests in `internal/security` are
> Linux-only and expected to fail on Windows.

See [docs/developer-guide.md](docs/developer-guide.md),
[docs/testing.md](docs/testing.md) and [CONTRIBUTING.md](CONTRIBUTING.md).

## Architecture

| Layer | Responsibility |
| --- | --- |
| **Web console** | React 18 SPA in `web/src/`, built to `web/dist/` and embedded in the server binary with `go:embed`. |
| **HTTP API** | Gin routes, JWT/RBAC auth, security headers, SSE streaming, OpenAPI schema and read-only share routes. |
| **Agent runtime** | Single, plan-execute and supervisor loops via Eino ADK; role prompts, project context, skills, approvals, budgets, steering and monitoring. |
| **Tooling** | Built-in management/evidence tools, MCP bridge and external server federation, configured CLI recipes, live browser, labs and optional analyzers. |
| **Persistence** | SQLite in WAL mode for projects, assets, findings, evidence, retests, audit chain, workflows and conversations, plus local workspace artifacts. |
| **Assurance** | Scope and egress guards, authorization receipts, HITL/interception policy, tool sandbox, untrusted-output framing, provenance gate and canonical report builder. |

For the detailed request path, trust boundaries, guards and source anchors, see
[docs/architecture.md](docs/architecture.md) and
[docs/security-model.md](docs/security-model.md).

<details>
<summary>Repository and package map</summary>

```text
Kestrel/
├── cmd/server/             Entry point (consent gate, config, graceful shutdown)
├── cmd/mcp-stdio/          Standalone stdio MCP server for editor/agent clients
├── internal/
│   ├── agent/              ReAct loop — LLM-driven planning and tool use
│   ├── agentfinalizer/     Post-run cleanup and summary emission
│   ├── agentgraph/         Persisted run team + per-agent status (crash-resumable)
│   ├── apispec/            OpenAPI 3.x / Swagger 2.0 / Postman v2.1 inventory, review and test planning
│   ├── app/                Gin router, TLS, system role seeding
│   ├── attackchain/        DAG builder — nodes, edges, risk scoring, SVG render, templates
│   ├── audit/              Append-only audit service, failure throttle, sanitization
│   ├── authctx/            Request-scoped auth context helpers
│   ├── authsession/        One real login → saved cookie session; `-validate-auth` re-proves it
│   ├── bench/              Shipped capability benchmark — fixed corpora, deterministic stages
│   ├── budget/             Per-run spend ceiling with a sub-agent reserve
│   ├── capability/         Tool capability sets + delegation ceiling
│   ├── confirm/            Adversarial claim confirmation → confirmed | refuted | unresolved
│   ├── config/             YAML loader, config-relative paths, scoped ${VAR} expansion
│   ├── configschema/       Single JSON Schema for the config + value validation
│   ├── database/           SQLite (WAL) — all domain CRUD
│   ├── discovery/          Bounded fail-closed surface crawler and discovery model
│   ├── dedupe/             Deterministic near-duplicate finding analysis
│   ├── einomcp/            Eino ADK MCP bridge
│   ├── exploration/        Pure per-task exploration graph model and intent lifecycle
│   ├── findingstore/       Durable/hot findings store interface and cache
│   ├── forge/              Advisory → draft chain template, validated + human-reviewed
│   ├── gitdiff/            PR changed-files → served target URLs (`diff-scope`)
│   ├── handler/            HTTP handlers per domain (30+ route groups)
│   ├── interception/       Pure HITL approval policy rules, dangerous-tool list, TTL bounds
│   ├── hitl/               Human-in-the-loop approval queue and audit agent
│   ├── knowledge/          RAG pipeline (ingest, chunk, keyword/vector search)
│   ├── labs/               Bundled vulnerable lab catalog + compose/readiness/scope
│   ├── llm/                Provider plumbing for OpenAI-compatible and Anthropic endpoints
│   ├── llmrec/             Deterministic record/replay of model HTTP traffic (offline tests)
│   ├── logger/             Structured zap logger with diagnostic file support
│   ├── mailbox/            Agent-to-agent message mailbox (closed kind/status, run-scoped)
│   ├── mcp/                Tool registry + built-in tools + external federation
│   ├── mcpinstall/         MCP client config wiring (Claude Code/Desktop, Cursor)
│   ├── middleware/         Auth, audit context, security headers, rate-limit
│   ├── mitm/               Opt-in loopback HTTPS interception proxy with fail-closed guard
│   ├── monitor/            Run monitor, telemetry, task progress tracking
│   ├── multiagent/         Plan-Execute / Supervisor orchestration via Eino ADK
│   ├── netpace/            Outbound politeness governor (token bucket, in-flight caps)
│   ├── oob/                Native Interactsh client behind the oracle's out-of-band rung
│   ├── pathguard/          Operator credential path deny list for file tools and shell
│   ├── openai/             OpenAI-compatible streaming client
│   ├── pdfreport/          Dependency-free, deterministic PDF report renderer
│   ├── playbook/           Named built-in workflow presets (`kestrel playbook`)
│   ├── preflight/          Validate-only readiness checks
│   ├── project/            Project-scoped context injection and workspace staging
│   ├── provenance/         Ed25519 per-write audit provenance signatures + keyring
│   ├── publication/        Content-addressed, idempotent evidence-bundle publishing
│   ├── quiescence/         Run-level idle auto-complete watchdog
│   ├── report/             Markdown / SARIF 2.1.0 / PDF / JSON report and deliverables
│   ├── reportcheckpoint/   Report-lineage checkpoints (manifest digest + ancestor proofs)
│   ├── robot/              Alert bot integrations
│   ├── runbrowser/         Read and verify exported run bundles off disk
│   ├── runbudget/          Live per-run budget guard registry and resume support
│   ├── runstate/           Assessment-completeness contract + coverage ledger
│   ├── scanmode/           Named scan-depth tiers over run knobs
│   ├── security/           RBAC middleware, shell executor, cleanup registry
│   ├── steering/           Live operator steering directives for a running scan
│   ├── tasktemplate/       Engagement task templates, categories, relations, archives
│   ├── termout/            Terminal output formatting and streaming
│   ├── threatmodel/        Threat-model store keyed by normalized target identity
│   ├── tui/                Dependency-free interactive launcher
│   ├── typesafe/           Generic type-safe helpers
│   ├── triage/             Cheap deterministic false-positive / priority scorer
│   ├── untrusted/          Nonce-tagged framing of untrusted tool output
│   ├── vision/             Vision model client (image preprocessing, multi-provider)
│   └── workflow/           Graph-based workflow engine
└── web/
    ├── embed.go            //go:embed dist — embedded into the server binary
    ├── dist/               Pre-compiled production React 18 SPA bundle
    └── src/                React 18 SPA source code
```

</details>

## API reference

Kestrel exposes a JSON REST API under `/api`, SSE streaming for agent runs, and
generated OpenAPI documentation at `/api-docs` and `/api/openapi/spec`. See
[docs/api-reference.md](docs/api-reference.md) and
[docs/api-recipes.md](docs/api-recipes.md) for authentication, streaming and
complete request/response examples. Key route groups include auth and RBAC,
projects and attack chains, assets and vulnerabilities (including batch status
and retests), evidence, audit and traffic, tools and agent streams,
conversations, knowledge, batch tasks, HITL, configuration, robots, external
MCP, workflows and packages.

## Documentation

- **[Install and Run Guide](INSTALL.md)** — verified source, prebuilt, Docker, TLS, login and upgrade steps
- **[Documentation home](docs/README.md)** — guided map of every guide
- [FAQ](docs/faq.md) — licensing, demo limits, evidence proof, authenticated testing, CI
- [How Kestrel compares](docs/comparison.md) — SaaS, scripts + LLM, other agentic tools
- [Features](docs/features.md) — full capability inventory
- [CLI Command Reference](docs/cli-reference.md) — all operator commands and flags
- [Benchmarks and live evaluation](docs/benchmarks.md) — results, raw data and caveats
- [Security Model](docs/security-model.md) · [Security Hardening](docs/security-hardening.md) · [Deployment](docs/deployment.md)
- [Configuration](docs/configuration.md) · [API Reference](docs/api-reference.md) · [API Inventory, Review & Test Planning](docs/api-testing.md) · [Task Exploration Graph](docs/exploration.md) · [HITL Interception Policy](docs/interception.md) · [Passive Technology Fingerprinting](docs/tech-fingerprinting.md) · [Passive JavaScript Capture Analysis](docs/js-analysis.md) · [Passive JWT Capture Analysis](docs/jwt-analysis.md) · [Passive Reflection Context Analysis](docs/reflection-analysis.md) · [Passive HTTP Hardening Header Analysis](docs/header-analysis.md) · [Passive Code Diff Review](docs/code-review.md) · [Passive Source Scan](docs/sast.md) · [Propose-Only Auto-Fix](docs/autofix.md) · [Local MITM Proxy](docs/mitm.md) · [Lossless Tool-Output Token Optimization](docs/token-optimization.md) · [MCP Federation](docs/mcp-federation.md)
- [Engagement Task Templates](docs/task-templates.md) · [Finding Evidence](docs/finding-evidence.md) · [Architecture](docs/architecture.md) · [Attribution & Licensing](docs/attribution.md)
- Machine-readable docs: [`llms.txt`](llms.txt) and [`llms-full.txt`](llms-full.txt)

## FAQ

**Is Kestrel free and open source?** Yes — AGPL-3.0, self-hosted, with a
published clean-room record in [docs/attribution.md](docs/attribution.md).

**Does Kestrel replace a penetration tester?** No. It automates bounded recon,
web testing, evidence capture, bookkeeping and reporting. Findings and severities
are decision support and need human review; authorization must come from the
target owner.

**Does it bundle its own scanner suite?** Kestrel's core ships orchestration,
management, evidence and reporting tools. The agent drives tools you configure
through MCP or the shell (and ingests Nmap/Nuclei/Burp output); it is not a
monolithic scanner suite or an exploitation framework.

**What is the difference between the hosted demo and self-hosting?** The demo is
a bounded showcase on a free-tier container with one fixed target, ephemeral
storage, shared budgets and a read-only console. Self-hosting gives you any
authorized target, long runs, your models/tools, persistence and full exports.
Details: [docs/demo.md](docs/demo.md).

**How does Kestrel check a finding?** `record_vulnerability` refuses evidence
not found in this run's tool output, binds the capture as a SHA-256 receipt, and
blocks or caps claims that admit blocked, unconfirmed, source-only or
configuration-only validation. `kestrel verify` adds a non-LLM
differential/timing/OAST oracle. These deterministic gates prove traceability of
observed bytes, not that the model's interpretation, severity or coverage is
infallible; false positives, missed checks and model-dependent quality remain
possible, so human review is still required. See
[docs/finding-evidence.md](docs/finding-evidence.md#limits-of-the-gate).

**Can Kestrel test authenticated apps and integrate with CI?** Yes — save a
cookie session with `kestrel auth login`, feed it to web tools and optionally
inject it into an opt-in live browser capture, and gate CI with SARIF 2.1.0
(exit codes 0/2/3), CEF/STIX exports or the included GitHub Action.

More answers: [docs/faq.md](docs/faq.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). All PRs are welcome — bug fixes, new MCP
tool integrations, documentation and test coverage improvements. Please keep
high-risk tool classes out of the default tool set and record any borrowed idea
against [docs/attribution.md](docs/attribution.md).

## License

AGPL-3.0 — see [LICENSE](LICENSE) and [NOTICE](NOTICE). If you run a modified
version as a network service, the licence requires offering its source to users
of that service.

Kestrel is an independent project. It is not affiliated with, endorsed by, or
sponsored by any other security product; the only relationship to third-party
projects is documented in [docs/attribution.md](docs/attribution.md), which also
records that no third-party source code, prompts or assets are included.

## Disclaimers

- **Authorized use only.** Kestrel is built for engagements you are legally
  permitted to perform. Scope enforcement and the audit chain are there to prove
  where the tool went, not to grant permission to go there.
- **No warranty.** Findings, severities and proof levels are decision support,
  not a substitute for a human review. AGPL-3.0 provides the software "as is",
  without warranties or conditions of any kind.
- **Reports are evidence, not conclusions.** A finding marked `VERIFIED` means a
  non-LLM oracle re-ran it; it does not mean the issue is exploitable in your
  environment, nor that fixing it is sufficient.
- **Demo data is synthetic; demo runs are not.** The hosted demo ships seeded
  findings against a deliberately vulnerable target, and also runs the real
  agent on a hosted model. Its credentials are published and must never be
  reused anywhere else. The demo never discloses which model it runs; see
  [docs/demo.md](docs/demo.md).

---

<div align="center">
<sub>⚠ For authorized security operations only. All actions are logged.</sub>
</div>
