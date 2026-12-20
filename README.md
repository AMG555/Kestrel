<p align="center"><img src="docs/assets/logo.svg" alt="Kestrel logo" width="96" height="96"></p>

# Kestrel — Self-Hosted AI Pentest Workbench for Small Security Teams

<div align="center">

![Status](https://img.shields.io/badge/status-stable-brightgreen)
![Go](https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go)
![Node](https://img.shields.io/badge/Node-22%2B-339933?logo=node.js)
![Live Demo](https://img.shields.io/badge/demo-live-success?style=flat)
![License](https://img.shields.io/badge/license-AGPL%203.0-blue)
![SARIF](https://img.shields.io/badge/SARIF-2.1.0-blueviolet)
![CI](https://github.com/AMG555/Kestrel/actions/workflows/ci.yml/badge.svg)
![GitHub stars](https://img.shields.io/github/stars/AMG555/Kestrel?style=flat&logo=github)

**Open-source, self-hosted AI penetration testing and security operations
workbench.** Run your existing tools, capture SHA-256 evidence for every
finding, prove scope compliance and ship audit-ready reports.

*If Kestrel saves you time, a ⭐ helps other pentesters and small security teams find it.*

</div>

## Try the live demo

The hosted demo is the real agent on a hosted model, pointed at a target that is
published for security testing. It is read-only outside a bounded run, and it
never names the model or exposes the deployment's settings.

- **Demo URL:** https://demo.kestrel.run.place
- **Access:** open the URL and select **Enter the demo** — no account or password is needed.

Start an assessment from the Agent page and watch each tool call stream back. The
findings that ship with the demo are seeded for illustration; a fresh run is real
and may honestly find nothing.

> **The hosted demo is a showcase, not the full tool.** It runs on a shared
> free-tier container: ephemeral storage (runs reset on redeploy), cold starts,
> one bounded run at a time, a 60-round / 2000-character run cap, hourly
> per-visitor and global budgets, a fixed target in scope and a read-only console
> outside the run. That is enough to see the real agent plan, call tools and bind
> evidence — it is not enough to run a real engagement.
>
> **For the full experience — any authorized target, long runs, multi-agent
> orchestration, MCP tools, browser sessions, persistent projects, exports, retests
> and no shared budgets — [self-host it](#quick-start).** A single Go binary (or
> Docker) on your own machine or server has no run cap, no fixed scope and keeps
> its database. What the demo enforces, and how to verify it, is documented in
> [docs/demo.md](docs/demo.md).

## Contents

- [What is Kestrel?](#what-is-kestrel)
- [Who it is for](#who-it-is-for)
- [What sets Kestrel apart](#what-sets-kestrel-apart)
- [Live results and benchmarks](#live-results-and-benchmarks)
- [Features at a glance](#features-at-a-glance)
- [Screenshots](#screenshots)
- [Quick start](#quick-start)
- [LLM configuration](#llm-configuration)
- [CI/CD and headless quality gate](#cicd-and-headless-quality-gate)
- [Eval self-test](#eval-self-test)
- [Architecture](#architecture)
- [Built-in tools](#built-in-tools)
- [System roles](#system-roles)
- [API reference](#api-reference)
- [Development](#development)
- [Configuration reference](#configuration-reference)
- [Documentation](#documentation)
- [FAQ](#faq)
- [Contributing](#contributing)
- [License](#license)
- [Disclaimers](#disclaimers)

## What is Kestrel?

Kestrel is a **self-hosted pentest workbench** built for authorized security
testing, bug bounty triage, AppSec reviews and continuous DevSecOps scanning. An
AI agent — single-agent, plan-execute or supervisor mode — drives the tools you
already use (through MCP servers or the shell), records what it did in an
append-only hash-chained audit log, binds findings to verbatim tool evidence,
and reports only what the evidence supports.

It is a single Go binary with an embedded React console and SQLite database, or
a Docker Compose deployment. Models are pluggable (any OpenAI-compatible
endpoint including Ollama's `/v1` API, or Anthropic's Messages API; there is no
offline stub provider), tool access is federated over MCP, and everything —
projects, assets, vulnerabilities, evidence, reports, workflows, playbooks and
threat models — stays on your infrastructure.

**Core properties:**

- **Evidence-bound findings** — every accepted finding can be tied to the exact
  tool output that produced it, content-addressed with SHA-256 and re-hashed on
  export.
- **Fail-closed scope and authorization** — an egress guard on Kestrel's HTTP
  transports (CIDR/domain allow-list, DNS pinning, cloud-metadata blocking), a
  static command-scope check for spawned tools, and optional authorization
  receipts bound to byte-exact scope terms. External CLIs and MCP servers open
  their own sockets, so hard isolation should add a network namespace or
  container egress policy.
- **Honest completeness** — every run is explicitly *complete* or *incomplete*
  with named reasons; a findings-free run is never silently reported as clean.
- **Audit-ready by construction** — immutable audit tables, external signed
  checkpoints, optional Ed25519 provenance signatures and one canonical report
  document behind every export format.

## Who it is for

- **Small security teams and independent pentesters** who need professional
  deliverables without a per-seat SaaS platform.
- **Consultants running recurring engagements** who need repeatable scope,
  evidence retention, retests and client-ready reports.
- **AppSec and DevSecOps engineers** who want SARIF/CEF/STIX gates in CI and a
  PR diff-scope entry point.
- **Bug bounty hunters and lab learners** who want an auditable agent workspace
  and bundled local vulnerable labs (OWASP Juice Shop, DVWA, WebGoat).
- **Security researchers** who want an AGPL-3.0, self-hosted, inspectable
  alternative to closed platforms.

**Use cases:** web application penetration tests, authenticated and API-focused
assessments, continuous CI/CD regression scans, retainer scan diffing, evidence
preservation for liability disputes, vulnerability management with SARIF export,
and teaching authorized testing in local labs.

## What sets Kestrel apart

- **Self-hosted single binary (or Docker)** — Go backend with embedded React SPA
  and SQLite; no mandatory cloud dependency or external database. Kestrel is a
  workbench that orchestrates your tools, not a bundled scanner suite — see
  [How Kestrel compares](docs/comparison.md) for where other agentic tools are
  ahead.
- **Verbatim tool evidence** — raw tool outputs, arguments, target IPs and exit
  codes are preserved, and accepted findings are bound to captured proof.
- **Fail-closed egress guard** — CIDR and domain scope enforced in Kestrel's Go
  HTTP transports, with DNS pinning and cloud IMDS (`169.254.169.254`) /
  link-local blocking by default; spawned CLI tools get a static argument
  scope check (see the scope note below for isolation guidance).
- **Cryptographic audit trail** — SHA-256 hash-chained operation ledger with
  immutable triggers, pinned-head verification, offline checkpoints and optional
  per-write Ed25519 provenance signatures.
- **Proof-gated findings** — high/critical claims must quote demonstrated impact
  from this run's tool output; blocked, unconfirmed, source-only and
  configuration-only claims are refused or capped at record time.
- **Standardized delivery** — one canonical, versioned report document drives
  OASIS SARIF 2.1.0, Markdown, printable PDF, HTML and deterministic JSON with
  CVSS/CWE mappings, so formats cannot drift apart.
- **Clean-room AGPL-3.0** — ideas reimplemented from public documentation, with
  no third-party source, prompts or assets; the boundary is recorded in
  [docs/attribution.md](docs/attribution.md).

## Live results and benchmarks

Kestrel publishes its evaluation record instead of a slogan. Read the full
method, caveats and raw files in [docs/benchmarks.md](docs/benchmarks.md).

| Evaluation | Scope | Result |
| --- | --- | --- |
| [Gin & Juice Shop blind baseline](benchmarks/ginandjuice/README.md) | 5 broad/class passes, answer key forbidden | **8 / 22** published entries; 12 of 14 findings independently reproduced, 2 false positives |
| [Gin & Juice Shop targeted gap closure](benchmarks/ginandjuice/README.md) | Fresh DB, 8 disclosed gap-driven passes | **21 / 22** published entries; 21 unique verified, 4 duplicates, 1 false positive |
| [Gin & Juice Shop blind head-to-head](benchmarks/ginandjuice/README.md#blind-head-to-head-2026-12-18) | One shared blind prompt, same hosted model channel/high reasoning effort, sequential runs | **Kestrel 6 / 22** (6 findings, precision 100%); anonymized reference agent 3 / 22 (3 findings, precision 100%); same run window, disclosed unpriced cost and token/request counts |
| [200-target read-only sweep](docs/live-evaluation-200-targets.md) | 200 production training URLs on 195 hostnames | **382 findings** — 14 critical, 63 high, 230 medium, 62 low, 13 informational; 382/382 captures re-hashed |
| [Ten-target breadth run](docs/live-evaluation-10-sites.md) | 10 published test apps, 20-call budget each | 33 findings across 10 targets; 2 critical, 11 high |
| [Deterministic capability corpus](docs/cli-reference.md#65-capability-benchmark-kestrel-bench) | Fixed in-repo import/dedupe fixtures | Precision/recall/F1 tracked against baseline; explicitly not a detection claim |

**Read the numbers honestly:** the 8/22 blind baseline is the recall figure to
quote when candidate classes are not given; the 21/22 run was prompted toward the
known gap list and demonstrates execution and proof once a class is named. The
one unmatched row, `/catalog/subscribe` reflected XSS, is recorded as a
**disputed published entry**: independent probes found JSON-only reflection, a
JSON response content type, escaped JSON strings and a client that uses
`textContent`; no script-execution or HTML sink was demonstrated, so it is not
claimed as a 22nd find. "Captured/verified" in the sweeps
means the stored bytes re-hash and (for the answer-key benchmark) were
independently re-tested live as recorded in the mapping — not that a human
manually reproduced every record. All reruns, timeouts and provider failures are
disclosed in the per-run write-ups.

## Features at a glance

- **AI orchestration** — single / plan-execute / supervisor modes, per-sub-agent
  model and effort tiering, run spend ceilings with sub-agent reserve, budget
  pause/resume, live steering and command blocking.
- **MCP tool federation** — built-in project/finding/evidence management tools,
  external MCP servers, per-role allowlists, generic tool dispatch and consumer
  skill packs.
- **Pentest workflow** — projects, assets, findings lifecycle, attack-chain DAGs,
  threat models, playbooks, workflows, batch tasks, an opt-in bounded surface
  crawler with a per-project discovery graph, an opt-in persistent per-task
  exploration graph and atomic intent queue (agent-stated coordination
  metadata, never proof/coverage), opt-in HITL interception policy with
  allow/deny argument rules, a bounded per-task turbo exception and a
  per-project target-scope gate with provenance and audited controls, opt-in
  passive HTTP technology
  fingerprinting (local-only capture analysis plus optional crawl hints),
  opt-in passive JavaScript capture analysis (redacted endpoint/source-map/
  secret-candidate leads from supplied or crawled scripts, no execution or
  network), opt-in passive JWT capture analysis (redacted header/claim
  inspection and lifetime/key-reference leads, no signature verification or
  network), opt-in local-only passive code diff review (redacted added-line
  leads from a supplied unified diff, no execution or repository access),
  opt-in local-only passive source scanning (closed rule catalog plus
  same-file taint-lite over a configured source tree, no execution or network,
  review leads only), and
  opt-in operation-level OpenAPI/Swagger inventory tied to the agent-reported
  coverage ledger with declaration review and deterministic test planning,
  opt-in propose-only auto-fix (unified diff applied only to a disposable
  sandboxed copy with optional allowlisted tests; never mutates the source
  tree or auto-applies/commits/pushes/merges; pending human review),
  optional container-backed per-run tool sandbox (`security.sandbox.backend:
  container`: `--network none`, read-only root, dropped capabilities,
  resource limits, scrubbed env; `required` fails closed, `auto` degrades
  honestly), opt-in local loopback-only MITM interception proxy
  (`mitm.enabled: false` by default; fail-closed scope guard, local CA key
  0600 never exposed, redacted bounded capture into the traffic log with
  source `mitm`, no MCP tool, refused in the hosted demo), opt-in authenticated
  bounded traffic ingest for caller-observed exchanges (`traffic.ingest_enabled`
  default off, `audit:write`, redacted/clipped, audited, refused in demo), and
  bundled local labs.
- **Evidence and audit** — SHA-256 finding evidence receipts, append-only
  audit log, external checkpoints, Ed25519 provenance signatures, test-object
  registry and reverse-order cleanup.
- **Agentic web testing** — live browser sessions with optional bounded
  network-activity capture for SPA/XHR/WebSocket traffic, authenticated cookie
  sessions, opt-in multi-identity access comparison for broken-access-control
  leads, OAST/Interactsh client, non-LLM verification oracle with
  class-aware differential/timing/OOB recipes, PoC retest replay and
  auto-remediation patches.
- **Reports and CI/CD** — canonical report JSON, Markdown, PDF, HTML permalinks,
  SARIF 2.1.0, CEF, STIX 2.1, evidence bundles, run browser, GitHub Action and
  GitLab CI.
- **Security and governance** — JWT + bcrypt auth, RBAC, HITL approvals,
  schema-validated config, unknown-key detection, fail-closed scope guard,
  engagement authorization receipts and hard budget caps.
- **Built to be operated** — TUI launcher, preflight checks, doctor, scan modes
  (`quick` / `standard` / `deep` / `diff`), MCP client wiring, SIEM exports,
  webhooks, email alerts and robot integrations.
- **Token-efficient agent runs** — Anthropic prompt-prefix caching, on-demand
  tool search, tool-output reduction/spill, context summarization and soft
  budgets, plus opt-in lossless tool-output optimization (ANSI stripping, JSON
  compaction, exact-duplicate collapse without changing stored evidence). See
  [lossless tool-output token optimization](docs/token-optimization.md).

The complete capability table — including knowledge base, C2 emulation, WebShell
management, wordlists, web search, trace search and every CLI operator tool —
is in [docs/features.md](docs/features.md). The command reference is in
[docs/cli-reference.md](docs/cli-reference.md).

## Screenshots

| Dashboard | Agent |
|-----------|-------|
| ![Dashboard](docs/screenshots/dashboard.png) | ![Agent](docs/screenshots/agent-chat.png) |

| Vulnerabilities | Audit Log |
|-----------------|-----------|
| ![Vulnerabilities](docs/screenshots/vulnerabilities.png) | ![Audit Log](docs/screenshots/audit-log.png) |

## Quick start

> The complete verified install, startup, TLS, Docker and upgrade guide is
> **[INSTALL.md](INSTALL.md)**.

### One-command demo (with OWASP Juice Shop target)

Spin up Kestrel with a pre-seeded test project, findings and direct admin login
in seconds:

```bash
# Option A: Docker Compose (Kestrel + live OWASP Juice Shop container)
docker compose -f docker-compose.demo.yml up

# Option B: run demo mode from a local build
./run.sh demo
# or with an already-built binary (flags must precede the bare subcommand):
./kestrel -config config.yaml --http demo
```

The demo seed forces plain HTTP on `:8080`, writes to `data/demo.db` when the
default database path is configured, and prints:

- **Target**: `http://localhost:3000` (`OWASP Juice Shop`; override with
  `KESTREL_DEMO_TARGET` / `KESTREL_DEMO_TARGET_NAME`)
- **Direct Web UI login**: `http://localhost:8080/?token=<admin_jwt>`
- **Credentials**: `admin` / `kestrel-demo-admin` (local demo only — never reuse)
- **Read-Only Report Share**: `http://localhost:8080/r/...`
- **Live Status Badge**: `http://localhost:8080/badge/proj-demo-juiceshop?token=...`

The seed itself needs no model, but agent runs require one: set
`KESTREL_DEMO_AI_KEY`, `KESTREL_DEMO_AI_BASE_URL` and
`KESTREL_DEMO_AI_MODEL` (plus optionally `KESTREL_DEMO_CHANNEL`, default `demo`)
before starting. Without them the shipped placeholder channel cannot call a
model. Demo mode still enforces its bounded posture (single server-side channel,
budgets, target-derived scope, read-only console outside a run).

### Prebuilt binaries and container image

Tagged releases publish native archives for Linux and macOS on `amd64` and
`arm64`, with per-archive SHA-256 files and a consolidated `SHA256SUMS`:

```bash
# Example: Linux amd64 (replace v2.3.0 with the current release tag)
curl -fLO https://github.com/AMG555/Kestrel/releases/download/v2.3.0/kestrel-v2.3.0-linux-amd64.tar.gz
curl -fLO https://github.com/AMG555/Kestrel/releases/download/v2.3.0/SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
mkdir kestrel && tar -xzf kestrel-v2.3.0-linux-amd64.tar.gz -C kestrel
cd kestrel
./kestrel-server -config config.yaml   # first run creates config.yaml (0600) from config.example.yaml
```

The archive contains `kestrel-server` (with the React SPA embedded),
`kestrel-mcp`, `config.example.yaml`, `README.md`, `INSTALL.md`, `LICENSE`,
`NOTICE`, `requirements.txt` and the bundled runtime resources (`agents/`,
`roles/`, `skills/`, `tools/`, `knowledge_base/`, `mcp-servers/` and
`plugins/`). Container images are published to GitHub Container Registry for the
same release tags:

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
`/opt/kestrel/config.yaml`. See [INSTALL.md](INSTALL.md#docker-and-docker-compose)
for bind-mount and local demo-compose details. Releases are built by
`.github/workflows/release.yml` on tag pushes (or a manual dispatch for an
existing tag); verify the checksum and read the release notes before upgrading.
See [docs/release-process.md](docs/release-process.md).

### Standard installation

```bash
# 1. Clone repository
git clone https://github.com/AMG555/Kestrel.git
cd Kestrel

# 2. Build single binary (React SPA is pre-built and embedded)
go build -o kestrel ./cmd/server

# 3. Run diagnostics (uses/creates config.yaml next to config.example.yaml)
go run ./cmd/server doctor

# 4. Run (shipped config enables HTTPS with an in-memory self-signed cert on :8080;
#    a missing config.yaml is created with mode 0600 and a generated JWT secret)
./kestrel -config config.yaml
# Plain HTTP instead:
./kestrel -config config.yaml --http
# Or use the helper script, which also handles rebuild detection:
./run.sh
```

Or with Docker:

```bash
docker compose up
```

**First login.** On first startup the terminal prints:

```
ADMIN SETUP REQUIRED
────────────────────────────────
  Username  admin
  Password  <auto-generated>

  ! Store this password securely. It is shown only once.
    Change it immediately after signing in.
```

Open the printed URL — by default `https://127.0.0.1:8080/` (or
`http://127.0.0.1:8080/` with `./run.sh --http` / `--http`). Accept the
self-signed TLS warning
(**Advanced → Continue**), then sign in with `admin` and the printed password.
You will be prompted to change it on first login. To force HTTPS with
`./kestrel --https`, or reset a forgotten password with
`./run.sh --reset-admin-password`, see [INSTALL.md](INSTALL.md).

### Local vulnerable lab (onboarding)

```bash
kestrel labs list
kestrel labs up juice-shop      # loopback-only, readiness-checked
kestrel labs scan juice-shop    # preflight + generated fail-closed scope
kestrel labs down juice-shop
```

## LLM configuration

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

## CI/CD and headless quality gate

### GitHub Action (`uses: AMG555/Kestrel@v1.0.0`)

The composite action in [`action.yml`](action.yml) exports findings already
stored in Kestrel as SARIF 2.1.0 and uploads them to GitHub Code Scanning,
failing the build when a finding meets `fail_on`. It is a **reporting / quality
gate**, not a scanner — the findings have to be in Kestrel first (via
`kestrel import` or agent runs). Pin to a release tag; use `./` to consume the
copy in your own checkout.

```yaml
- name: Kestrel Security Scan
  uses: AMG555/Kestrel@v1.0.0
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

## Architecture

```text
Kestrel/
├── cmd/server/             Entry point (consent gate, config, graceful shutdown)
├── cmd/mcp-stdio/          Standalone stdio MCP server for editor/agent clients
├── internal/
│   ├── agent/              ReAct loop — LLM-driven planning and tool use
│   ├── agentfinalizer/     Post-run cleanup and summary emission
│   ├── agentgraph/         Persisted run team + per-agent status (crash-resumable)
│   ├── apispec/            OpenAPI 3.x / Swagger 2.0 declared base-URL and operation inventory, declaration review and test planning
│   ├── app/                Gin router, TLS, system role seeding
│   ├── attackchain/        DAG builder — nodes, edges, risk scoring, SVG render, class templates + validated operator template registry
│   ├── audit/              Append-only audit service, failure throttle, sanitization
│   ├── authctx/            Request-scoped auth context helpers
│   ├── authsession/        One real login → saved cookie session; `-validate-auth` re-proves it; feeds tools via the auth-cookie placeholder
│   ├── bench/              Shipped capability benchmark — fixed corpora, deterministic stages, tracked results
│   ├── budget/             Per-run spend ceiling with a sub-agent reserve (keep budget to deliver)
│   ├── capability/         Tool capability sets + delegation ceiling (a child never exceeds its caller)
│   ├── confirm/            Adversarial claim confirmation/negotiation → confirmed | refuted | unresolved
│   ├── config/             YAML loader, config-relative paths, scoped ${VAR} expansion
│   ├── configschema/       Single JSON Schema for the config + value validation
│   ├── database/           SQLite (WAL) — all domain CRUD
│   ├── exploration/        Pure per-task exploration graph model (closed kinds/edges/anchors, intent lifecycle, bounds)
│   ├── dedupe/             Deterministic near-duplicate finding analysis (labels, never suppresses)
│   ├── einomcp/            Eino ADK MCP bridge
│   ├── forge/              Advisory → draft chain template, validated + human-reviewed (`kestrel forge`)
│   ├── gitdiff/            PR changed-files → served target URLs (`diff-scope`)
│   ├── handler/            HTTP handlers per domain (30+ route groups)
│   ├── interception/       Pure HITL approval policy rules, dangerous-tool list, TTL bounds and static scope-gate check
│   ├── hitl/               Human-in-the-loop approval queue and audit agent
│   ├── knowledge/          RAG pipeline (ingest, chunk, keyword/vector search)
│   ├── labs/               Bundled vulnerable lab catalog + compose/readiness/scope generation
│   ├── llm/                Provider plumbing for OpenAI-compatible and Anthropic Messages endpoints
│   ├── llmrec/             Deterministic record/replay of model HTTP traffic (offline tests)
│   ├── logger/             Structured zap logger with diagnostic file support
│   ├── mailbox/            Agent-to-agent message mailbox (closed kind/status, run-scoped)
│   ├── mcp/                Tool registry + built-in management tools + external federation
│   ├── mcpinstall/         MCP client config wiring (Claude Code/Desktop, Cursor)
│   ├── middleware/         Auth, audit context, security headers, rate-limit
│   ├── mitm/               Opt-in loopback-only HTTPS interception proxy with fail-closed guard and local CA
│   ├── monitor/            Run monitor, telemetry, task progress tracking
│   ├── multiagent/         Plan-Execute / Supervisor orchestration via Eino ADK; provider-failure classification
│   ├── netpace/            Outbound politeness governor (per-host token bucket, in-flight caps, 429 backoff)
│   ├── oob/                Native Interactsh client (register/listen/poll) behind the oracle's out-of-band rung
│   ├── pathguard/          Operator credential path deny list for file tools and shell
│   ├── openai/             OpenAI-compatible streaming client
│   ├── pdfreport/          Dependency-free, deterministic PDF report renderer
│   ├── playbook/           Named built-in workflow presets (`kestrel playbook`)
│   ├── preflight/          Validate-only readiness checks (config, datastore, credential, target reachability)
│   ├── project/            Project-scoped context injection
│   ├── provenance/         Ed25519 per-write audit provenance signatures + keyring
│   ├── publication/        Content-addressed, idempotent evidence-bundle publishing
│   ├── quiescence/         Run-level idle auto-complete watchdog (stalled vs complete)
│   ├── report/             Markdown / SARIF 2.1.0 report and deliverable generator
│   ├── reportcheckpoint/   Report-lineage checkpoints (manifest-digest + ancestor proofs)
│   ├── robot/              Alert bot integrations (WeChat, WeCom, DingTalk, Lark, Telegram, Slack)
│   ├── runbrowser/         Read exported run bundles off disk (verify + summarize; CI-run view)
│   ├── runbudget/          Live per-run budget guard registry — resume a pause-mode run parked at its ceiling
│   ├── runstate/           Assessment-completeness contract + coverage ledger
│   ├── scanmode/           Named scan-depth tiers (quick/standard/deep/diff) over run knobs
│   ├── security/           RBAC middleware, shell executor, task-scoped cleanup registry
│   ├── steering/           Live operator steering directives for a running scan
│   ├── termout/            Terminal output formatting and streaming
│   ├── threatmodel/        Threat-model store keyed by normalized target identity
│   ├── tui/                Dependency-free interactive launcher: pure menu model + thin raw-mode driver
│   ├── typesafe/           Generic type-safe helpers
│   ├── triage/             Cheap, deterministic, non-LLM false-positive / priority scorer
│   ├── untrusted/          Nonce-tagged framing of untrusted tool output (prompt-injection defense)
│   ├── vision/             Vision model client (image preprocessing, multi-provider)
│   └── workflow/           Graph-based workflow engine
└── web/
    ├── embed.go            //go:embed dist embed filesystem (embedded directly into binary)
    ├── dist/               Pre-compiled production React 18 SPA bundle
    └── src/                React 18 SPA source code
        ├── pages/          28 page components: Dashboard, Agent, Projects, AttackChain,
        │                              BatchTasks, Workflows, HITL, Conversations,
        │                              Assets, Vulns, Knowledge, Audit, Users, Roles,
        │                              Skills, Tools, LiveBrowser, Monitor, C2, OSINT,
        │                              Webshell, Terminal, Robots, ApiDocs, Settings,
        │                              Login, ChangePassword
        ├── App.jsx         Router + Auth context + Sidebar layout
        └── api.js          Typed fetch helpers + fetch-streamed agent runner
```

## Built-in tools

Kestrel ships built-in **management** tools — asset/vulnerability CRUD
(`create_asset`, `query_assets`, `record_vulnerability`, …), project facts, the
structured decision log (`record_decision`), knowledge-base search,
tool-execution control, batch tasks, the opt-in C2/WebShell tool sets, and the
workflow-preset and workspace-staging tools (`list_playbooks` / `get_playbook` /
`install_playbook`, `stage_workspace_file`) that give the agent the same reach as
the `kestrel playbook` and `kestrel stage` commands, and the content-addressed
finding evidence tools (`bind_finding_evidence` / `get_finding_evidence`). The
core process exposes **no built-in network reconnaissance or exploitation tools**;
those classes of capability are provided by **external tools registered through
MCP servers** (see `mcp-servers/` and the `tools/*.yaml` catalog).

> Exploitation, credential-dumping and remote-shell tool classes are
> **deliberately excluded** from the default tool set. The opt-in C2/WebShell
> emulation modules are disabled by default and exist for authorized red-team
> labs; additional tools can be registered via external MCP servers for
> authorized deployments.

## System roles

RBAC roles control platform permissions and data scope. The four built-in roles
are seeded on first start and cannot be edited or deleted; create custom roles
from the **Roles** page or the RBAC API.

| Role | Scope | Default capability |
|------|-------|--------------------|
| `admin` | `all` | Every known permission, including RBAC, configuration, terminal, audit management, and global definition writes |
| `operator` | `assigned` | Normal read/write/execute work; excludes RBAC, core configuration, terminal, audit management, external MCP execution, and several global definition writes |
| `auditor` | `all` | Read permissions across modules plus `audit:read`; no writes |
| `viewer` | `assigned` | Read-only access to authorized resources |

AI testing roles (`roles/*.yaml`, the `/api/roles` API) are separate: they
shape the agent prompt and may bind a workflow for role-based chat execution.
They are not authorization boundaries. See
[docs/rbac.md](docs/rbac.md) and [docs/workflow-graph.md](docs/workflow-graph.md).

## API reference

<details>
<summary>Click to expand the core API surface (full schemas at <code>/api-docs</code> and <code>/api/openapi/spec</code>)</summary>

```text
# Health (unauthenticated)
GET    /healthz
GET    /readyz

# Auth (under /api)
POST   /api/auth/login
POST   /api/auth/logout
POST   /api/auth/change-password
GET    /api/auth/me
GET    /api/auth/validate
POST   /api/auth/robot-binding-code
GET    /api/auth/robot-bindings
DELETE /api/auth/robot-bindings/:id

# System & monitoring
GET    /api/system/info
POST   /api/system/budget/resume
GET    /api/dashboard/stats
GET    /api/monitor
GET    /api/tool-executions
GET    /api/monitor/status
GET    /api/monitor/execution/:id
POST   /api/monitor/execution/:id/cancel
GET    /api/monitor/stats
GET    /api/storage/meta
GET    /api/storage/status
POST   /api/storage/cleanup

# Users, RBAC & AI roles
GET|POST           /api/users
GET|PUT|PATCH|DEL  /api/users/:id
GET|POST           /api/rbac/users
GET|PUT|DELETE     /api/rbac/users/:id
POST|DELETE        /api/rbac/users/:id/roles/:roleId
GET                /api/rbac/me
GET                /api/rbac/metadata
GET|POST           /api/rbac/roles
PUT|DELETE         /api/rbac/roles/:id
GET|POST           /api/rbac/resource-assignments
DELETE             /api/rbac/resource-assignments/:id
GET                /api/rbac/resources
GET|POST           /api/roles
GET|PUT|DELETE     /api/roles/:name

# Projects, facts & attack chains
GET|POST           /api/projects
GET|PUT|DELETE     /api/projects/:id
GET|POST           /api/projects/:id/facts
PUT|DELETE         /api/projects/:id/facts/:factId
GET                /api/projects/:id/test-objects
PATCH              /api/projects/:id/test-objects/:objectId
GET                /api/projects/:id/attack-chain
POST               /api/projects/:id/attack-chain/nodes
POST               /api/projects/:id/attack-chain/edges
GET                /api/projects/:id/fact-graph
GET                /api/attack-chain/templates
GET                /api/attack-chain/:conversationId
POST               /api/attack-chain/:conversationId/regenerate
POST               /api/attack-chain/:conversationId/apply-template

# Assets & vulnerabilities
GET                /api/assets
POST               /api/assets/import
GET                /api/assets/stats
PUT|DELETE         /api/assets/:id
GET|POST           /api/vulnerabilities
GET|PUT|DELETE     /api/vulnerabilities/:id
GET                /api/vulnerabilities/stats
GET                /api/vulnerabilities/export
GET                /api/vulnerabilities/export/sarif
GET                /api/vulnerabilities/:id/evidence

# Audit & traffic
GET                /api/audit/logs
GET                /api/audit/logs/:id
GET                /api/audit/logs/export
GET                /api/audit/summary
POST               /api/traffic/ingest
GET                /api/traffic
GET                /api/traffic/:id
POST               /api/traffic/:id/replay
DELETE             /api/traffic

# Tools, agent & chat
GET                /api/tools
GET                /api/tools/catalog
GET                /api/tools/catalog/:name
POST               /api/tools/:name/execute
POST               /api/eino-agent
POST               /api/eino-agent/stream
POST               /api/multi-agent
POST               /api/multi-agent/stream
GET|POST           /api/multi-agent/markdown-agents
PUT|DELETE         /api/multi-agent/markdown-agents/:filename
POST               /api/agent-loop/cancel
POST               /api/agent-loop/steer

# Conversations
GET|POST           /api/conversations
GET|PUT|DELETE     /api/conversations/:id
PUT                /api/conversations/:id/project
PUT                /api/conversations/:id/pinned
POST               /api/conversations/:id/delete-turn
GET                /api/conversations/:id/plan-tasks
GET                /api/usage/tokens

# Knowledge
GET|POST           /api/knowledge/items
GET|PUT|DELETE     /api/knowledge/items/:id
GET                /api/knowledge/categories
GET                /api/knowledge/index-status
POST               /api/knowledge/index
POST               /api/knowledge/scan
POST               /api/knowledge/search
GET                /api/knowledge/stats
GET                /api/knowledge/retrieval-logs

# Batch tasks
GET|POST           /api/batch-tasks
GET|DELETE         /api/batch-tasks/:queueId
POST               /api/batch-tasks/:queueId/start|rerun|pause
PUT                /api/batch-tasks/:queueId/metadata|schedule|schedule-enabled
POST               /api/batch-tasks/:queueId/tasks
PUT|DELETE         /api/batch-tasks/:queueId/tasks/:taskId
POST               /api/batch-tasks/:queueId/tasks/:taskId/run

# HITL
GET                /api/hitl/pending
GET                /api/hitl/logs
GET|DELETE         /api/hitl/logs/:id
POST               /api/hitl/decision
POST               /api/hitl/dismiss
GET                /api/hitl/config/:conversationId
PUT                /api/hitl/config
GET|PUT|POST       /api/hitl/tool-whitelist
GET|PUT            /api/hitl/default-config
GET|PUT            /api/hitl/default-reviewer
GET|PUT            /api/hitl/turbo
GET|PUT            /api/hitl/audit-strategy

# Configuration, robots & external MCP
GET|PUT            /api/config
POST               /api/config/apply
POST               /api/config/test-openai|test-typesafe|test-vision|list-models
GET|PUT            /api/tool-guard
POST               /api/tool-guard/test
GET|PUT            /api/robots/config
POST               /api/robots/test
GET                /api/robot/wechat/status
POST               /api/robot/wechat/qrcode
GET                /api/robot/wechat/qrcode/status
POST               /api/robot/wechat/qrcode/verify
GET                /api/external-mcp
GET|PUT|DELETE     /api/external-mcp/:name
POST               /api/external-mcp/:name/start|stop
GET                /api/external-mcp/stats

# Workflows (definition, runs, packages)
GET|POST           /api/workflows
GET|PUT|DELETE     /api/workflows/:id
POST               /api/workflows/validate
POST               /api/workflows/dry-run
POST               /api/workflows/generate-draft
GET                /api/workflows/runs/pending
GET                /api/workflows/runs/:runId
GET                /api/workflows/runs/:runId/replay
POST               /api/workflows/runs/:runId/resume
GET                /api/workflows/:id/package
POST               /api/workflow-package-inspections
GET                /api/workflow-package-inspections/:inspectionId
POST               /api/workflow-package-imports
GET                /api/workflow-package-imports/:importId
```

</details>

See [docs/api-reference.md](docs/api-reference.md) and
[docs/api-recipes.md](docs/api-recipes.md) for authentication, streaming and
complete request/response examples.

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

## Configuration reference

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

Full reference: [`config.example.yaml`](config.example.yaml) and
[docs/configuration.md](docs/configuration.md). New safety/behaviour switches
default to off unless explicitly enabled by an operator (or by the demo
posture).

## Documentation

- **[Install and Run Guide](INSTALL.md)** — verified source, prebuilt, Docker, TLS, login and upgrade steps
- **[Documentation home](docs/README.md)** — guided map of every guide
- [FAQ](docs/faq.md) — licensing, demo limits, evidence proof, authenticated testing, CI
- [How Kestrel compares](docs/comparison.md) — SaaS, scripts + LLM, other agentic tools
- [Features](docs/features.md) — full capability inventory
- [CLI Command Reference](docs/cli-reference.md) — all operator commands and flags
- [Benchmarks and live evaluation](docs/benchmarks.md) — results, raw data and caveats
- [Security Model](docs/security-model.md) · [Security Hardening](docs/security-hardening.md) · [Deployment](docs/deployment.md)
- [Configuration](docs/configuration.md) · [API Reference](docs/api-reference.md) · [API Inventory, Review & Test Planning](docs/api-testing.md) · [Task Exploration Graph](docs/exploration.md) · [HITL Interception Policy](docs/interception.md) · [Passive Technology Fingerprinting](docs/tech-fingerprinting.md) · [Passive JavaScript Capture Analysis](docs/js-analysis.md) · [Passive JWT Capture Analysis](docs/jwt-analysis.md) · [Passive Code Diff Review](docs/code-review.md) · [Passive Source Scan](docs/sast.md) · [Propose-Only Auto-Fix](docs/autofix.md) · [Local MITM Proxy](docs/mitm.md) · [Lossless Tool-Output Token Optimization](docs/token-optimization.md) · [MCP Federation](docs/mcp-federation.md)
- [Finding Evidence](docs/finding-evidence.md) · [Architecture](docs/architecture.md) · [Attribution & Licensing](docs/attribution.md)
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

**How does Kestrel prove a finding?** `record_vulnerability` refuses evidence
not found in this run's tool output, binds the capture as a SHA-256 receipt, and
blocks or caps claims that admit blocked, unconfirmed, source-only or
configuration-only validation. `kestrel verify` adds a non-LLM
differential/timing/OAST oracle. See [docs/finding-evidence.md](docs/finding-evidence.md).

**Can Kestrel test authenticated apps and integrate with CI?** Yes — save a
cookie session with `kestrel auth login`, feed it to web tools, and gate CI with
SARIF 2.1.0 (exit codes 0/2/3), CEF/STIX exports or the included GitHub Action.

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
