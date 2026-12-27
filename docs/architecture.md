# Architecture


Kestrel is a single Go Web application with a static frontend, SQLite persistence, Agent orchestration, MCP tooling, workflow graphs, knowledge retrieval, and optional C2/WebShell subsystems.

## Overview

```mermaid
flowchart LR
    U["Web / Robot / API"] --> R["Gin Router"]
    R --> H["Handlers"]
    H --> DB["SQLite"]
    H --> A["Agent / Multi-Agent"]
    A --> M["MCP Server"]
    M --> T["Built-in / YAML / Skill tools"]
    M --> EM["External MCP"]
    A --> K["Knowledge Retrieval"]
    H --> W["Workflow Runtime"]
    H --> C2["C2"]
    H --> WS["WebShell"]
    H --> AU["Audit / Monitor"]
```

## Request Path

For `/api/eino-agent/stream`:

1. Gin route enters auth middleware.
2. Handler parses message, conversation, role, uploads, and WebShell context.
3. Agent builds model input: history, role prompt, project facts, tools.
4. Eino Runner calls the model.
5. Tool requests go through MCP.
6. HITL may interrupt before execution.
7. Tool results are saved to process details and monitoring.
8. Model continues and produces final text.
9. SSE streams progress and deltas to the browser.
10. Conversation and process details persist to SQLite.

This explains why a failure may live in auth, config, model, MCP, HITL, DB, SSE, or frontend rendering.

## Cross-Cutting Modules

- Project facts are injected into Agent context.
- HITL sits before tool execution.
- Monitor records tool execution and supports cancellation/review.
- Audit records platform management actions.
- Tool search controls what tools the model can currently see.
- Every report renderer (Markdown, SARIF, HTML share, printable PDF, evidence bundle) reads one canonical document (`internal/report/document.go`), so a severity count or verdict cannot differ between formats.
- Findings are read and written through one store interface (`internal/findingstore`). The durable SQLite store is the source of truth; `findings.cache: true` puts an in-process hot backend in front of it for repeated reads, but every write goes to SQLite first and drops the hot backend, and any read whose answer a finding write would not invalidate (a scoped or task-scoped read) is left to the durable store.
- Each run's tools are given an ephemeral working directory and, on Linux, a read-only filesystem confinement (`internal/toolsandbox`). The per-run `ProcessScope` applies it at the shell choke point by re-executing the server binary as a hidden helper (`__kestrel_tool_sandbox`) that applies a Landlock path-beneath ruleset and `exec`s the real tool in place, so the confinement covers the whole process subtree and the process id is unchanged. Off by default (`security.sandbox.mode`). An optional container backend (`security.sandbox.backend: container`) instead runs each command in a throwaway Docker/Podman container with `--network none`, a read-only root, all capabilities dropped, no-new-privileges, resource limits and a scrubbed environment; `required` mode fails closed at start-up when the runtime or daemon is unavailable or the local image is missing (start-up probes `image inspect`) and refuses commands started outside a managed per-run `ProcessScope`, while `auto` degrades honestly to the host-process sandbox.
- An optional local MITM proxy (`internal/mitm`, off by default, self-hosted only) runs on loopback only, fails closed without an allowlist or scope file, validates and pins DNS resolutions, always blocks cloud metadata, generates a local CA with a 0600 private key kept out of APIs/captures, intercepts HTTP/1.1 and HTTP/2, tunnels WebSockets, and records bounded redacted exchanges into the traffic store with source `mitm`. Hosted demo mode refuses to start it and denies its routes.
- An optional per-task exploration graph (`internal/exploration` pure model + `internal/database/exploration.go` + opt-in `internal/app/exploration_tools.go`, `exploration.enabled` default off) persists agent-stated goal/intent/fact/finding/hint nodes with closed lineage edges and anchors to project-owned resources, scoped to project + conversation with transactional per-project caps, an atomic claim/complete/release intent queue and optional claim lease expiry (`exploration.claim_lease_seconds`, default 0 off). Intents may declare bounded `blocked_by`, `any_of` and `required_fact_keys` prerequisites validated against existing same-task intents and same-project project facts; readiness, transitive invalidation when a required fact is deprecated or deleted, and the ready frontier are pure derived state evaluated from the full task graph and current fact confidence states on every read/claim (stored outcomes are never rewritten), and claims only select ready pending intents. It is coordination metadata only, never proof/findings/coverage, and is not registered in hosted demo mode.
- An optional interception policy layer (`internal/interception` pure compile/evaluate/scope-check + `internal/handler/hitl_interception.go`, `interception.enabled` default off) runs only after existing HITL already requires approval: deny rules win over allow rules, the per-project scope gate runs before allow/turbo and fails closed, and per-task turbo is TTL-bounded and excludes dangerous tools. Decisions are terminal `hitl_interrupts` rows with `decided_by` provenance; turbo/scope-gate state lives in `hitl_turbo_states`/`project_scope_gates`; control APIs reuse RBAC and resource access, audit every flip and are denied in hosted demo mode.
- The outbound traffic store has an optional authenticated ingest route (`POST /api/traffic/ingest`, `traffic.ingest_enabled` default off, `audit:write`) backed by `internal/traffic.NormalizeIngest`: bounded atomic batches validated, redacted and clipped before storage, audited, fail-closed when disabled and denied in hosted demo mode. A separate default-off browser bridge (`browser.network_capture_to_traffic`) explicitly copies completed/failed captured browser metadata into the same store with source `browser` through `browser_export_network` and `POST /api/browser/:id/network/export` (`browser:control` + `audit:write`, metadata only, demo refused); it never captures headers/bodies or replays requests.

These are not just pages; they affect many runtime paths.

## Complexity Hotspots

- `internal/app/app.go`: service construction and route wiring.
- `internal/handler/config.go`: hot application of config across model, KB, C2, robot, MCP.
- `internal/multiagent/`: streaming, retry, summarization, middleware, tools.
- `internal/security/`: auth and shell execution boundary.
- `internal/database/`: SQLite schema compatibility.

## Design Trade-Offs

The project uses a single Go service, static frontend, and SQLite to keep deployment simple. The trade-offs:

- multi-instance scale is not automatic;
- runtime files must be backed up carefully;
- high-privilege tools and admin UI live in one process, so deployment isolation matters.

## Source Anchors

- App wiring: `internal/app/app.go`
- Handlers: `internal/handler/`
- Multi-agent: `internal/multiagent/`
- MCP: `internal/mcp/`
- DB: `internal/database/`
- Report document (one projection behind every renderer): `internal/report/document.go` (`kestrel.report/v1`)
- Tool sandbox (ephemeral per-run directory + Landlock read-only confinement): `internal/toolsandbox/`
- Local MITM proxy (loopback-only, fail-closed guard, local CA, bounded capture): `internal/mitm/`
- Task exploration graph (pure model + opt-in MCP tools): `internal/exploration/`, `internal/database/exploration.go`, `internal/app/exploration_tools.go`
- HITL interception policy, turbo and scope gate: `internal/interception/`, `internal/handler/hitl_interception.go`, `internal/database/interception.go`
- Traffic recorder and authenticated ingest normalization: `internal/traffic/`, `internal/handler/traffic.go`
