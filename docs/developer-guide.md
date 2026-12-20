# Developer Guide


This guide is for contributors extending Kestrel. The project is a Go single-service application with an embedded React SPA, SQLite persistence, Agent/MCP orchestration, and optional high-risk security subsystems.

See [INSTALL.md](../INSTALL.md) for the verified install and run guide.

## Project Layout

```text
cmd/server/              service entrypoint
cmd/mcp-stdio/           standalone stdio MCP binary
cmd/llmsgen/             docs index generator (llms.txt / llms-full.txt)
internal/                Go packages (app wiring, handlers, database, security, MCP, agent, workflows, ...)
web/src/                 React 18 SPA source (pages/, App.jsx, api.js, lib/)
web/dist/                built SPA bundle — embedded into the Go binary via web/embed.go
web/public/              static public assets copied by Vite
web/embed.go             //go:embed all:dist
tools/                   YAML command tools
roles/                   role YAML
agents/                  multi-agent Markdown definitions
skills/                  Agent Skills
knowledge_base/          bundled knowledge-base documents
docs/                    documentation
```

## Development Startup

```bash
go run ./cmd/server -config config.yaml
```

The server follows `config.yaml` and the shipped defaults enable HTTPS with an
in-memory self-signed certificate on `:8080` (creating a missing `config.yaml`
and JWT secret on first start). Use `--http` for plain HTTP, or `./run.sh` to
build and start with rebuild detection. Flags must precede a bare subcommand
such as `doctor` or `demo`.

The SPA is embedded at compile time. After editing files under `web/src/`, run
`cd web && npm run build` (outputs to `web/dist/`) and rebuild the Go binary so
the new bundle is embedded. `npm run dev` runs Vite with HMR on `:5173` for UI
work; a browser refresh alone does not update a Go-served binary.

## Adding a Business Module

Do not add only a handler. A complete module usually needs:

1. Data model and SQLite migration.
2. Handler: parameters, errors, pagination/filtering.
3. Audit: management actions.
4. Monitor: long-running execution state.
5. MCP: whether Agents should call it.
6. HITL: approval boundary for MCP tools.
7. OpenAPI: update `/api/openapi/spec`.
8. Frontend: loading, empty and error states (the console is English-only today).
9. Tests: DB, handler, edge cases.
10. Docs: config, usage, troubleshooting, safety impact.

Missing one of these usually becomes a later usability or safety bug.

## Error Response Design

Prefer stable JSON:

```json
{
  "error": "machine_readable_code",
  "message": "human-readable explanation"
}
```

Frontend needs stable fields, users need actionable messages, and logs need detailed internal errors.

## Long-Running Tasks

For scanning, indexing, batch tasks, C2, or external operations, answer:

- Can it be cancelled?
- Can progress be queried?
- Can it be retried?
- Where is the result stored?
- Does state survive page refresh?
- Does it block the HTTP request?

If not, use task tables, event streams, or monitoring.

## Extending Tools

Prefer `tools/*.yaml` for command tools. Use Go built-in tools when the tool needs internal state or structured integration.

Built-in tools should define clear input schemas, handle timeouts and errors, and respect HITL for risky actions.

## Frontend Changes

Use the helpers in `web/src/api.js` and the CSS tokens in `web/src/index.css`. The console is English-only today; if an i18n layer is added later, follow [Frontend i18n](frontend-i18n.md).

Avoid putting secrets or provider keys in frontend code.

## Test Priority

High-value tests:

- config hot-apply;
- HITL branches;
- shell timeout/no-output;
- external MCP recovery;
- KB indexing and post-processing;
- WebShell OS/encoding detection;
- SQLite migration compatibility.

## Source Anchors

- App wiring: `internal/app/app.go`
- Config apply: `internal/handler/config.go`
- OpenAPI: `internal/handler/openapi.go`
- Tool executor: `internal/security/executor.go`
- Skill package: `internal/skillpackage/`
