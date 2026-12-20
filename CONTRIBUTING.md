# Contributing to Kestrel

Thank you for your interest. This document describes how to contribute code, report issues, and understand the project's scope constraints.

---

## Scope constraint (non-negotiable)

Kestrel is scoped to **governance, workflow, and recon** operations only.

The following tool classes are **explicitly excluded** from the default recipe set and must never be added to built-in MCP tools, agent prompts, or workflow templates:

- Exploitation frameworks (remote code execution, privilege escalation)
- Credential dumping or pass-the-hash tooling
- Remote-shell / command-and-control (C2) infrastructure
- WebShell generation or deployment
- Automated exploit chaining

If you need higher-risk tool classes for a specific authorised deployment, that is a deliberate per-deployment decision made with your own controls in place — not something contributed to this repository.

---

## Development setup

```bash
# Backend
go build ./...

# Full test suite (requires CGO + a C compiler for SQLite tests)
CGO_ENABLED=1 go test ./...

# Without CGO — database-backed and Unix-shell tests will fail;
# all other logic tests still run
go test ./...

# Frontend
cd web
npm install
npm run dev    # dev server with HMR at http://localhost:5173
npm run build  # production build → web/dist/
```

### Configuration

Copy `config.example.yaml` to `config.yaml` and adjust (the server can also create it on first start with mode `0600`). Secrets are read from specific documented keys/environment paths: `JWT_SECRET` for an empty `auth.jwt_secret`; `OPENAI_API_KEY` / `ANTHROPIC_API_KEY` at request time when a `<provider>:` model prefix selects the dialect and `api_key` is empty; and `${VAR}` expansion only in `external_mcp` string fields and `identity_testing` profile headers. Generic `${VAR}` placeholders are not expanded across arbitrary config fields.

### Running locally

```bash
./run.sh                     # build + start; follows config.yaml (shipped default: HTTPS self-signed on :8080)
go run ./cmd/server          # same config behavior; creates config.yaml if missing
go run ./cmd/server --http   # plain HTTP on :8080
go run ./cmd/server --https  # force HTTPS (configured cert/key, else self-signed)
```

On first start, the one-time admin credentials are printed to stdout; change them immediately. Flags must precede a bare subcommand (`doctor`, `demo`, `eval`). See [INSTALL.md](INSTALL.md) for the complete startup, TLS, reset-password and Docker guide.

---

## Project structure

```
cmd/server/         — entry point (consent gate, config, graceful shutdown)
internal/
  app/              — Gin router, TLS, system seeding
  agent/            — single/plan-execute/supervisor runner
  auth/             — JWT + bcrypt + session management
  config/           — YAML loader, config-relative paths, scoped ${VAR} expansion
  database/         — SQLite CRUD (WAL mode)
  handler/          — HTTP handlers per domain
  knowledge/        — RAG scaffold (ingest, chunk, search)
  logger/           — zap logger setup
  mcp/              — MCP registry, worker pool, built-in management tools
  middleware/        — auth, audit context, password-change guard
  workflow/         — graph-based workflow engine
web/
  src/pages/        — React 18 SPA pages
  src/api.js        — typed fetch wrapper
```

---

## Conventions

- **Go**: `gofmt`, `go vet`, standard library preferred over heavy deps
- **Lint**: CI runs `golangci-lint` **v1.64.8** (the `.golangci.yml` v1 config format; v2 rejects it). Reproduce it before pushing with the Go toolchain CI pins, so the linter can read the project's export data:
  ```bash
  GOTOOLCHAIN=go1.26.0 golangci-lint run --new-from-rev=<base> ./... --timeout=5m
  ```
  The lint job only inspects lines changed since the base revision, so pass the commit you branched from (or `HEAD~1` for a single-commit push).
- **Commits**: conventional commits — `feat:`, `fix:`, `chore:`, `docs:`, `test:`
- **New DB tables**: add DDL in `internal/database/schema.go`, CRUD in a matching `<domain>.go` file
- **Tests**: each new package should have at minimum a smoke test
- **No audit-log mutation**: the `audit_logs` table is append-only — never add UPDATE/DELETE paths for it

---

## Pull request checklist

- [ ] `go build ./...` passes with no warnings
- [ ] `go vet ./...` passes clean
- [ ] `GOTOOLCHAIN=go1.26.0 golangci-lint run --new-from-rev=<base> ./...` reports no issues (v1.64.8, matching CI)
- [ ] `CGO_ENABLED=1 go test ./...` passes (requires gcc; CI enforces this on Linux)
- [ ] `npm run build` (in `web/`) produces no errors
- [ ] No new dependencies added without justification in the PR description
- [ ] `CHANGELOG.md` updated under `[Unreleased]`
- [ ] No exploitation, C2, credential-dumping, or WebShell tooling introduced
- [ ] Any borrowed idea, text, code or asset is cleared against [docs/attribution.md](docs/attribution.md): other projects' source is not copied into this AGPL-3.0 tree; reimplement ideas clean-room
- [ ] The logo and brand assets in `web/public/` are used unmodified; derivatives are new files

---

## Reporting issues

Open a GitHub issue describing:

1. What you expected to happen
2. What actually happened
3. Steps to reproduce
4. Go version, OS, SQLite driver version

Security-sensitive findings: do not open a public issue. Email the maintainer directly or use GitHub's private security-advisory feature.
