# Release Process


Use this guide for maintainers and operators preparing upgrades or releases.

## Pre-Release Checklist

- README and docs updated (including [INSTALL.md](../INSTALL.md) for startup/install changes).
- `config.yaml` sample includes new fields.
- OpenAPI includes new endpoints.
- frontend text reviewed; update translations only if a frontend i18n layer exists.
- Security docs updated for high-risk capabilities.

## Release Risk Tiers

| Change | Risk | Must test |
| --- | --- | --- |
| Docs/assets | low | links/rendering |
| Frontend | medium | login, page states, API errors |
| Handler/API | medium | OpenAPI, auth, errors |
| Config struct | high | old config compatibility, ApplyConfig |
| DB schema | high | old DB migration, rollback |
| Agent/MCP/HITL | high | tools, approvals, streaming |
| C2/WebShell/Terminal | critical | authorized lab, audit, disable switch |

Release notes should call out risk, not just features.

## Config Compatibility

New fields should:

- have safe defaults;
- allow old configs to start;
- be documented in sample `config.yaml`;
- not cause config API writes (`PUT /api/config`) to delete unknown fields;
- be tested via restart and hot-apply paths.

Avoid default-enabling high-risk capabilities.

## Database Changes

SQLite migrations must be:

- compatible with old versions;
- idempotent after interruption;
- careful with nullable/default fields;
- mindful of large indexes and locks;
- documented with backup instructions.

## Release Automation

`.github/workflows/release.yml` runs on `v*` tag pushes (and on manual dispatch
for an existing tag, after CI is green). It:

1. Builds the CGO server and static stdio MCP binaries natively for Linux and
   macOS on `amd64` and `arm64`, archives each with `config.example.yaml`,
   `README.md`, `INSTALL.md`, `LICENSE`, `NOTICE` and the bundled runtime resources
   (`agents/`, `roles/`, `skills/`, `tools/`, `knowledge_base/`,
   `mcp-servers/`, `plugins/`, `requirements.txt`), and emits per-archive
   `.sha256` files plus a consolidated `SHA256SUMS` manifest.
2. Creates or updates the GitHub Release and uploads those assets (the job has
   `contents: write` through the workflow's `GITHUB_TOKEN`).
3. Builds the multi-stage `Dockerfile` and pushes
   `ghcr.io/amg555/kestrel:<version>`, `:<major>.<minor>` and `:latest` tags
   (the image `<version>` omits the leading `v`, e.g. `2.4.0`)
   (the job has `packages: write`).

Keep version references aligned before tagging: `config.example.yaml`,
`CITATION.cff`, `web/package.json`, `web/package-lock.json`, the
`softwareVersion`/`dateModified` JSON-LD in `web/index.html` and
`web/dist/index.html`, and the release tag examples in `README.md`,
`INSTALL.md`, `docs/deployment.md`, this guide and
`.github/workflows/release.yml`. If docs changed, regenerate and sync
`llms*.txt` (repository root, `web/public/` and `web/dist/`). Do not tag until
the CI quality gate is green. The workflow does not sign binaries or images; if
a deployment needs provenance beyond SHA-256 checksums, add signing as a
separate step.

Manual republish of an existing tag:

```bash
gh workflow run release.yml -f tag=v2.4.0
```

## Build and Test

```bash
go test ./internal/...
go test ./cmd/...
go build -o kestrel ./cmd/server
cd web && npm test && npm run build
```

Manual smoke:

```text
login -> model test -> new chat -> tools -> HITL -> KB -> external MCP -> C2 enable/disable
```

## Rollback

Restore binary/code, `config.yaml`, and `data/` together. If a new version changed DB schema, replacing only the binary is not a reliable rollback.
