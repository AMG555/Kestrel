# Deployment Guide


Kestrel can run as a local testing tool, an internal team service, or a production red-team platform. Treat it as a high-privilege security system: it can execute commands, call MCP tools, manage WebShell connections, and optionally run C2 listeners.

## Prerequisites

- Go for source runs and binary builds.
- Python for some MCP servers and tool scripts.
- SQLite files under `data/`; no external DB is required by default.
- Actual security tools installed in PATH. YAML files under `tools/` only describe commands.
- At least one `ai.channels` entry. Use `provider: openai_compatible` for OpenAI-compatible endpoints, or `provider: claude` for Eino's native Claude component.

Important persistent paths:

```text
config.yaml
data/
tools/
roles/
skills/
agents/
knowledge_base/
chat_uploads/
```

Back these up before upgrades.

## Startup Modes

Prebuilt release binaries and container image:

```bash
# Download a release archive and verify it against the published SHA256SUMS
# (filenames: kestrel-<tag>-<os>-<arch>.tar.gz for linux/darwin amd64/arm64)
sha256sum -c SHA256SUMS --ignore-missing
tar -xzf kestrel-v2.4.0-linux-amd64.tar.gz
cp config.example.yaml config.yaml
./kestrel-server --config config.yaml

# Or pull the container image published for the release tag
docker pull ghcr.io/amg555/kestrel:2.4.0
```

Each archive contains `kestrel-server`, the stdio MCP binary `kestrel-mcp`,
`config.example.yaml`, `README.md`, `INSTALL.md`, `LICENSE`, `NOTICE` and the
bundled runtime resources (`agents/`, `roles/`, `skills/`, `tools/`,
`knowledge_base/`, `mcp-servers/`, `plugins/` and `requirements.txt`).
Release archives, seed configuration and images are produced by the
tag-triggered release workflow; see [release-process.md](release-process.md) and
[INSTALL.md](../INSTALL.md).

Local quick start:

```bash
chmod +x run.sh && ./run.sh
```

`run.sh` is the most common startup path for local use, development, small temporary internal deployments, and quick post-upgrade verification. It builds the Go server, allows a missing `config.yaml` to be seeded from `config.example.yaml` and follows the shipped HTTPS self-signed defaults unless `--http` is passed. See [INSTALL.md](../INSTALL.md) for every mode.

For long-running service, boot-time startup, managed logs, and crash recovery, prefer a binary managed by systemd.

Source run:

```bash
go run ./cmd/server --config config.yaml
```

Binary build:

```bash
go build -o kestrel ./cmd/server
./kestrel --config config.yaml
```

The binary embeds the React SPA from `web/dist` at build time, so no runtime
`web/templates/` or `web/static/` directory is needed. It does need the runtime
resource directories (`agents/`, `roles/`, `skills/`, `tools/`, `knowledge_base/`)
next to the config or at the paths configured in `config.yaml`.

## HTTPS and Reverse Proxy

For local testing, self-signed HTTPS is acceptable:

```yaml
server:
  tls_enabled: true
  tls_auto_self_sign: true
```

For production, use real certificates or terminate TLS at a reverse proxy. If the proxy terminates TLS and forwards HTTP to the app, avoid enabling app-side TLS on the same upstream unless `proxy_pass` uses HTTPS.

Nginx must not buffer SSE:

```nginx
proxy_buffering off;
proxy_http_version 1.1;
proxy_set_header Upgrade $http_upgrade;
proxy_set_header Connection "upgrade";
```

## Deployment Decision Table

| Scenario | Recommended setup | Key settings | Avoid |
| --- | --- | --- | --- |
| Personal testing | `./run.sh` + self-signed HTTPS | `tls_auto_self_sign: true` | Public exposure |
| Internal team | Binary + systemd + internal HTTPS | strong password, audit, backup, IP restrictions | Shared weak password |
| Production red-team platform | Reverse proxy + dedicated OS user + log collection | real certs, proxy auth, C2 only when needed | Direct public admin UI |
| Chat/KB only | Disable C2, unnecessary MCP and Web terminal | `c2.enabled: false`, `security.terminal_disabled: true`, `external_mcp_enable: false` on unused servers | All tools enabled by default |
| Tool automation | Isolated workspace + HITL | `workspace_root_dir`, `hitl`, `monitor` | Shell tools globally allowlisted |

## Acceptance Checklist

After startup:

1. Open `/` and verify no HTTP/HTTPS redirect loop (the shipped config serves
   HTTPS with a self-signed certificate on `:8080`; a plain HTTP request on the
   same port should return `308` to HTTPS).
2. Login and validate `/api/auth/validate`.
3. Check model channel configuration with `kestrel doctor` or
   `POST /api/config/test-openai` (there is no "model test" form in Settings).
4. Check tool list and schemas.
5. If KB is enabled, check index status.
6. If external MCP is enabled, verify connection and tool visibility; `kestrel doctor` External MCP Readiness reports configured/enabled/disabled counts and local prerequisite issues without dialing servers.
7. If C2 is enabled, start and stop a test listener only in an authorized network.
8. Check audit logs for login, Web terminal sessions and config activity; set `security.terminal_disabled: true` if interactive shell access is not required.

## Runtime File Layers

- Replaceable: binary (contains the embedded SPA), docs/resources.
- Preserve: `config.yaml`, `data/`, `log/`, custom tools/roles/skills/agents, `knowledge_base`, uploads.
- Cleanup candidates: checkpoints, temporary workspaces, stale payloads, old tool execution records.

## Source Anchors

- App wiring and routes: `internal/app/app.go`
- TLS bootstrap: `internal/app/main_server_tls.go`
- HTTP to HTTPS redirect: `internal/app/main_server_http_redirect.go`
- Config structs: `internal/config/config.go`
- Config apply: `internal/handler/config.go`
