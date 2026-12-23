# Install and Run Kestrel

This is the verified guide for installing, starting and operating Kestrel. For
the capability overview see [README.md](README.md); for every configuration key
see [`config.example.yaml`](config.example.yaml) and
[docs/configuration.md](docs/configuration.md).

> **Authorized use only.** Kestrel drives security tools and an AI agent. Use it
> only on systems you own or are explicitly authorized to test. The bundled labs
> and the hosted demo are deliberately vulnerable test targets; the server-side
> scope guard is a safety boundary, not permission to probe third parties.

## Before you install

| Option | Best for | What you get |
| --- | --- | --- |
| **Hosted demo** | Trying the workflow before installing | Bounded shared showcase at <https://demo.kestrel.run.place> (open it and select **Enter the demo**). It has one fixed target, ephemeral storage, a read-only console outside a run and hourly budgets. It is **not** the full tool. |
| **Source run** | Development, evaluation, a quick self-hosted instance | `./run.sh` builds `./cmd/server` and starts the full server with embedded UI. |
| **Prebuilt archive** | Installing without a Go toolchain | Native `kestrel-server` + `kestrel-mcp` binaries, config example and runtime resources, verified with `SHA256SUMS`. |
| **Docker / Compose** | Repeatable deployment | Self-contained image with tools, Python helpers, a non-root user and persistent named volumes. |

The hosted demo is described in [docs/demo.md](docs/demo.md). Self-hosting is
the full tool: any authorized target, your own model channel and tools,
persistent projects, long runs and full exports.

## Prerequisites

### Source run and builds

- **Go 1.26+** (the module declares `go 1.26.0`).
- **A C compiler** (`gcc`, `clang` or `cc`) with CGO enabled — the SQLite driver
  requires CGO. Do not set `CGO_ENABLED=0` for server builds or tests.
- **Node.js 22+ and npm** — only needed if you edit the React console under
  `web/src/`. The production SPA is already built into `web/dist/` and embedded
  in the Go binary.
- **Python 3** — optional; needed only for Python-based tool scripts or external
  MCP servers you choose to install.
- **Network access to module downloads** on the first build (or a populated Go
  module cache).

Debian/Ubuntu example:

```bash
sudo apt-get update
sudo apt-get install -y build-essential git curl
# Install Go 1.26+ from https://go.dev/dl/ or your package manager.
# Node 22+ only if you rebuild the web UI.
```

macOS: install Go 1.26+ and Xcode Command Line Tools (`xcode-select --install`).

### Docker / Compose

- Docker Engine with the Compose plugin (`docker compose version`).
- The published image is `ghcr.io/amg555/kestrel:latest` (or a version tag).
  `docker compose up` can also build it from the repository.

### Optional runtime tools

The container image includes `nmap`, `bind-tools`, `git`, `curl`, `openssl` and
a small Python virtualenv for helper scripts. For a source run, install the
security tools you want to drive yourself; YAML files under `tools/` only
describe commands.

## Quick start from source

```bash
git clone https://github.com/AMG555/Kestrel.git
cd Kestrel
chmod +x run.sh
./run.sh
```

What happens on the first run:

1. `run.sh` checks for Go 1.26+, a C compiler and a usable config template, then
   builds `./kestrel` from `./cmd/server` (skipping the build when the binary is
   newer than `cmd/`, `internal/`, `web/embed.go` and `web/dist/`).
2. Because `config.yaml` does not exist yet, the server copies the adjacent
   `config.example.yaml` to `config.yaml` with mode `0600`.
3. The shipped example enables HTTPS with an in-memory self-signed certificate
   on `0.0.0.0:8080`, and a generated JWT secret is written into `config.yaml`
   (unless you set `JWT_SECRET` in the environment).
4. The terminal prints the Web UI address (loopback plus the machine's network
   addresses) and, for a normal first start, the one-time `admin` password.

Open **`https://127.0.0.1:8080/`** and accept the self-signed certificate warning
once. A plain `http://127.0.0.1:8080/` request on the same port is redirected
with `308` to HTTPS by default.

### Common `run.sh` modes

```bash
./run.sh                    # follow config.yaml (shipped default: HTTPS self-signed on :8080)
./run.sh --http             # force plain HTTP, overriding TLS settings in config.yaml
./run.sh --https            # force HTTPS (configured cert/key, else self-signed)
./run.sh demo               # seed the local demo; serves plain HTTP on :8080
./run.sh doctor             # run startup diagnostics and exit (non-zero on FAIL)
./run.sh --reset-admin-password   # interactive built-in admin password reset
./run.sh --scope-file scope.yaml  # extra flags are passed through to the binary
```

`--http` and `--https` are mutually exclusive (exit code `2`). Demo mode always
serves plain HTTP; `./run.sh --https demo` is rejected. Put flags before a bare
subcommand (`./run.sh --http demo`) or use the helper modes above — the binary's
Go flag parser stops at a positional subcommand.

### Manual start without `run.sh`

```bash
go build -o kestrel ./cmd/server
./kestrel -config config.yaml
# or
go run ./cmd/server --config config.yaml
```

The server binary is self-contained for the UI: the React SPA is embedded from
`web/dist/` via `//go:embed all:dist` in `web/embed.go`. There is no runtime
`web/templates/` or `web/static/` directory to copy. Runtime resources (`tools/`,
`roles/`, `skills/`, `agents/`, `knowledge_base/`) are read from disk; by default
they resolve relative to the directory containing `config.yaml` (see
[Resource and data paths](#resource-and-data-paths)).

Useful startup flags and environment variables:

| Flag / env | Effect |
| --- | --- |
| `-config <path>` / `--config <path>` | Config file path; default `config.yaml`. If missing, the server creates it from `config.example.yaml` next to the target path (falling back to `config.example.yaml` in the working directory). |
| `--http` | Forces plain HTTP and clears TLS settings/redirect for this process. |
| `--https` | Forces HTTPS. Uses configured `tls_cert_path` + `tls_key_path` when both are set; otherwise enables the in-memory self-signed certificate. |
| `--demo` / bare `demo` | Runs the bounded demo posture, forces plain HTTP and uses `data/demo.db` when the default database path is configured. |
| `KESTREL_HTTPS=1` (`true`/`yes`) | Same effect as `--https` when neither `--http` nor `--https` was passed. Demo mode still forces plain HTTP. |
| `--strict` | Disables silent LLM degradation (no cross-model failover, no empty-response auto-continue, stream errors fatal). |
| `--scope-file <yaml>` | Enforces an egress scope file on Kestrel's HTTP transports. See [`scope.example.yaml`](scope.example.yaml). |
| `--doctor` / bare `doctor` | Run diagnostics and exit. |
| `--eval` / bare `eval` | Run the static fixture self-test (no target, no network). |

For the full CLI (engagement init, imports, reports, SARIF, retests, labs,
MITM, traffic, etc.) see [docs/cli-reference.md](docs/cli-reference.md).

## Prebuilt release archives

Tagged releases publish native archives for Linux and macOS on `amd64` and
`arm64`, with per-archive `.sha256` files and a consolidated `SHA256SUMS`
manifest. Replace `v2.4.0` with the current release tag.

```bash
# Linux amd64 example
VERSION=v2.4.0
curl -fLO "https://github.com/AMG555/Kestrel/releases/download/${VERSION}/kestrel-${VERSION}-linux-amd64.tar.gz"
curl -fLO "https://github.com/AMG555/Kestrel/releases/download/${VERSION}/SHA256SUMS"

# Verify before extracting (--ignore-missing tolerates other platform entries)
sha256sum -c SHA256SUMS --ignore-missing

mkdir kestrel && tar -xzf "kestrel-${VERSION}-linux-amd64.tar.gz" -C kestrel
cd kestrel
./kestrel-server -config config.yaml
```

On macOS use `shasum -a 256 -c SHA256SUMS --ignore-missing` and the `darwin`
archive. The archive contains:

- `kestrel-server` (main CGO server with the embedded SPA) and `kestrel-mcp`
  (stdio MCP binary);
- `config.example.yaml`, `README.md`, **`INSTALL.md`**, `LICENSE`, `NOTICE`,
  `requirements.txt`;
- runtime resources: `agents/`, `roles/`, `skills/`, `tools/`,
  `knowledge_base/`, `mcp-servers/`, `plugins/`.

Keep `config.yaml` and the resource directories together. On first start the
server creates `config.yaml` next to `config.example.yaml` (mode `0600`) and
follows the shipped HTTPS self-signed defaults on `:8080`. Releases are built by
`.github/workflows/release.yml`; see
[docs/release-process.md](docs/release-process.md).

## Docker and Docker Compose

### Compose (recommended for Docker)

```bash
docker compose up -d
docker compose logs -f kestrel
```

`docker-compose.yml` builds the image from this repository, maps
`8080:8080`, sets `no-new-privileges`, and persists:

| Named volume | Container path | Contents |
| --- | --- | --- |
| `kestrel-config` | `/opt/kestrel/config` | `config.yaml` and config-relative resources (`agents/`, `roles/`, `tools/`, `skills/`, `knowledge_base/`) |
| `kestrel-data` | `/opt/kestrel/data` | SQLite databases and runtime data |
| `kestrel-log` | `/opt/kestrel/log` | diagnostic logs |

On a fresh `kestrel-config` volume, Docker copies the image's seeded contents
into the volume: a `config.yaml` based on `config.example.yaml` plus the
resource directories. The server runs as non-root user `kestrel`; the seeded
config is writable so JWT-secret and config persistence work.

To edit configuration:

```bash
docker compose exec kestrel sh -c 'vi /opt/kestrel/config/config.yaml'
# or edit the file inside the kestrel-config volume from the host
docker compose restart kestrel
```

The container's default command is
`kestrel-server -config /opt/kestrel/config/config.yaml`. It follows the config:
the shipped defaults serve **HTTPS with a self-signed certificate on `:8080`**,
so open `https://127.0.0.1:8080/` and accept the warning. To force plain HTTP for
one run without editing config:

```bash
docker compose run --rm --service-ports kestrel -config /opt/kestrel/config/config.yaml --http
```

The image healthcheck probes `https://127.0.0.1:8080/healthz` (with `-k` for the
self-signed cert) and falls back to plain `http://127.0.0.1:8080/healthz` if
you disable TLS in config.

### Published image without Compose

```bash
docker pull ghcr.io/amg555/kestrel:v2.4.0

docker run -d --name kestrel -p 8080:8080 \
  -v kestrel-config:/opt/kestrel/config \
  -v kestrel-data:/opt/kestrel/data \
  -v kestrel-log:/opt/kestrel/log \
  --security-opt no-new-privileges:true \
  ghcr.io/amg555/kestrel:v2.4.0
```

Do **not** bind-mount only `config.example.yaml` over
`/opt/kestrel/config.yaml` (that path does not contain the resource layout the
config expects). Either use named volumes as above, or bind-mount a host
directory at `/opt/kestrel/config` that contains `config.yaml` **and** the
resource directories you want to override:

```bash
mkdir -p ./kestrel-config && cp config.example.yaml ./kestrel-config/config.yaml
docker run -d --name kestrel -p 8080:8080 \
  -v "$PWD/kestrel-config:/opt/kestrel/config" \
  -v kestrel-data:/opt/kestrel/data \
  -v kestrel-log:/opt/kestrel/log \
  ghcr.io/amg555/kestrel:v2.4.0
```

On Docker Desktop/rootless Docker a host directory mounted at `/opt/kestrel/config`
must be writable by the container's non-root `kestrel` user; a fresh named
volume avoids host permission issues because Docker seeds it from the image
with the right ownership. Check the runtime user/group with
`docker run --rm --entrypoint id ghcr.io/amg555/kestrel:v2.4.0` and `chown` the
host directory to match if needed.

### Local demo with Compose

```bash
docker compose -f docker-compose.demo.yml up
```

This starts Kestrel in demo mode (plain HTTP on `http://localhost:8080`) plus a
local OWASP Juice Shop container on `http://localhost:3000`, with
`KESTREL_DEMO_TARGET=http://juiceshop:3000`. The demo seed prints the direct
login URL, report permalink and badge URL, and uses the published local demo
credentials `admin` / `kestrel-demo-admin`. The demo compose file has no named
volumes, so its data is ephemeral inside the container. Agent runs need a model:
set `KESTREL_DEMO_AI_KEY`, `KESTREL_DEMO_AI_BASE_URL` and
`KESTREL_DEMO_AI_MODEL` (plus optionally `KESTREL_DEMO_CHANNEL`, default `demo`)
in the environment before `up`, or the shipped placeholder channel cannot call
a model. Never commit real keys.

> The hosted demo at <https://demo.kestrel.run.place> is a separate, bounded
> deployment; do not expect a local `docker compose -f docker-compose.demo.yml
> up` instance to expose arbitrary targets or looser limits. See
> [docs/demo.md](docs/demo.md).

### Build the image locally

```bash
docker build -t kestrel:local .
# or use Compose's build:
docker compose up --build
```

The multi-stage build compiles the React SPA with Node 22, builds the Go server
with CGO and the stdio MCP binary, and places the result under `/opt/kestrel/` in
an Alpine runtime image.

## First start, login and TLS

### First login

On a normal first start the terminal prints an `ADMIN SETUP REQUIRED` banner with
username `admin` and a generated one-time password. Open the printed URL:

- default shipped config: `https://127.0.0.1:8080/` (accept the self-signed
  warning, then sign in);
- with `--http` or in demo mode: `http://127.0.0.1:8080/`.

The built-in admin is flagged to change its password on first login; the console
routes you to the change-password page. The password is shown only once. Later
starts do not print it. Store it in a password manager, not in shell history.

### Reset a forgotten admin password

```bash
./run.sh --reset-admin-password
# or, with an already-built binary:
./kestrel -config config.yaml --reset-admin-password
```

The reset is interactive and hides input; it requires a terminal (non-TTY input
fails closed). It prompts for a new password (minimum 8 characters) and a
confirmation. It requires that the database already exists and contains the
built-in `admin` row — start the service once first. The command updates the
bcrypt hash, sets the session revocation cutoff, and prints:

```
Admin password has been reset.
All existing login sessions have been revoked.
```

Existing login sessions are invalidated immediately by the revocation cutoff; a
restart is not required for that invalidation. The manual SQL fallback in
[docs/troubleshooting.md](docs/troubleshooting.md) updates only the hash and does
not revoke existing tokens.

### HTTPS defaults and precedence

TLS is enabled when any of these is true:

- `server.tls_enabled: true`;
- `server.tls_auto_self_sign: true`;
- both `server.tls_cert_path` and `server.tls_key_path` are non-empty.

If both certificate files are configured they are used and preferred over the
self-signed fallback. If TLS is enabled without certificate files and without
`tls_auto_self_sign`, startup fails with a clear error rather than silently
serving plaintext.

When HTTPS is active, plain HTTP requests to the **same port** are redirected to
HTTPS (`308`) by default via protocol sniffing/demux. Set
`server.tls_http_redirect: false` to disable that redirect. TLS + HTTP/2 is
negotiated on the same listener.

For local testing the shipped defaults are:

```yaml
server:
  host: 0.0.0.0
  port: 8080
  tls_enabled: true
  tls_auto_self_sign: true
```

The in-memory self-signed certificate is regenerated on each restart and its SAN
covers `localhost`, `127.0.0.1` and `::1`. For production, provide real PEM files
(`tls_cert_path` / `tls_key_path`), or terminate TLS at a reverse proxy and
disable app-side TLS unless the proxy talks HTTPS upstream. Reverse proxy
notes (including SSE buffering) are in [docs/deployment.md](docs/deployment.md).

`--http` forces plain HTTP and overrides all TLS settings for that process.
`--https` forces HTTPS (configured files or self-signed). `KESTREL_HTTPS=1`
behaves like `--https` only when no TLS flag was passed. `--http` and `--https`
together are rejected with exit code `2`.

### JWT secret

`auth.jwt_secret` resolves in this order:

1. non-empty `auth.jwt_secret` in the config file;
2. non-empty `JWT_SECRET` environment variable (used in memory, not written to
   the config file);
3. otherwise a random 64-character secret is generated and written back to the
   config file with `0600` permissions.

Back up the config file (or set `JWT_SECRET`) so sessions remain valid across
restarts and deployments. Note that generic `${VAR}` expansion is **not**
performed across arbitrary config fields; `JWT_SECRET` is a dedicated fallback
for `auth.jwt_secret`, not a `${JWT_SECRET}` placeholder in YAML.

## Configure a real AI channel

Kestrel has **no offline rule-based model fallback and no built-in stub
provider**. A server can start and serve the seeded UI without a working model,
but agent runs require a configured channel whose provider can be reached. The
shipped `config.example.yaml` contains a **placeholder** `qwen-max` channel with
`api_key: sk-xxxxxxx`; replace it or add a channel of your own.

Edit `config.yaml` (or use the config API, below):

```yaml
ai:
  default_channel: openai-main
  channels:
    openai-main:
      name: OpenAI Main
      provider: openai_compatible
      base_url: https://api.openai.com/v1
      api_key: "sk-..."                 # put the real key here, not in git
      model: gpt-4.1
      max_total_tokens: 120000
      max_completion_tokens: 16384

    claude-main:
      name: Claude Main
      provider: claude
      # Do NOT add /v1: the Anthropic SDK appends /v1/messages itself.
      base_url: https://api.anthropic.com
      api_key: "sk-ant-..."
      model: claude-sonnet-4-5

    local-ollama:
      name: Local Ollama
      provider: openai_compatible
      # OpenAI-compatible endpoints include the version path.
      base_url: http://localhost:11434/v1
      api_key: "ollama"                 # any non-empty value for local servers
      model: llama3.2
```

### Provider dialects and model references

Two request dialects are supported:

- `openai_compatible` (the default) — any OpenAI-compatible endpoint, including
  OpenAI, DeepSeek, gateways, vLLM, LM Studio, and Ollama via its `/v1`
  endpoint. There is no separate Ollama provider.
- `claude` (alias `anthropic`) — Eino's native Anthropic Messages API component.
  Its `base_url` must be the host root such as `https://api.anthropic.com`
  without `/v1`.

Each channel requires a non-empty `api_key`, `base_url`, and `model` for real
runs. Local OpenAI-compatible servers accept any non-empty `api_key` value.

A `model:` value may carry a `<provider>:` prefix to pin the dialect from one
string (for example `model: openai:gpt-4.1` or
`model: claude:claude-sonnet-4-5`). Recognized prefixes are `openai`,
`openai_compatible`, `claude` and `anthropic`; other colons (such as an Ollama
tag `llama3:8b` or a gateway `namespace:model`) remain part of the model id. An
explicit `provider:` field always wins and leaves the model untouched — setting
both a `provider` and a conflicting prefix is a misconfiguration that
`kestrel doctor`'s **Model References** check warns about (the prefix would be
sent to the API as part of the model id).

### Environment variables and secrets

Credentials use these specific paths only:

- `JWT_SECRET` env fallback for `auth.jwt_secret` when it is empty.
- When a `<provider>:` model prefix selects the dialect and `api_key` is empty,
  the credential is read at request time from that provider's canonical
  variable: `OPENAI_API_KEY` for `openai`/`openai_compatible`, or
  `ANTHROPIC_API_KEY` for `claude`/`anthropic`. It is never written back to
  `config.yaml`.
- `${VAR}` / `${VAR:-default}` expansion applies only to string fields under
  `external_mcp.servers.*` and `identity_testing.profiles.*.headers`.

Do **not** put generic `${OPENAI_API_KEY}` or `${ANTHROPIC_API_KEY}`
placeholders into `ai.channels.*.api_key` — they are not expanded there. Either
paste the key into the config file (keep the file `0600` and out of version
control), set the credential through the prefix fallback above, or update it via
the config API.

### Config API and the Settings page

The Web console's **Settings** page shows runtime/platform info, the registered
tool list, MCP server management, password change, theme and AI-channel
guidance/examples — it does **not** contain a form that edits `ai.channels`.
Configuration changes to AI channels are made by:

1. editing `config.yaml` and restarting Kestrel (primary path); or
2. `PUT /api/config` with an `ai` object and then `POST /api/config/apply` (or
   use `POST /api/config/test-openai` / `POST /api/config/list-models` to probe
   a channel). These endpoints require an authenticated administrator.

Some sections are hot-applied after `POST /api/config/apply` (see the table in
[docs/configuration.md](docs/configuration.md)); listener/TLS changes require a
restart.

## Verify the installation

### Health and readiness endpoints

`/healthz`, `/api/healthz` and `/readyz` require no authentication.

```bash
# Default HTTPS self-signed config
curl -kfsS https://127.0.0.1:8080/healthz
curl -kfsS https://127.0.0.1:8080/readyz

# Plain HTTP config or --http
curl -fsS http://127.0.0.1:8080/healthz

# With TLS enabled, a plain HTTP request to the same port redirects to HTTPS
curl -sI http://127.0.0.1:8080/healthz | head -5
# → HTTP/1.1 308 Permanent Redirect ... Location: https://...
```

`/healthz` returns JSON including `status`, `version`, `agent_modes`,
`hitl_modes`, `tools`, `time` and `llm_provider` (a model label; empty model is
reported as `"not configured"`). In demo mode it reports `"demo": true`,
`"llm_provider": "hosted demo model"` and only a `tools_registered` count.
`/readyz` pings SQLite and returns `503` if the database is not ready.

### Diagnostics and self-tests

```bash
./run.sh doctor          # runtime, config, storage, isolation, tools, model refs, tools, etc.
./kestrel eval           # static fixture self-test: no target, no network
./kestrel eval safety    # executable safety controls; a failure means a guard regressed
./kestrel config validate -config config.yaml   # schema checks without starting the server
```

`doctor` exits non-zero if any check reports `FAIL`; warnings (such as the
placeholder model or a malformed model reference) are informative and should be
resolved before real use.

### Demo smoke test (local)

```bash
./run.sh demo
```

The server forces plain HTTP, writes the demo database to `data/demo.db` when
the default database path is configured, and seeds a demo project with findings
and a report share. The banner prints the target URL (`http://localhost:3000` /
`OWASP Juice Shop` by default; override with `KESTREL_DEMO_TARGET` and
`KESTREL_DEMO_TARGET_NAME`), the direct login URL (`http://localhost:8080/?token=...`),
the report permalink and the live badge URL. Credentials are `admin` /
`kestrel-demo-admin`. The normal random admin password banner is suppressed in
demo mode.

The demo seed does not require an AI key; agent runs do. To give a local demo a
real model, set all three of `KESTREL_DEMO_AI_KEY`, `KESTREL_DEMO_AI_BASE_URL`
and `KESTREL_DEMO_AI_MODEL` (plus optionally `KESTREL_DEMO_CHANNEL`, default
`demo`) before starting. Demo mode also enforces its bounded posture (one
server-side channel, budgets, target-derived fail-closed scope, read-only console
outside a run) — see [docs/demo.md](docs/demo.md).

## Resource and data paths

Relative resource paths resolve against the **directory containing
`config.yaml`**, so starting the binary from another working directory does not
silently change which tools, roles or knowledge base load. Absolute paths are
preserved.

| Path setting | Resolution |
| --- | --- |
| `security.tools_dir`, `tools_dir` | config directory |
| `skills_dir` | config directory |
| `agents_dir` | config directory |
| `roles_dir` | config directory |
| `knowledge.base_path` | config directory (default `knowledge_base`) |
| `agent.system_prompt_path` | config directory |
| `email.password_file` | config directory |
| `security.auth_session_file` | config directory |
| `security.oobs_session_file` | config directory |
| `sast.root` | config directory |
| `mitm.ca_dir`, `mitm.scope_file` | config directory (when enabled with empty `ca_dir`, defaults to `data/mitm-ca` beside the config) |
| `autofix.root` | config directory |
| `identity_testing.profiles.*.session_file` | config directory |
| `attack_chain.templates_dir` | config directory |
| `database.path` (default `data/conversations.db`) | process working directory |
| `database.knowledge_db_path` (default `data/knowledge.db`) | process working directory |
| `log.diagnostic_dir` (default `log`) | process working directory |
| `agent.workspace_root_dir`, uploads, temp workspace | process working directory / configured absolute path |

In the Docker layout, `/opt/kestrel/config/config.yaml` and the resource
directories live together under `/opt/kestrel/config` (with
`/opt/kestrel/knowledge_base` symlinked to it for the legacy working-directory
path), while the process working directory is `/opt/kestrel` so `data/` and
`log/` land in the persistent volumes. For source/prebuilt installs, run from
the directory that contains (or should contain) `data/` and `log/`, or set
`database.path`, `database.knowledge_db_path` and `log.diagnostic_dir` to
absolute paths.

## Persistence, backup and upgrades

Back up at least:

- `config.yaml` (contains `auth.jwt_secret` and channel settings; keep `0600`);
- `data/` (SQLite database, optional `knowledge.db`, workflow checkpoints,
  shares, uploads/artifacts under the working directory);
- `log/` (diagnostic logs) and any custom `agents/`, `roles/`, `skills/`,
  `tools/`, `knowledge_base/`, chain templates or source trees you rely on;
- `scope.yaml`, authorization receipts and `chat_uploads/` if you use them.

Docker: back up the `kestrel-config`, `kestrel-data` and `kestrel-log` volumes
or run the container with bind mounts you snapshot.

Upgrade:

- **Source**: `git pull` (or run `./upgrade.sh --tag vX.Y.Z`; it backs up
  `config.yaml`, `data/`, `knowledge_base/`, `tools/`, `roles/`, `skills/` to
  `.upgrade-backup/` and requires `rsync`), then `./run.sh` rebuilds when code
  or `web/dist/` changed. Review `config.example.yaml` for new keys and preserve
  your config.
- **Prebuilt archive**: extract the new archive, copy your existing
  `config.yaml`, `data/`, `log/` and any customized resources into it (or
  replace only `kestrel-server`/`kestrel-mcp` and bundled default resources),
  verify `SHA256SUMS`, and start again.
- **Docker**: `docker compose pull && docker compose up -d` (or rebuild);
  named volumes preserve config/data/log. Always back up before upgrading; a
  schema change may not be rollback-compatible with an older binary alone.

## Troubleshooting quick checks

- **Browser cannot connect / certificate warning**: the shipped config serves
  HTTPS on `:8080`. Use `https://127.0.0.1:8080/` and accept the self-signed
  warning, or start with `./run.sh --http` / `--http` for `http://127.0.0.1:8080/`.
- **`http://` redirects to `https://`**: expected with TLS enabled; set
  `server.tls_http_redirect: false` to disable or use `--http`.
- **Port already in use**: change `server.port` in `config.yaml` or stop the
  other process; the startup banner prints the actual URL.
- **`config.yaml` created unexpectedly**: intentional first-start bootstrap from
  `config.example.yaml` (mode `0600`). Edit it and restart.
- **Agent says model not configured / calls fail**: replace the placeholder
  `qwen-max` channel or add your own; check `base_url` (OpenAI-compatible
  endpoints include `/v1`, Anthropic uses `https://api.anthropic.com` without
  `/v1`), `api_key`, and `model`; run `./run.sh doctor`.
- **`CGO_ENABLED=0` or SQLite errors**: rebuild with `CGO_ENABLED=1` and a C
  compiler installed. Do not use `CGO_ENABLED=0` for the server.
- **Password reset fails**: start the server once to initialize the database;
  run the reset from a real terminal (hidden input needs a TTY); ensure
  `database.path` points to the live database.
- **Docker config edits ignored**: edit `/opt/kestrel/config/config.yaml` inside
  the `kestrel-config` volume (not `config.example.yaml`), or the seeded copy in
  a fresh volume; restart the container. Use `-config
  /opt/kestrel/config/config.yaml` when overriding the container command.
- **Reverse proxy / SSE stalls**: disable proxy buffering and read
  [docs/deployment.md](docs/deployment.md).

More: [docs/troubleshooting.md](docs/troubleshooting.md),
[docs/faq.md](docs/faq.md), [docs/configuration.md](docs/configuration.md),
[docs/demo.md](docs/demo.md), [docs/security-hardening.md](docs/security-hardening.md),
and the full [documentation map](docs/README.md).
