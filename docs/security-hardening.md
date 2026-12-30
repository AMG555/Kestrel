# Security Hardening


This checklist covers pre-production and continuous hardening for Kestrel.

## Before Going Live

- Change the initial `admin` password from the Web UI after first login.
- Use HTTPS or a trusted reverse proxy.
- Restrict access by IP, VPN, or bastion.
- Enable `audit.enabled`.
- Set `c2.enabled: false` when C2 is not required.
- Do not expose standalone HTTP MCP without strong auth and network isolation.
- Set `security.terminal_disabled: true` if the admin-only Web terminal is not needed; otherwise keep it behind HTTPS/restricted access and review its audit events.
- Connect only trusted external MCP services, review `kestrel doctor` External MCP Readiness, and explicitly set `external_mcp_enable: false` for servers you do not want started.
- Back up `config.yaml`, `data/`, and custom resource directories.

## Reverse Proxy Baseline

```nginx
client_max_body_size 200m;
proxy_buffering off;
proxy_http_version 1.1;
proxy_set_header Host $host;
proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
proxy_set_header X-Forwarded-Proto https;
proxy_set_header Upgrade $http_upgrade;
proxy_set_header Connection "upgrade";
```

Recommended security headers:

```nginx
add_header X-Content-Type-Options nosniff;
add_header Referrer-Policy no-referrer;
add_header X-Frame-Options DENY;
```

## HITL Allowlist Baseline

Minimal allowlist:

```yaml
hitl:
  tool_whitelist:
    - read_file
    - glob
    - grep
    - tool_search
```

Do not globally allowlist:

- `execute`;
- WebShell write/execute tools;
- C2 task/payload tools;
- high-risk external MCP tools;
- delete, write, upload, persistence tools.

## File Permissions

```bash
chmod 600 config.yaml
chmod 700 data
```

Run under a dedicated OS user. Avoid root unless explicitly required.

Kestrel rewrites `config.yaml` (and its `.backup` copy) atomically with
owner-only `0600` permissions, resolving a symlink so the real file is updated
rather than the link replaced. That covers settings saves, tool-guard saves,
external MCP auth updates and generated JWT/MCP secrets. Existing files that
were created before this boundary may still be world-readable until the next
save; run the `chmod` above once anyway. Treat `config.yaml.backup` as secret
material too, because it contains the previous credentials and tokens. Backups
inherit the same `0600` permissions, but an older `.backup` file may need a
manual `chmod 600 config.yaml.backup`.

## Web Terminal Review

The Web terminal is a high-privilege operator surface: commands execute as the Kestrel process user under the admin-only `terminal:execute` permission. Run Kestrel as a dedicated non-root OS user, restrict network access, and disable the terminal with `security.terminal_disabled: true` when it is not operationally required; this setting is read at startup from the config file and requires a restart (it is not hot-applied through the config API). Browser WebSocket handshakes are accepted only from the same host or exact configured `server.cors_allowed_origins`; terminal commands and WebSocket open/close are audited. Disabling the terminal is a deployment posture choice, not a substitute for OS-level isolation.

## External MCP Review

Before connecting:

- Can it execute commands?
- Can it read/write local files?
- Does it send data to third parties?
- Does it authenticate?
- Can output contain untrusted model/web content?
- Should it run in a container or separate user?

After connecting:

- keep high-risk tools out of allowlist;
- review tool list changes;
- audit config changes.

Keep credentials in `${VAR}` / `${VAR:-default}` references in `external_mcp` config rather than literal values: Kestrel preserves placeholders in `config.yaml` and admin responses, expands a private runtime copy when creating a client, and masks URL userinfo/query values, raw args, env values, and header values for callers without global `mcp:write` (`all` scope), and scrubs URL credentials and expanded placeholder values from stored connection/disconnect errors.

## RBAC and Process-Global Surfaces

Kestrel separates per-resource permissions from process-global capabilities.
When reviewing a non-administrator role, give `all` scope only to permissions
that genuinely need instance-wide access:

- `/api/browser*` and browser MCP tools require `browser:read` or
  `browser:control` with `all` scope because the live browser manager shares
  sessions across users; traffic-log export additionally requires `audit:write`
  with `all` scope.
- `/api/traffic*` and `list_traffic` / `get_traffic` / `replay_traffic` require
  their matching permission with `all` scope because recorded exchanges have no
  per-user owner.
- `/api/monitor/status` and `/api/system/info` return scoped resource counts to
  non-`all` sessions; user/audit totals, provider diagnostics and paused-run
  conversation IDs are only returned to `all` scope. `/api/dashboard/stats` and
  system totals follow the same scoping.
- `/api/fix-proposals*` non-`all` sessions only see and decide proposals they
  created; foreign or unowned proposal IDs return `404`.
- Chat attachment uploads and `serverPath` references are checked against
  upload ownership or conversation access; do not grant `all` scope to untrusted
  users just to make shared attachments work.
- Knowledge retrieval logs (`GET /api/knowledge/retrieval-logs`) are filtered to
  conversations the caller can access for non-`all` sessions; logs without an
  accessible conversation are hidden, explicit foreign `conversationId` or
  `messageId` filters return `403`, and a missing session fails closed.
- Batch task queue detail and mutation routes inherit project access like the
  queue list; foreign queues fail closed. Skill package identifiers and paths
  are contained under the skills root, conversation artifact virtual paths
  reject cross-conversation traversal, and test-object status updates require
  the object to belong to the route project.
- Configuration read endpoints (`GET /api/config`, `GET /api/robots/config`,
  external MCP responses, and the `PUT` responses that echo configuration)
  never return saved credentials: provider API keys, `mcp.AuthHeaderValue`, and
  robot bot/app tokens and secrets are masked as `********`. Resubmitting that
  marker restores the stored secret; explicit replacement or clearing is
  applied. `PUT /api/robots/config` enforces the same WeCom token, robot auth
  allowlist and service-account checks as `PUT /api/config`.

Review the permission-specific scope (not only the user's broadest display
scope) with `GET /api/rbac/me` and test with a scoped account.

## Live Browser and Authenticated Capture

- Sessions created with a `conversation_id` require that conversation's project
  to have a fail-closed `scope_json` allowlist; missing, unbound, malformed or
  targetless scope fails session creation closed (`400`). Every session enables
  request-stage Fetch interception so navigation, redirects and Fetch-visible
  page-target HTTP(S) requests are checked against project scope (when bound),
  URL safety and the process-wide egress guard before being sent; a browser that
  cannot enable interception fails closed. Unbound sessions still enforce URL
  safety and global egress. Every session also installs a browser-level DevTools
  target guard that pauses new page targets and closes them before load (all new
  page targets on a locally launched browser; opener-attributed ones on a shared
  remote endpoint); a browser that cannot install the guard fails session
  creation closed.
- The checks resolve hostnames with Go at check time, while Chromium opens its
  own sockets and resolves DNS itself; they are not a DNS-pinned proxy. Fetch
  interception is page-target preflight only and does not reliably cover
  WebSocket handshakes, dedicated/service-worker traffic, WebRTC/UDP, QUIC,
  background traffic or targets on a shared `browser.remote_url` browser beyond
  the attached session page. Use container/OS network isolation (or a
  controlled outbound proxy) when hard isolation is required.
- Keep `browser.enabled`, `browser.network_capture`,
  `browser.network_capture_to_traffic` and `browser.auth_capture_enabled` off
  unless needed; saved-session capture reads only `security.auth_session_file`
  and never returns cookie values.

## Outbound Webhooks

Kestrel can POST notifications to one operator-configured endpoint
(`security.webhook_url`) for finding alerts and finished agent runs. Harden the
channel before relying on it:

- **Sign deliveries.** Set `security.webhook_secret` (or
  `security.webhook_secret_file`) and have the receiver verify the
  `X-Kestrel-Signature-256: sha256=<hex>` header — an HMAC-SHA256 over the exact
  request body. An unsigned URL that carries a token in a query string leaks
  that token into every log it passes through.
- **Restrict the events.** `security.webhook_events` is a closed list
  (`vulnerability.detected`, `run.completed`, `run.failed`); empty delivers all.
- **Keep it external.** Deliveries are refused when the endpoint resolves to
  loopback, private or link-local space (including cloud metadata), and
  redirects are not followed. Set `security.webhook_allow_private` only for a
  local lab. `kestrel notify show` prints the endpoint masked — userinfo and
  query values are redacted — so a misconfiguration can be seen without leaking
  it.
- **Verify it works.** `kestrel notify test` delivers one sample `run.completed`
  event and reports the result.

A run event carries only how the run ended (status, error, duration) and which
conversation/project it belonged to; a vulnerability event carries the finding's
shape, never its raw evidence or PoC.

## C2 and WebShell

C2:

- disabled by default;
- enabled only during authorized window;
- listener ports separated from admin UI;
- cleanup payloads, sessions, tasks, and events.

WebShell:

- authorized targets only;
- targets validated as `http`/`https` public addresses before connection save, probe, execute, or file operations; internal, private, loopback, reserved, and cloud metadata targets are rejected by default;
- C2 session and `/c2/beacons/:id` alias reads enforce the same listener/session ownership boundary;
- C2 listener/session/task mutations enforce the permission-specific scope and resource access; creating or reassigning a listener validates target project access;
- clear naming;
- write/delete/execute requires approval;
- delete connections after project end.

## Retention

Suggested:

- audit: 30-90 days;
- monitor: 90-180 days;
- uploads: clean after project;
- C2/WebShell outputs: keep only report evidence;
- knowledge base: no real credentials or customer secrets.

## Periodic Review

Weekly:

- failed logins and unusual IPs;
- config changes;
- external MCP changes;
- long-running tools;
- unexpected C2 enablement;
- stale WebShell connections;
- disk and DB size.

Project closeout:

- clean temp workspaces;
- delete unnecessary uploads;
- archive evidence;
- delete stale WebShell/C2 resources;
- export audit records.
