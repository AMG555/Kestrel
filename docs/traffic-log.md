# Outbound Traffic Log

Kestrel makes a lot of HTTP requests of its own: a probe, a feed fetch, a
webhook delivery, a knowledge lookup, an update check. When one of them fails,
or when a finding needs to be explained, "what did we actually send, and what
came back?" is the question that is hardest to answer after the fact. The
traffic log answers it for the platform's own traffic.

It is a recording `http.RoundTripper` installed on the process-default HTTP
transport. Every platform client that uses that transport is captured: method,
redacted URL, redacted headers, a bounded copy of the request and response
bodies with their SHA-256 content addresses, the status, the duration and any
transport error. The log can be searched, read one exchange at a time, replayed
one request, and exported as a HAR 1.2 file that loads in a browser's network
panel or a standalone viewer.

## What it is not

- **Not a proxy and not a MITM by itself.** There is no certificate authority,
  no listener and no socket interception in the default traffic recorder. Only
  requests the process makes through its shared transport are recorded, because
  only those pass through a `RoundTripper` the process controls. A separately
  enabled local MITM proxy (`mitm.enabled: true`, self-hosted only) records its
  own captured exchanges into the same store with source `"mitm"`; see
  [mitm.md](mitm.md).
- **Not a capture of a tool's traffic.** A scanner, a browser or a shell tool
  started by a run opens its own sockets. Those are governed by the scope and
  egress guards, not by this log. The live browser has a separate default-off
  metadata export opt-in (see below) for explicitly copying its observations
  into this log; it does not capture headers or bodies.
- **Not on by default.** With `traffic.enabled: false` (the default) nothing is
  installed and no wrapper exists; the process behaves exactly as before.
- **Not independent observation.** The optional ingest API stores exchanges a
  caller says it observed. Those records come with the caller's source label and
  carry no more trust than the caller; they are not verified by Kestrel.

## Enabling it

```yaml
traffic:
  enabled: true
  ingest_enabled: false   # true exposes POST /api/traffic/ingest (default off)
  max_body_bytes: 65536   # per-body capture bound (default 64 KiB)
  max_exchanges: 5000     # oldest exchanges are dropped beyond this
  include_hosts: []       # empty captures every non-excluded host
  exclude_hosts: []       # empty uses the model-provider list below
```

`enabled: true` is the only value that changes behaviour, and it is read at
start-up: the recorder is installed once, so a change to `traffic.*` takes
effect on the next restart. The rest bound the
log so it can be left on: bodies are clipped at `max_body_bytes` (the true size
is still recorded, so a reader can tell a body was truncated), and the store is
trimmed to `max_exchanges` oldest-first on every write.

### What is never captured

- **Credential-bearing headers** (`Authorization`, `Cookie`, `Set-Cookie`,
  `X-Api-Key`, `X-Auth-Token`, `Private-Token`, and similar) are stored as
  `[REDACTED]` — a fixed token, not an empty string, so a reader can tell a
  hidden value from one the target did not send.
- **Sensitive query values** (`token`, `api_key`, `secret`, `password`,
  `signature`, `session`, …) are masked in the stored URL, and userinfo is
  removed, so a credential passed in a URL never lands in the log.
- **Model-provider hosts are excluded by default** (`api.openai.com`,
  `api.anthropic.com`, `generativelanguage.googleapis.com`, `api.deepseek.com`,
  `api.groq.com`, `api.mistral.ai`, `openrouter.ai`, `api.together.xyz`),
  because their bodies carry prompts. Setting `exclude_hosts` replaces the
  default list rather than adding to it.

`include_hosts`, when non-empty, restricts capture to those hosts (exact or
dot-suffix match: `example.com` also matches `api.example.com`, but not
`notexample.com`).

## Reading the log

### HTTP API

All routes require an authenticated session. Reads need `audit:read`, deletions
need `audit:delete`, ingest needs `audit:write`, and a replay needs `mcp:execute`; each governing permission must have `all` scope because the traffic log is process-global and recorded exchanges have no per-user owners. A mixed-scope principal whose matching permission is only `assigned` or `own` is refused with `403`.

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/api/traffic` | List exchanges, newest first |
| `GET` | `/api/traffic/:id` | Read one exchange in full |
| `GET` | `/api/traffic/export` | Download the filtered log as HAR 1.2 |
| `DELETE` | `/api/traffic/:id` | Delete one exchange |
| `DELETE` | `/api/traffic` | Clear the log |
| `POST` | `/api/traffic/:id/replay` | Re-issue one recorded request |
| `POST` | `/api/traffic/ingest` | Store an authenticated caller's observed exchanges (`ingest_enabled: true`, `audit:write`) |

`GET /api/traffic` accepts `host`, `method`, `status`, `source`,
`url_contains`, `body_contains`, `limit` and `offset`, and answers with
`{enabled, count, exchanges}`. `enabled` reports the recorder's state, so an
empty result can be told apart from a disabled recorder.

## Browser metadata export

When `browser.enabled`, `browser.network_capture` and
`browser.network_capture_to_traffic` are all true, an operator or agent can
explicitly copy bounded captured browser request metadata into this log with
source `"browser"` through `POST /api/browser/:id/network/export` or the
`browser_export_network` MCP tool. The same metadata-only export can run at the
end of a turnkey authenticated one-shot capture:
`POST /api/browser/auth-capture` with `export: true` (or the
`browser_capture_authenticated` MCP tool with `url` + `export: true`) injects
the saved `security.auth_session_file` cookies (default-off
`browser.auth_capture_enabled`), navigates once, requires both capture flags,
and stores the same filtered metadata with source `"browser"`. Export requires
`browser:control` and `audit:write`, both with `all` scope (the shared browser
manager and the traffic log are process-global), is denied in hosted demo mode,
and only stores completed or failed `http(s)` observations (method, redacted URL,
host/scheme, status, duration and failure text); pending requests and
non-`http(s)` schemes are reported as skipped and no headers, cookies, bodies or
network requests (other than the requested browser navigation itself) are
involved. Cookie values from the saved session are sent to the browser but are
never stored in the traffic log or returned. See
[live-browser.md](live-browser.md).

## Ingesting observed traffic

With `traffic.ingest_enabled: true` (default `false`), `POST /api/traffic/ingest`
accepts already-observed request/response pairs from a browser extension,
collector or script and stores them in the same traffic log. The route requires
`audit:write` with `all` scope (so among the built-in roles only an
administrator can call it), is denied in hosted demo mode, and fails closed with `403` while either
`traffic.enabled` or `traffic.ingest_enabled` is false. Accepted batches are
recorded in the append-only audit log.

```json
{
  "source": "collector",
  "exchanges": [
    {
      "method": "GET",
      "url": "https://example.com/api/items?token=...",
      "status": 200,
      "duration_ms": 42,
      "request_headers": {"Accept": "application/json"},
      "response_headers": {"Content-Type": ["application/json"]},
      "request_body": "",
      "response_body": "{\"ok\":true}",
      "error": "",
      "created_at": "2026-01-01T00:00:00Z"
    }
  ]
}
```

Bounds and normalization are enforced before anything is written:

- The request body is capped at 2 MiB, a batch may contain 1–100 exchanges,
  and the whole batch is validated before any item is stored.
- `source` defaults to `ingest` and is limited to 64 characters of letters,
  digits, `.`, `_` or `-`. Server-derived fields (id, host, scheme, body hashes,
  sizes) are always computed by Kestrel, never taken from the payload.
- `method` and `url` are required; the URL must be `http` or `https`, at most
  8 192 characters, and only headers declared as strings or string arrays are
  accepted (up to 128 headers / 16 KiB per side).
- Bodies are clipped to 256 KiB per body (keeping the true byte size), URLs and
  headers are redacted with the same rules as recorded traffic, and
  `created_at`, when present, must be RFC 3339.
- The response returns `{ingested, source, ids, truncated, max_batch,
  max_body_bytes}`. Stored exchanges count toward `max_exchanges` trimming.

An ingest record is caller-supplied data, not proof that Kestrel made the
request. It can be read, filtered, exported and replayed like any other traffic
exchange; a replay still skips redacted credentials and goes through the
existing egress guard.

### MCP tools

An agent can read the same log with `list_traffic`, `get_traffic` and
`replay_traffic`. `list_traffic` and `get_traffic` require `audit:read` with
`all` scope; `replay_traffic` requires `mcp:execute` with `all` scope. The tools
read what the recorder captured; they never fabricate an exchange.

### CLI

```bash
kestrel traffic                      # list the most recent exchanges
kestrel traffic list -traffic-host example.com -traffic-status 500
kestrel traffic show -traffic-id <id>
kestrel traffic replay -traffic-id <id>
kestrel traffic export -traffic-out traffic.har    # or - for stdout
kestrel traffic clear
```

The CLI reads the same durable store the server writes, so it works against a
stopped server; a log is only populated by a server that ran with
`traffic.enabled: true`. `-traffic-json` emits list output as JSON.

## Replaying a request

A replay rebuilds the recorded request — method, URL, headers — and issues it
again through the guarded base transport, returning the new exchange with
`replayed_from` set to the original id and persisting it to the log. It is a
real request: it leaves the process, and the target sees it.

Replays are deliberately limited:

- **Redacted credentials are not re-sent.** A header stored as `[REDACTED]` is
  skipped, so a replay never pretends to carry a credential the log does not
  have.
- **Hop-by-hop headers** (`Connection`, `Transfer-Encoding`, `Content-Length`,
  `Host`, …) are not forwarded.
- **A truncated request body is replayed truncated.** If the original request
  body exceeded `max_body_bytes`, only the captured prefix is sent; the new
  exchange records the size it actually sent, so this is visible rather than
  hidden.
- **The egress guard still applies.** The replay goes through whatever transport
  sits beneath the recorder, so the baseline block on link-local and
  cloud-metadata addresses is unchanged. The CLI installs that baseline guard
  itself before replaying.
- **Timeouts.** A replay has a bounded timeout, so a hung target cannot pin the
  caller.

## Exporting

`GET /api/traffic/export` and `kestrel traffic export` render the filtered
exchanges as HAR 1.2 with every field the format requires, so the file opens in
a browser's network panel without repair. Bodies are the stored (bounded,
redacted) values; the HAR `size` fields report the true body size, which is how
a truncated body is signalled.

## Limits worth knowing

- The recorder writes with a bounded context and treats a store failure as a
  drop, never as a request failure: a full or unavailable log never fails the
  request it describes. Recorded and dropped counts are kept on the recorder.
- The durable store is the platform database (`traffic_exchanges` table); the
  package also ships an in-memory store for tests and embedders.
- Capture happens after the egress guard has hooked the default transport, so
  the guard's dial-time checks run beneath the recorder.
