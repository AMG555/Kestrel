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
  egress guards, not by this log.
- **Not on by default.** With `traffic.enabled: false` (the default) nothing is
  installed and no wrapper exists; the process behaves exactly as before.

## Enabling it

```yaml
traffic:
  enabled: true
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
need `audit:delete`, and a replay needs `mcp:execute`.

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/api/traffic` | List exchanges, newest first |
| `GET` | `/api/traffic/:id` | Read one exchange in full |
| `GET` | `/api/traffic/export` | Download the filtered log as HAR 1.2 |
| `DELETE` | `/api/traffic/:id` | Delete one exchange |
| `DELETE` | `/api/traffic` | Clear the log |
| `POST` | `/api/traffic/:id/replay` | Re-issue one recorded request |

`GET /api/traffic` accepts `host`, `method`, `status`, `source`,
`url_contains`, `body_contains`, `limit` and `offset`, and answers with
`{enabled, count, exchanges}`. `enabled` reports the recorder's state, so an
empty result can be told apart from a disabled recorder.

### MCP tools

An agent can read the same log with `list_traffic`, `get_traffic` and
`replay_traffic`. The tools read what the recorder captured; they never
fabricate an exchange.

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
