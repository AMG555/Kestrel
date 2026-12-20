# Local MITM interception proxy

Kestrel can run an **opt-in, loopback-only HTTP/HTTPS interception proxy** for
capturing traffic from a test client or tool that does not go through the
platform's own HTTP transport. It is off by default, self-hosted only, and
refused in the hosted public demo.

This is an operator aid for authorized testing. It is not a vulnerability
detector, does not create findings or coverage, and does not make an external
client scope-compliant by itself.

## Enabling it

```yaml
mitm:
  enabled: true
  listen_addr: 127.0.0.1:8888   # loopback only (127.0.0.0/8, ::1 or localhost)
  ca_dir: data/mitm-ca          # default beside the config file; key is 0600
  allowed_hosts:
    - example.test
    - "*.example.test"          # subdomains only; not the apex
  # scope_file: scope.yaml      # optional toolguard scope file; hosts must satisfy both
  allow_private: false          # true only for a local lab; cloud metadata stays blocked
  max_body_bytes: 65536         # per captured body, hard cap 1 MiB
  connect_timeout_seconds: 10   # connect/TLS/header timeout, hard cap 300
  idle_timeout_seconds: 120     # idle client timeout, hard cap 3600
  ca_valid_days: 3650           # root CA lifetime
  ca_rotate_before_days: 30     # rotate before expiry
  max_connections: 128          # concurrent proxy connections, hard cap 4096
```

The settings are read at startup. With `enabled: false` (or omitted) no
listener is started, no certificate authority is generated or loaded, and no
MCP tool is registered; the default tool count is unchanged.

## Fail-closed scope guard

The proxy will not start without a non-empty `allowed_hosts` or a readable
`scope_file`. Every destination is checked before Kestrel dials it:

- **`allowed_hosts`** accepts exact domains (no implicit subdomains), `*.domain`
  patterns (subdomains only, never the apex or a lookalike suffix), IP
  addresses and CIDRs. Ambiguous forms such as a scheme, path, port or userinfo
  inside a pattern are rejected at load time.
- **`scope_file`** accepts the same `scope.yaml` format used by the tool guard.
  When both are configured, a host must satisfy both the allowlist and the
  scope file.
- **Cloud metadata** endpoints are always denied, even when explicitly
  allowlisted and `allow_private: true`.
- **Private, loopback, link-local, CGNAT, multicast and unspecified addresses**
  are denied unless `allow_private: true`. `allow_private` never re-enables
  cloud metadata.
- DNS is resolved and **all** resolved addresses are validated before the proxy
  pins and dials one of the validated addresses. Resolution failures fail
  closed. Environment proxy variables are not consulted for outbound dials.

A denied or malformed CONNECT/request is answered locally and counted; it never
reaches the upstream. A TLS handshake whose SNI does not match the CONNECT
target is rejected, and an HTTP request inside a tunnel whose `Host` differs
from the CONNECT target is answered with `421 Misdirected Request`.

## Certificate authority

On first start Kestrel generates an ECDSA P-256 root CA under `ca_dir`:

- `kestrel-mitm-ca.crt` — public certificate (0644)
- `kestrel-mitm-ca.key` — private key (0600, directory 0700)

Files are written atomically and a symlinked or non-directory `ca_dir` is
refused. The CA is regenerated when it is missing, corrupt, mismatched or within
`ca_rotate_before_days` of expiry. Per-host leaf certificates are issued on
demand from a bounded in-memory cache. The private key is never returned by any
API, captured exchange, status document, log line or doctor check.

Download the public certificate from `GET /api/mitm/ca.crt` (requires
`mitm:read`) and trust it only in the client you intend to test. Do not install
it into a shared system trust store.

## What is proxied

- **HTTPS over CONNECT** — HTTP/1.1 and HTTP/2 (ALPN `h2` / `http/1.1`) are
  intercepted with dynamically issued leaf certificates.
- **Plain HTTP** — absolute-form `http://` proxy requests are forwarded and
  recorded.
- **WebSocket upgrades** — the handshake (including `101 Switching Protocols`)
  is recorded with redacted URL/headers, then bytes are relayed bidirectionally.
  Frames are not inspected or captured.

For each exchange the proxy streams the body to the client while retaining at
most `max_body_bytes` for capture. The recorded exchange stores the bounded
body, its SHA-256 and the true body size (so truncation is visible), redacted
URLs and credential-bearing headers, status, duration and any transport error.
Exchanges are recorded into the existing traffic store with source `"mitm"` and
can be read with `GET /api/traffic?source=mitm` (or the traffic MCP tools and
CLI). A store failure drops the capture record and never fails the proxied
request.

## Endpoints and RBAC

No agent MCP tool is registered. The operator API adds:

| Method | Path | Permission | Purpose |
| --- | --- | --- | --- |
| `GET` | `/api/mitm/status` | `mitm:read` | Listener state, guard summary, counters and CA public metadata (never the key) |
| `GET` | `/api/mitm/ca.crt` | `mitm:read` | Download the public CA certificate PEM (`Cache-Control: no-store`) |

`mitm:write` is reserved for any future control-plane mutation; the current API
is read-only. Captured exchanges use the traffic endpoints and their existing
RBAC (`audit:read`, `audit:delete`, `mcp:execute` for replay).

## Honest limits

- **Loopback only.** `listen_addr` must be a loopback address and the bound
  address is verified after listen; non-loopback bindings are rejected at
  configuration time and at startup.
- **Hosted demo refused.** `mitm.enabled: true` makes demo startup fail closed
  with `mitm.ErrDemoDisabled`; `/api/mitm*` is also on the demo deny list.
- **Explicit interception only.** A client must be configured to use the proxy
  and trust the CA. Kestrel does not transparently capture other processes.
- **Inspection is bounded.** HTTP/2 and HTTP/1.1 headers are subject to Go
  HTTP server limits; bodies are clipped for capture; WebSocket frames are
  relayed blind; certificate pinning in the client will make interception fail
  (as intended).
- **Not proof of testing.** Captured requests are observations. They do not by
  themselves prove a vulnerability, coverage or authorization; use the scope
  guard and authorization receipts for the engagement itself.
- **Trust the host.** The CA private key and running Kestrel process are as
  sensitive as any other operator credential; restrict file permissions and API
  access accordingly.
