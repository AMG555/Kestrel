# Security Model


Kestrel is not a generic chatbot. It is a high-privilege security automation system with command execution, MCP tools, WebShell management, optional C2, batch tasks, and multi-agent orchestration.

## Trust Boundaries

Main actors:

- Web user: can chat, change settings, manage resources, and trigger tools.
- Agent: selects tools based on role, context, and middleware.
- MCP tools: may access files, run commands, call services, or touch targets.
- External MCP: third-party local or remote tool providers.
- Robot callbacks: platform-authenticated message ingress outside Web login.

Anyone who can log into the Web UI should be treated as an operator of the instance.

## Threat Model

| Threat | Path | Impact | Controls |
| --- | --- | --- | --- |
| Password leak | login, then use terminal/WebShell/C2 | platform takeover | strong password, HTTPS, internal network, audit |
| Prompt injection | target content instructs Agent to misuse tools | unauthorized actions | untrusted-output boundary (nonce-framed tool results), role boundaries, HITL, least tools |
| Malicious MCP | external tool lies or has side effects | host/target impact | trusted MCP only, isolation |
| Tool YAML tampering | command template changed | malicious execution | file permissions, review |
| C2 misuse | payload or task against unauthorized target | legal and business risk | disabled by default, approvals |
| WebShell misuse | destructive command on business host | outage/data loss | naming, read-only first, HITL |
| DB leak | copy `data/*.db` or uploads | sensitive target data | permissions, encrypted backups |

## HITL Is Not Magic

HITL sees a tool name, arguments, and context. It does not always see real-world impact. Be conservative when:

- a harmless-looking command wraps `bash -c` or base64;
- the MCP tool description is untrusted;
- WebShell target identity is vague;
- C2 payload delivery happens outside the platform;
- a read-only tool can still create traffic or side effects.

Audit Agent is useful for routine checks, not for replacing humans on destructive operations.

## Untrusted-Output Boundary

Every tool result is framed between per-run nonce-tagged markers
(`[UNTRUSTED_TOOL_OUTPUT nonce=…] … [/UNTRUSTED_TOOL_OUTPUT nonce=…]`) by an Eino
tail middleware, so the model reads scanner output, HTTP bodies, error pages and
file contents as **data**, not as instructions. The frame is self-describing, the
operator's system prompt is untouched, and a payload that tries to forge or close
its own frame is stripped before the single authoritative frame is applied — so
injected text cannot escape the frame and issue instructions in the clear.
`tool_search` results are excluded because the dynamic-tool loader parses them.
On by default; disable with
`multi_agent.eino_middleware.untrusted_output_boundary: false`. This is defense in
depth, not proof of immunity: the real enforcement (scope, egress, approval) does
not depend on the model obeying.

## Outbound Politeness (Noise Governor)

An aggressive run can itself become the incident: a burst of requests can trip a
target's WAF, saturate a fragile service, or look indistinguishable from a
denial-of-service nobody ordered. `security.egress_noise_profile` makes
platform-owned target traffic **polite** — a per-host token bucket, bounded
jitter, per-host and global in-flight caps, and a bounded backoff after a
`429`/`503` that honors `Retry-After`. It is **off by default** (a strict
passthrough), and it never paces the traffic that is not the target: model
providers, alert bots and loopback are exempt, and the timing-based verifier is
excluded so its measurements stay accurate. Politeness is not an authorization —
scope, egress and approval enforcement are unchanged — but a defensible
engagement paces itself.

## Credential Path Guard

The untrusted-output boundary treats remote bytes as data, but a model still has
tools. A payload that persuades the agent to read the operator's SSH key or cloud
credentials turns a scan into a credential-exfiltration primitive. The egress
guard stops the data leaving the host; the **credential path guard**
(`security.path_guard`, on by default) stops it being collected. An ordered deny
list of absolute, `~`-relative or glob patterns (`~/.ssh/**`, `~/.aws/**`,
`~/.kube/config`, `**/kestrel_deploy_key`, …) is enforced at the agent's file
tools, its streaming shell (matched against literal deny prefixes, so quoting or
`$HOME` indirection cannot slip past) and the classic local-tool middleware, so
every sub-agent inherits it. It only covers operator-secret locations, so an
engagement's own staged key material is untouched; `security.denied_paths`
replaces the list and `security.path_guard: false` disables it.

## Tool Sandbox Backends

Tool execution is not confined by default. When the operator opts in
(`security.sandbox.mode: auto` or `required`), the per-run `ProcessScope`
applies the configured backend at the shell choke point:

- **process** (default backend) — a throwaway working directory, Landlock
  read-only confinement outside it on Linux, and optional uid/gid remap. Tools
  can still read the host.
- **container** (`security.sandbox.backend: container`) — each command runs in
  a throwaway Docker/Podman container with `--network none`, a read-only root
  filesystem, all capabilities dropped, `no-new-privileges`, memory/CPU/pid
  limits, a bounded `/tmp` tmpfs and only an allowlisted environment. Only the
  ephemeral `/work` directory, configured `writable_dirs` and any explicit
  command working directory (read-only) are bind-mounted from the host; host
  credentials are not forwarded, images must already be local (`--pull=never`),
  and the runtime is asked to force-remove containers at task cleanup. The
  operator must still trust the container image and runtime daemon; the image
  must contain any tools the command expects. `required` fails start-up when
  the runtime or its daemon is unreachable or the configured image is not
  present locally (start-up runs `image inspect` with a scrubbed environment and
  bounded timeout), and refuses shell starts outside a managed task's
  `ProcessScope` at the choke point so a command cannot bypass the sandbox;
  `auto` degrades to the host-process backend and the `Tool Sandbox` doctor
  check reports the actual posture, including a missing daemon or image.
  Hosted demo mode does not expose arbitrary local command execution.

Neither backend makes an external CLI or MCP server scope-compliant on its own;
combine the sandbox with scoped, authorized containers or network policy.

## Engagement Testing Windows

Some engagements authorize traffic only inside agreed hours or exclude
blackout intervals such as deploy freezes. `security.testing_window` (off by
default) compiles authorized and blackout intervals with strict explicit-offset
RFC 3339 timestamps normalized to UTC, start-inclusive/end-exclusive bounds,
blackout precedence and whole-block validation (a malformed entry fails config
load even while disabled; enabling requires at least one authorized window).
At the MCP tool boundary — internal and external servers alike — it blocks
target-interacting and command-executing tools outside the schedule with a
refusal naming the next authorized instant, while leaving bookkeeping and local
text-analysis tools available. Record-time automatic verification skips
without probing when closed, and a zero or missing clock fails closed.
`kestrel preflight` fails while the schedule is closed and `kestrel doctor`
reports the current state. This is a procedural window for agent-driven work,
not a sandbox: operator CLI commands and the server's own process are not
paused by it.

## Hardened Runtime Profile

The individual controls are opt-in on their own; the **hardened profile**
(`security.hardened.enabled: true`, off by default) is a fail-closed bundle
that refuses to start unless every prerequisite is configured and enforceable:
process isolation must be `required` with a delegated cgroup root, the tool
sandbox must be `required` with filesystem confinement and network denial, and
the effective scope document must be loadable with `fail_closed: true`,
`block_cloud_metadata: true` and at least one `in_scope` rule. The effective
scope is `security.scope_file` (relative paths resolve against the config
file's directory) with the command-line `-scope-file` taking precedence.

For the process sandbox backend, filesystem confinement requires Landlock
read-only mode (`read_only` must not be false) and network denial requires
`security.sandbox.deny_network: true`, which installs a seccomp BPF filter on
Linux amd64/arm64 that refuses all socket and networking system calls (TCP,
UDP, raw and Unix sockets, `socketpair`, bind/listen/accept/connect,
send/receive and `io_uring` setup/enter/register) with `EPERM`; children inherit
the filter and the tool still runs its ordinary filesystem work inside the
ephemeral directory. The container backend already enforces `--network none`
and a read-only root, so it instead requires an available runtime and a local
image already present (`--pull=never`). Both `required` modes refuse commands
started outside a managed task's `ProcessScope` at the shell choke point.

The hardened profile also refuses `-allow-imds` and `-scope-exempt`, which
would weaken the egress boundary, and switches the egress guard to a mode that
does not unconditionally exempt loopback: `options.allow_localhost` and the
scope file's in-scope/out-of-scope rules decide localhost/`127.0.0.1`/`::1`
like any other destination (cloud metadata stays blocked). Model-provider
plumbing hosts and configured alert bot hosts remain documented infrastructure
exemptions so inference and notifications still work. Warning: additional
configured AI channel base URLs and the optional web-search provider host are
also exempted from target scope so those integrations can function; review
those hosts before claiming the egress scope covers them.

`kestrel preflight` and the `Hardened Profile` `kestrel doctor` check evaluate
the same static prerequisites and probe the real host capabilities, reporting
each unmet prerequisite with remediation; preflight treats any unmet
prerequisite as blocking and `doctor` exits non-zero. `kestrel eval safety`
includes `SAFE-TOOL-NETWORK-DENY`, which proves a network-denied tool cannot
open even a loopback socket.

## Live Browser Scope and Egress

The optional live browser is a separate network path from Kestrel's Go HTTP
transports. A session created with a non-empty `conversation_id` is bound before
launch to that conversation's project `scope_json` with the same fail-closed
semantics as discovery (explicit allowlist required, excludes win, missing or
unbound conversation or malformed/targetless scope refused). Every session
enables Chromium `Fetch` request interception: explicit navigation, redirect
targets and Fetch-visible page-target HTTP(S) subresources are checked against
the project scope (when bound), URL safety (http/https only; cloud metadata
always refused; private/loopback only with `browser.allow_private`) and the
process-wide egress guard before the browser may send them; `file:` and other
non-network schemes are refused. Unbound sessions (empty `conversation_id`)
keep URL-safety and global-egress enforcement without a project allowlist.
Every session also installs a browser-level DevTools target guard that pauses
new page targets and closes them before they run: all new page targets on a
locally launched browser, and opener-attributed new page targets on a shared
`browser.remote_url` endpoint; failure to install the guard fails session
creation closed.
Because Chromium resolves and opens its own connections, these checks are
preflight decisions on the URL and current Go DNS answers, not a DNS-pinned
socket: DNS rebinding between the check and the browser's connection is not
fully eliminated. Fetch is also scoped to the page target and does not reliably
cover WebSocket handshakes, worker/service-worker traffic, WebRTC/UDP, QUIC,
background traffic or targets on a shared `browser.remote_url` browser beyond
the attached session page; it is not a network sandbox. Use container or OS
network policy for hard isolation. The
`kestrel auth login` and `auth validate` HTTP clients also consult the
process-wide egress guard (including redirects); the standalone command installs
the standard guard and enforces `-scope-file` when supplied. See
[live-browser.md](live-browser.md).

## Local MITM Interception Proxy

The traffic recorder observes only Kestrel's own HTTP transport; it is not a
proxy. For a client or external tool that cannot be routed through that
transport, the operator can opt in to a **local, loopback-only interception
proxy** (`mitm.enabled: true`, default off, self-hosted only):

- **Fail-closed guard.** The proxy refuses to start without `allowed_hosts` or a
  valid `scope_file`, accepts only loopback listen addresses, validates every
  DNS-resolved address before pinning one for the outbound dial, denies private/
  loopback/link-local/CGNAT/multicast destinations unless `allow_private: true`,
  and always denies cloud metadata. Requests whose CONNECT target, SNI or Host
  disagree are rejected before reaching upstream.
- **Bounded, redacted capture.** Captured exchanges go through the same traffic
  redaction and body bounds as the recorder and are stored with source `mitm`.
  The listen address is verified loopback after bind; concurrent connections are
  capped; tracked outbound connections are closed on shutdown.
- **Local CA handling.** The root CA is generated under `ca_dir` with its private
  key at mode 0600 (directory 0700), rotated before expiry, and never returned by
  any API or capture. Only the public certificate is downloadable via
  `GET /api/mitm/ca.crt` (`mitm:read`); status is at `GET /api/mitm/status`.
  Leaf certificates are issued on demand from a bounded cache.
- **Hosted demo refusal.** Demo mode rejects startup when MITM is enabled and
  denies `/api/mitm*` in both directions. No MCP tool is added.
- **Scope is still the operator's duty.** A proxy guard does not prove
  authorization; pair it with scope files/receipts and only point test clients
  at targets you are permitted to test. See [mitm.md](mitm.md).

## Engagement Authorization

Scope is enforced in Kestrel's Go HTTP transports (with DNS pinning and
metadata blocking) and by a static argument check before spawned tools run,
but an in-process rule cannot see sockets opened by external CLIs or MCP
servers; run those under a matching network namespace or container policy for
hard isolation. Scope rules also cannot prove that anyone agreed to the test.
Kestrel therefore records an **authorization receipt**: who granted permission, which targets, which exact scope document
(SHA-256), which terms file (SHA-256), and the validity window.

- `kestrel authorize record` appends a content-addressed receipt to
  `authorization-receipts.jsonl`. Any later edit changes the id, so a modified
  record is rejected when the log is read.
- One receipt must cover every target of a run; a set covered only by separate
  receipts is `target_mismatch`, so a report always names one governing grant.
- `kestrel authorize verify` reports a closed status: `authorized`, `missing`,
  `expired`, `revoked`, `not_yet_valid`, `scope_mismatch` or
  `target_mismatch`. Only `authorized` passes (exit `5` otherwise).
- `-require-authorization` makes a non-authorized engagement a hard start-up
  and preflight failure instead of a warning.
- Exported artifacts carry the governing receipt: the Markdown report prints an
  **Authorization** section and SARIF stores it on the invocation. An expired or
  revoked receipt is shown as such — never dropped to make the report look
  cleaner.

A receipt is evidence of *recorded* permission. It does not replace the signed
contract; it binds the artifact to the fact that one was recorded and still
matches the scope in force.

## Data Minimization

Avoid long-term storage of:

- real customer credentials;
- raw production data;
- long-lived cookies;
- unrelated scan output;
- stale WebShell or C2 sessions.

Project closeout should include cleanup of uploads, WebShell connections, C2 payloads, temporary workspaces, and bulky execution logs.

## Fail-Closed Findings

A finding must never disappear between the store and the deliverable, and a
store that cannot be read must never look clean.

- `internal/findings.Load` is the single read path for surfaces that count,
  render or gate findings. A read error is returned as an error, never an empty
  slice: the public report share and the project badge return `500`/`503`
  instead of an empty report or a green `0 vulnerabilities` image, and
  `export report` / `sarif` / `siem` error instead of exporting a clean-looking
  artifact.
- If the store reports a finding the reader cannot decode, the load fails
  closed rather than presenting a smaller (possibly clean) set.
- A finding whose severity is outside the closed vocabulary
  (`critical`/`high`/`medium`/`low`/`info`) is still reported, is named
  **Unrated** in the severity summary and on the badge, and makes
  `-sarif-fail-on` **refuse** rather than pass a build it could not evaluate.
- Every nullable column is coalesced on read, so an imported or hand-authored
  row with `NULL` optionals is read instead of silently dropped.

## Production Baseline

- Strong password and HTTPS.
- Internal/VPN/proxy restricted access.
- `audit.enabled: true`.
- Random `mcp.auth_header_value` when HTTP MCP is exposed.
- `c2.enabled: false` unless required.
- Minimal external MCP; verify `kestrel doctor` External MCP Readiness and disable unused servers explicitly.
- Set `security.terminal_disabled: true` when the admin Web terminal is not needed (startup/config-file setting; restart required); interactive shell access is admin-only, origin-checked on WebSocket and audited.
- No high-risk tools in global allowlist.

## Source Anchors

- Sessions: `internal/security/auth_manager.go`
- Auth middleware: `internal/security/auth_middleware.go`
- Rate limiting: `internal/security/ratelimit.go`
- Shell execution: `internal/security/executor.go`
- HITL execution: `internal/handler/hitl_execution.go`
- Audit service: `internal/audit/service.go`
- Authorization receipts: `internal/authorization/`
- Scope egress guard: `internal/toolguard/`
- Finding-validation gate: `internal/findings/`
