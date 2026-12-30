# Live Browser

An agent that finds an XSS or an exposed admin panel can say so, but nobody can
see it happen. The live browser closes that gap: a real Chromium page the agent
drives through its tools, streamed to the console as frames, that an operator
can take over and drive by hand — and then hand back.

It is one session shared by both sides. The agent does not own an invisible
browser while the human watches a screenshot; they are looking at the same page,
and whoever holds the input lease is the one driving it.

## Enabling it

```yaml
browser:
  enabled: true
  # binary: /usr/bin/chromium    # empty probes PATH, then KESTREL_BROWSER_BINARY
  # remote_url: ""               # or attach to an existing DevTools endpoint
  headless: true
  # no_sandbox: false            # some containers require true
  # allow_private: false         # a local lab target; metadata stays blocked
  # network_capture: false       # bounded request metadata for browser_network
  # network_capture_to_traffic: false # explicit export of captured metadata to traffic log
  # auth_capture_enabled: false  # inject saved security.auth_session_file cookies (demo refused)
  width: 1280
  height: 800
  idle_timeout_seconds: 600
  max_sessions: 4
```

The feature is off by default. With `enabled: false` no process is launched and
every endpoint reports the feature as unavailable — it does not pretend a
session exists. `browser.network_capture` is a second, independent opt-in (off
by default) that turns on bounded request-metadata capture for the page's own
traffic; with it off no DevTools Network domain command is sent and nothing is
retained. `browser.*` is read at start-up, so a change takes effect on the next
restart; sessions already running are kept until they close or go idle.
Project scope (see below) is read from the conversation's project record when
each session is created instead.

The browser binary is, in order: `browser.binary`, `KESTREL_BROWSER_BINARY`,
then `chromium`, `chromium-browser`, `google-chrome`, `google-chrome-stable` or
`chrome` on `PATH`. If none exists, the console says so and `browser.enabled:
true` logs a warning at start-up rather than failing the process. Pointing
`browser.remote_url` at a running DevTools endpoint (`http://host:9222`) skips
the launch and attaches to that browser instead.

## What the operator gets

The **Live Browser** page in the console lists sessions, streams the selected
page at a few frames a second, shows the page text the agent is reading, and
offers a URL bar plus **Take control** / **Hand back to agent**.

While the operator holds the lease, clicks on the frame are sent as input at the
matching CSS-pixel coordinate, the mouse wheel scrolls, and a text box plus key
buttons type and press keys. While the agent holds the lease, the same controls
are hidden and the operator's input is refused, so the two cannot fight over the
page.

## What the agent gets

Eight MCP tools (two are registered only when their default-off configuration
flags are enabled):

| Tool | What it does |
| --- | --- |
| `browser_open` | Start a session (optionally tied to a conversation), navigate to a URL, return the id and page text. Navigation is bounded; a stalled page returns `navigate_error` and, when readable, a best-effort `page` marked `page_partial`. Conversation-bound sessions enforce the project scope before launch and on navigation, redirects and Fetch-visible page HTTP(S) requests. New page targets (`window.open`, `target=_blank`) are closed before they run or load. |
| `browser_snapshot` | Return the current URL, title, a bounded text extraction and the interactive elements with their boxes. |
| `browser_act` | Click (by CSS selector, visible label, or x/y), move, scroll, type or press a key — only while the agent holds the lease. |
| `browser_list` | List the live sessions with their ids, conversations, URLs, controllers and idle seconds, so an agent can recover a lost id. |
| `browser_close` | Close the session and its throwaway profile. |
| `browser_network` | Read bounded captured request metadata when `browser.network_capture` is enabled: XHR/fetch API calls, documents, scripts, assets and WebSockets with method, redacted URL, resource type, status, MIME type, timing, redirect and failure state. |
| `browser_export_network` | When `browser.network_capture_to_traffic` is also enabled, copy completed/failed `http(s)` captured metadata from one session into the durable traffic log with source `browser`; pending and non-`http(s)` entries are reported as skipped, and no headers, cookies, bodies or network requests are involved. |
| `browser_capture_authenticated` | When `browser.auth_capture_enabled` is true, inject the cookie session saved by `kestrel auth login` (`security.auth_session_file`) either into an existing session (`session_id`, no navigation) or into a turnkey one-shot capture (`url`, with optional metadata-only `export`). Returns a value-free auth summary (login host, injected/skipped counts, cookie names/domains/paths/flags only). |

### Bounded navigation and stalled pages

`Page.navigate` is bounded by the session's navigation timeout (default 20
seconds) and the readiness/evaluate polls after it use their own short
per-call bounds, so a page whose network request or main thread stalls cannot
pin `browser_open` for the whole outer 60-second tool timeout. When navigation
times out, `browser_open` keeps the session and takes a best-effort snapshot
under a separate 5-second context: the result carries `navigate_error`, and
`page` (with `page_partial: true`) when the current document is still readable,
or `snapshot_error` when it is not. Agents are told to try direct HTTP requests
after a browser timeout instead of retrying the stalled browser repeatedly.

The snapshot also lists the interactive elements — links, buttons, inputs,
selects, `[role=button]`, `[onclick]`, `contenteditable` — each with `x`, `y`,
`width` and `height` in CSS pixels, plus `href` for links. Elements in the
viewport are listed first, so header chrome and hidden skip links do not crowd
out the page, and the list is capped at 40. The agent clicks one
by sending its center to `browser_act`, or more reliably by `label` (its visible
text) or `selector`: the position is resolved at the moment of the click, so a
page that reflows between snapshot and click cannot make the click miss. Without
the boxes or targeting it would have to guess where a control sits, since it
never receives pixels. The list is capped at 40 visible elements.

The agent reasons about **text, not pixels**. It reads the extracted page text
and drives the page; it does not receive screenshots, and no image model is
called. That is a deliberate limit: the frame stream is for the human.

### Network activity capture

With `browser.network_capture: true` the session enables Chromium's Network
domain and records metadata for requests the page itself makes — document
navigations, scripts, stylesheets, images, XHR/fetch API calls and WebSockets.
That is how JavaScript-driven SPA traffic that never appears in the DOM becomes
observable to the agent and the console. The record contains the method,
redacted URL, resource type, status, MIME type, timing, encoded size, redirect
flag and failure state; redirects retain both the redirecting request and its
target, and WebSocket handshakes record their status.

Capture is deliberately metadata-only and bounded:

- **No secrets.** Request/response headers, cookies, post data and bodies are
  never captured. URLs have userinfo and sensitive query values redacted through
  the same redaction rules as the outbound traffic log, and long URLs are
  truncated with a flag.
- **Bounded retention.** A session retains at most 500 entries; older entries
  are evicted and the dropped count is reported alongside the total observed, so
  a reader can tell the view is incomplete.
- **Filters for polling.** `browser_network` and
  `GET /api/browser/:id/network` accept `resource_type`, `method`, `state`
  (`pending` / `completed` / `failed`), `contains` (URL substring), `limit`
  (default 100, max 500) and `since_sequence`. With `since_sequence`, the first
  matching entries after the cursor are returned and `next_sequence` advances to
  the last returned entry so polling does not skip work.
- **Honest scope.** Captured requests are observations of what the page loaded,
  not proof that an endpoint is reachable with credentials, was tested or is
  vulnerable. The capture does not replay or resend requests and does not
  replace a class-aware verification run.

### Exporting captured metadata into the traffic log

A third, independent opt-in (`browser.network_capture_to_traffic`, default
`false`) lets an operator or agent copy captured browser metadata into the
durable traffic log with source `"browser"` for unified review, HAR export and
filtering. It is ineffective unless `browser.network_capture` is also true, is
unavailable in hosted demo mode, and requires both `browser:control` and
`audit:write`, each with `all` scope because the browser manager and traffic log
are process-global (the MCP tool is registered only when both config flags are on).
Each call inspects at most 100 entries matching the same filters as
`browser_network`; only completed or failed `http`/`https` entries are stored,
while pending requests and non-`http(s)` schemes such as `wss:` are counted as
`skipped_pending` and `skipped_scheme` rather than silently dropped. Export
performs no network request, invents no headers or bodies (the stored exchange
has method, redacted URL, host/scheme, status, duration and failure text only),
and reports `next_sequence` so callers can advance a cursor without duplicates.
An export is an observation copied from the browser capture, not proof of
testing or a replay.

### Authenticated capture from a saved login

An application behind a login needs the authenticated view, not the login page.
When `browser.auth_capture_enabled: true` (default `false`) the live browser can
inject the cookie session produced by `kestrel auth login` and configured
through `security.auth_session_file` (resolved relative to the config file).
The API and MCP tool never accept a session-file path from the caller: only the
operator-configured file is read, freshly on each call, so a refreshed login is
picked up without restarting the server.

The cookies are sent to the browser over DevTools `Network.setCookies` and are
validated fail-closed first:

- **Bounded shape.** At most 200 cookies; names and values must be valid cookie
  octets without control characters or `;`, with size caps on name, value,
  domain and path. The session schema version and saved `LoginURL` must be
  valid `http(s)`.
- **Scoped to the login host.** A cookie with no saved `Domain` stays a
  host-only cookie (sent with `url`, no `domain` attribute), so the browser
  does not widen it to subdomains. An explicit `Domain` must equal the saved
  login host or be a parent domain of it (for example `.example.com` for
  `app.example.com`); unrelated or sibling domains, bare/public-suffix-like
  names and IP login hosts with domain cookies are rejected rather than
  guessed.
- **Expiry and emptiness.** Cookies past their saved expiry are skipped and
  counted as `skipped_expired`; if no usable cookie remains the call fails
  closed instead of navigating unauthenticated. Malformed cookies reject the
  whole injection.
- **No value disclosure.** Results, audit records and errors report only
  `login_host`, counts and cookie summaries (`name`, `domain`, `path`,
  `host_only`, `secure`, `http_only`). Cookie values are never returned or
  logged; errors do not echo them. A DevTools failure returns `502` on the HTTP
  route without the value.

Two surfaces share that injection path:

- **Turnkey one-shot capture** — `POST /api/browser/auth-capture` with
  `{"url":"https://app.example.com/dashboard"}` (MCP
  `browser_capture_authenticated` without `session_id`). It creates a throwaway
  session, injects the saved cookies, navigates through the same
  http/https, cloud-metadata, private-address, project-scope, global-egress and
  request-interception enforcement as `browser_open`, takes a snapshot,
  optionally captures the bounded network metadata, optionally exports it to
  the traffic log, and closes the session on every success or failure path. The response carries `session_closed: true` and the final
  closed status. Refused navigation targets fail before a browser session is
  launched.
- **Inject into an existing session** — `POST /api/browser/:id/auth` (MCP
  `browser_capture_authenticated` with `session_id`) injects the cookies into
  the session without navigating or closing it, for interactive post-login
  browsing. Export is not accepted in this mode; inject first and then use
  `browser_network` / `browser_export_network` explicitly.

Exporting from a one-shot capture reuses the existing metadata-only export
flags and permissions: `browser.network_capture` and
`browser.network_capture_to_traffic` must both be true, the route already
requires `browser:control` with `all` scope and the handler additionally
requires `audit:write` with `all` scope (the MCP authorizer requires both scopes
whenever `export` is true), and only completed/failed `http(s)` request metadata is stored with source
`browser` — no headers, cookies, post data or bodies are captured or invented.
With `browser.network_capture_to_traffic: false` or `browser.network_capture:
false`, `export: true` is refused with `403` instead of silently doing nothing.

`browser.auth_capture_enabled` defaults to `false`; when it is false the HTTP
routes answer `403` and `browser_capture_authenticated` is not registered, so
the zero-config MCP tool count is unchanged. `security.auth_session_file` being
empty is also a `403` fail-closed refusal; a missing or invalid saved session
file is `400`; refused targets are `400`; an unavailable browser is `503`.
Hosted demo mode refuses both routes (`403`, `"demo": true`) and skips the tool
entirely even if a deployment config turns the flag on. An injected session is
not proof that the target still accepts it — a stale cookie can still land back
on the login page. Check the returned page, or re-prove the saved session with
`kestrel auth validate`, before relying on authenticated coverage; the capture
is observation, not vulnerability proof.

## Project scope and request interception

A session started with a non-empty `conversation_id` (via `POST /api/browser`,
`browser_open`, the MCP tool's current conversation, or one-shot
`browser_capture_authenticated`) is bound at creation to that conversation's
project scope:

- **Fail-closed binding.** The conversation must exist, be bound to a project,
  and the project's `scope_json` must parse with at least one explicit target
  (`targets`, `domains` or `in_scope` aliases; `out_of_scope`/exclude rules
  always win, and URL, domain, wildcard, IP and CIDR forms are supported). A
  missing or unbound conversation, deleted project, database failure, empty or
  malformed `scope_json`, or targetless scope refuses session creation
  (HTTP `400`) before any browser process starts. Scope is resolved once per
  session; editing the project scope does not change an already-running
  session.
- **Unbound sessions.** An empty `conversation_id` remains unbound: no project
  allowlist is attached, but navigation, redirects and Fetch-visible page-target
  HTTP(S) requests still enforce the http/https, cloud-metadata,
  private/loopback (unless `browser.allow_private`) and global egress checks.
- **Request-stage interception.** Every session enables DevTools `Fetch`
  interception at the request stage for `*` before it is returned; a browser
  that cannot enable interception fails session creation closed. Explicit
  navigation, redirect targets and Fetch-visible page-target HTTP(S)
  subresources (documents, scripts, XHR/fetch, frames, images and similar) are
  paused and checked against the bound project scope, URL safety rules and the
  process-wide egress guard before being continued; refused requests fail with
  `BlockedByClient`. `http`/`https` are evaluated, `ws`/`wss` are evaluated as
  their http/https equivalent if a browser reports them through Fetch, `data:`,
  `blob:` and `about:` are continued locally, and every other scheme (`file:`,
  `ftp:` and so on) is refused. Resolved addresses are checked too: metadata
  and private answers are refused, excluded CIDRs win, and with CIDR-only
  authorization every resolved address must be in scope.
- **New page targets are closed before load.** Every session installs a
  browser-level DevTools target guard before creation returns: it uses
  `Target.setAutoAttach` with a `page` filter and `waitForDebuggerOnStart` so a
  new page target (`window.open`, `target=_blank` and similar) is paused before
  it runs. For a locally launched browser, every new page target other than the
  session page is closed with `Target.closeTarget`; on a shared
  `browser.remote_url` endpoint only new page targets attributed to this
  session page's opener ID are closed, and unrelated targets are resumed. A
  browser that exposes no browser-level DevTools endpoint or refuses the guard
  fails session creation closed. The guard covers page targets, not workers,
  service workers or utility targets.
- **Honest DNS and network-boundary limitation.** Chromium resolves and opens
  its own connections outside Kestrel's DNS-pinned Go HTTP transport. The guard
  and interception checks are preflight checks of the URL and the addresses Go
  resolves at check time; they do not pin Chromium's DNS resolution to those
  addresses. A DNS-rebinding/TOCTOU change between the check and the browser's
  connection is therefore not fully eliminated, and the process-wide egress
  guard is consulted as a destination check rather than routing browser sockets
  through the Go dialer. Fetch interception is also scoped to the page target:
  Chromium does not reliably surface WebSocket handshakes as Fetch pauses, and
  dedicated/service-worker traffic, WebRTC/UDP, QUIC, background/preconnect
  traffic and targets on a shared `browser.remote_url` browser beyond the
  attached session page are outside Kestrel's Fetch preflight control. The
  target guard closes only page targets (and only opener-attributed ones on a
  shared remote browser). This is not a network sandbox. Use OS or container
  network policy (or a controlled outbound proxy) when hard network isolation
  is required.

## HTTP API

All routes require a session and are permission-checked: reading needs
`browser:read` and starting, driving or closing needs `browser:control`. Both
permissions require `all` scope because live sessions live in one process-global
manager without per-user ownership; an `assigned` or `own`-scoped browser
permission is refused, and the built-in browser MCP tools enforce the same
boundary. Exporting metadata to the traffic log additionally requires
`audit:write` with `all` scope.

| Method and path | Purpose |
| --- | --- |
| `GET /api/browser` | Availability, reason, and open sessions. |
| `POST /api/browser` | Create a session (`conversation_id` optional; a non-empty conversation must resolve to a project with a fail-closed `scope_json` or creation is refused `400`). |
| `GET /api/browser/:id` | Session status; the URL and title are refreshed from the page before answering. |
| `DELETE /api/browser/:id` | Close a session. |
| `POST /api/browser/:id/navigate` | Open a URL. |
| `GET /api/browser/:id/snapshot` | URL, title, bounded text, and interactive elements with x/y/width/height. |
| `GET /api/browser/:id/network` | Bounded captured request metadata (`resource_type`, `method`, `state`, `contains`, `since_sequence`, `limit` query parameters); reports `enabled: false` when `browser.network_capture` is off. |
| `POST /api/browser/:id/network/export` | Copy bounded captured metadata into the traffic log as source `browser` (default-off `browser.network_capture_to_traffic`; requires `browser:control` and `audit:write` with `all` scope; JSON body supports the same filters plus `since_sequence` and `limit`; refuses `state: pending`). |
| `POST /api/browser/auth-capture` | Turnkey authenticated one-shot capture: create a throwaway session, inject the saved `security.auth_session_file` cookies, navigate the requested `url` through the same scope and safety checks, snapshot, optionally capture/export metadata (`export: true` also needs `browser.network_capture`, `browser.network_capture_to_traffic` and `audit:write` with `all` scope), and close the session on every path (default-off `browser.auth_capture_enabled`; demo refused). |
| `POST /api/browser/:id/auth` | Inject the saved `security.auth_session_file` cookies into an existing session without navigating or closing it (default-off `browser.auth_capture_enabled`; demo refused). |
| `GET /api/browser/:id/frame` | One JPEG of the viewport. |
| `GET /api/browser/:id/stream` | `multipart/x-mixed-replace` frame stream for a client that can send the auth header. |
| `POST /api/browser/:id/control` | `{"controller":"operator"}` or `"agent"`. |
| `POST /api/browser/:id/input` | Operator input event (click, move, scroll, type, key). |

An operator take-over does not expire on its own; it is released explicitly.
The session's idle timeout is a separate lifecycle guard, and every captured
frame counts as activity so watching a page keeps it alive.

The console polls `/frame` and turns each response into a blob URL, because an
`<img>` cannot send a bearer token and a token in the query string would end up
in access logs and history. `/stream` is there for a client that can stream with
the header (a `curl -H "Authorization: …"`, an SDK); the query-token shortcut is
deliberately limited to SSE and WebSocket upgrades, so it does not apply to an
image URL.

## Security boundaries

- **Only http and https for navigation.** Explicit navigation and auth-capture
  targets using `file:`, `javascript:`, `data:` and every other non-http(s)
  scheme are refused before the browser sees them. Page-initiated `data:`,
  `blob:` and `about:` requests are local and continued; other intercepted
  schemes (`file:`, `ftp:` and so on) are refused with `BlockedByClient`.
- **Cloud metadata endpoints are always refused**, including a hostname that
  resolves to one. A name is not trusted just because it is not an IP literal.
- **Loopback and private addresses are refused by default.** `allow_private:
  true` is for a local lab; it does not unlock the metadata endpoints.
- **Project scope, redirects and Fetch-visible requests are enforced fail
  closed within the Fetch boundary.** A conversation-bound session requires a
  usable project `scope_json` before launch; every session uses request-stage
  Fetch interception so navigation, redirects and Fetch-visible page-target
  HTTP(S) requests are checked against project scope (when bound), URL safety
  and the process-wide egress guard before being sent. See
  [Project scope and request interception](#project-scope-and-request-interception)
  for the binding rules and the honest DNS/network-boundary limitation; for hard
  isolation use container/OS network policy rather than treating CDP Fetch as a
  network sandbox.
- **New page targets are closed before load.** A browser-level DevTools target
  guard pauses new page targets and closes them before they run: all new page
  targets on a locally launched browser, and opener-attributed new page targets
  on a shared `browser.remote_url` endpoint. A browser that cannot install the
  guard fails session creation closed; see
  [Project scope and request interception](#project-scope-and-request-interception).
- **A throwaway profile per session.** The browser starts with a fresh
  `--user-data-dir`, no extensions, no sync and no first-run flow, and the
  profile directory is deleted when the session closes.
- **Input is a lease, not a suggestion.** Agent input during an operator
  take-over is refused by the session itself, not only by the API.
- **Network capture is opt-in metadata, not a wiretap.** It is off unless
  `browser.network_capture` is true, sends no extra Network command when off,
  and never reads headers, cookies, post data or bodies even when on; URLs pass
  through the shared redaction helper. Export to the traffic log is a separate
  default-off opt-in and still stores metadata only.
- **Saved-session injection is opt-in and value-private.** It is off unless
  `browser.auth_capture_enabled` is true, reads only the configured
  `security.auth_session_file`, pins cookies to the saved login host (or a
  validated parent domain), skips expired cookies, fails closed when no usable
  cookie remains, and never returns, logs or audits cookie values. A request
  cannot choose another session file or supply cookie values.

## What it is not

- **Not a remote desktop.** It streams the page viewport, not the desktop, and
  there is no clipboard, file transfer or audio.
- **Not a browser extension.** No extension is installed or required; the
  console is a normal page and the browser is server-side.
- **Not a recorder.** Frames are cached for a fraction of a second to serve
  several viewers cheaply and are not written to disk. Navigation and input are
  visible in the session status, not in a replayable video.
- **Not multi-tab.** One session is one page target. New page targets opened by
  the page (`window.open`, `target=_blank`) are closed before they run or load
  rather than adopted as extra tabs; opening a second page needs a second
  session (`browser.max_sessions`).
- **Not a substitute for the traffic log.** A browser's own requests do not pass
  through the platform's HTTP transport, so by default they are not in
  [the outbound traffic log](traffic-log.md). With
  `browser.network_capture_to_traffic: true` an explicit export copies the
  session's metadata-only observations into that log with source `browser`;
  that copy is still browser metadata, not the platform's outbound request
  receipt or a replayable request/response capture.
- **Not a full proxy or HAR capture.** It does not read bodies, replay captured
  requests, intercept TLS, capture WebSocket frames or store a HAR file.
- **Not a credential manager or an authentication oracle.** It injects the
  cookies from a saved `kestrel auth login` session; it does not replay login
  credentials, refresh cookies, bypass MFA, or prove that the target accepted
  the session. Validate the saved session and inspect the captured page before
  drawing conclusions.
