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

Six MCP tools:

| Tool | What it does |
| --- | --- |
| `browser_open` | Start a session (optionally tied to a conversation), navigate to a URL, return the id and page text. Navigation is bounded; a stalled page returns `navigate_error` and, when readable, a best-effort `page` marked `page_partial`. |
| `browser_snapshot` | Return the current URL, title, a bounded text extraction and the interactive elements with their boxes. |
| `browser_act` | Click (by CSS selector, visible label, or x/y), move, scroll, type or press a key — only while the agent holds the lease. |
| `browser_list` | List the live sessions with their ids, conversations, URLs, controllers and idle seconds, so an agent can recover a lost id. |
| `browser_close` | Close the session and its throwaway profile. |
| `browser_network` | Read bounded captured request metadata when `browser.network_capture` is enabled: XHR/fetch API calls, documents, scripts, assets and WebSockets with method, redacted URL, resource type, status, MIME type, timing, redirect and failure state. |
| `browser_export_network` | When `browser.network_capture_to_traffic` is also enabled, copy completed/failed `http(s)` captured metadata from one session into the durable traffic log with source `browser`; pending and non-`http(s)` entries are reported as skipped, and no headers, cookies, bodies or network requests are involved. |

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
`audit:write` (the MCP tool is registered only when both config flags are on).
Each call inspects at most 100 entries matching the same filters as
`browser_network`; only completed or failed `http`/`https` entries are stored,
while pending requests and non-`http(s)` schemes such as `wss:` are counted as
`skipped_pending` and `skipped_scheme` rather than silently dropped. Export
performs no network request, invents no headers or bodies (the stored exchange
has method, redacted URL, host/scheme, status, duration and failure text only),
and reports `next_sequence` so callers can advance a cursor without duplicates.
An export is an observation copied from the browser capture, not proof of
testing or a replay.

## HTTP API

All routes require a session and are permission-checked: reading needs
`browser:read`, starting, driving or closing needs `browser:control`.

| Method and path | Purpose |
| --- | --- |
| `GET /api/browser` | Availability, reason, and open sessions. |
| `POST /api/browser` | Create a session (`conversation_id` optional). |
| `GET /api/browser/:id` | Session status; the URL and title are refreshed from the page before answering. |
| `DELETE /api/browser/:id` | Close a session. |
| `POST /api/browser/:id/navigate` | Open a URL. |
| `GET /api/browser/:id/snapshot` | URL, title, bounded text, and interactive elements with x/y/width/height. |
| `GET /api/browser/:id/network` | Bounded captured request metadata (`resource_type`, `method`, `state`, `contains`, `since_sequence`, `limit` query parameters); reports `enabled: false` when `browser.network_capture` is off. |
| `POST /api/browser/:id/network/export` | Copy bounded captured metadata into the traffic log as source `browser` (default-off `browser.network_capture_to_traffic`; requires `browser:control` + `audit:write`; JSON body supports the same filters plus `since_sequence` and `limit`; refuses `state: pending`). |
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

- **Only http and https.** `file:`, `javascript:`, `data:` and everything else
  are refused before the browser sees them.
- **Cloud metadata endpoints are always refused**, including a hostname that
  resolves to one. A name is not trusted just because it is not an IP literal.
- **Loopback and private addresses are refused by default.** `allow_private:
  true` is for a local lab; it does not unlock the metadata endpoints.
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

## What it is not

- **Not a remote desktop.** It streams the page viewport, not the desktop, and
  there is no clipboard, file transfer or audio.
- **Not a browser extension.** No extension is installed or required; the
  console is a normal page and the browser is server-side.
- **Not a recorder.** Frames are cached for a fraction of a second to serve
  several viewers cheaply and are not written to disk. Navigation and input are
  visible in the session status, not in a replayable video.
- **Not multi-tab.** One session is one page target. Opening a second page
  needs a second session (`browser.max_sessions`).
- **Not a substitute for the traffic log.** A browser's own requests do not pass
  through the platform's HTTP transport, so by default they are not in
  [the outbound traffic log](traffic-log.md). With
  `browser.network_capture_to_traffic: true` an explicit export copies the
  session's metadata-only observations into that log with source `browser`;
  that copy is still browser metadata, not the platform's outbound request
  receipt or a replayable request/response capture.
- **Not a full proxy or HAR capture.** It does not read bodies, replay captured
  requests, intercept TLS, capture WebSocket frames or store a HAR file.
