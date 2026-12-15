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
  width: 1280
  height: 800
  idle_timeout_seconds: 600
  max_sessions: 4
```

The feature is off by default. With `enabled: false` no process is launched and
every endpoint reports the feature as unavailable — it does not pretend a
session exists. `browser.*` is read at start-up, so a change takes effect on the
next restart; sessions already running are kept until they close or go idle.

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

Four MCP tools:

| Tool | What it does |
| --- | --- |
| `browser_open` | Start a session (optionally tied to a conversation), navigate to a URL, return the id and page text. |
| `browser_snapshot` | Return the current URL, title, a bounded text extraction and the interactive elements with their boxes. |
| `browser_act` | Click (by CSS selector, visible label, or x/y), move, scroll, type or press a key — only while the agent holds the lease. |
| `browser_list` | List the live sessions with their ids, conversations, URLs, controllers and idle seconds, so an agent can recover a lost id. |
| `browser_close` | Close the session and its throwaway profile. |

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
  through the platform's HTTP transport, so they are not in
  [the outbound traffic log](traffic-log.md); they are governed by the
  navigation guard above.
