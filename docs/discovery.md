# Discovery and the exploration graph

Kestrel can map a target's HTTP surface before testing it. The **bounded surface
crawler** starts from explicit seed URLs, fetches only same-scope `GET` requests,
extracts the observable structure of each response and persists a per-project
**exploration graph** of nodes and edges.

It is opt-in and off by default. With `discovery.enabled: false` no discovery
tool is registered and no crawl request is made.

```yaml
discovery:
  enabled: true
  max_pages: 25              # optional; default 25, hard cap 200
  max_depth: 2               # optional; default 2, hard cap 5
  max_body_bytes: 262144     # optional; default 256 KiB, hard cap 2 MiB
  timeout_seconds: 10        # optional; default 10, hard cap 60
  max_duration_seconds: 60   # optional; default 60, hard cap 300
  allow_private: false       # local lab only; cloud metadata stays blocked
```

## What it does

When enabled, three project-scoped MCP tools are available:

| Tool | Permission | Purpose |
| --- | --- | --- |
| `crawl_surface` | `project:write` | Crawl one or more in-scope `seeds` into the project graph (`max_pages` / `max_depth` may narrow the configured limits, never widen them). |
| `list_surface_nodes` | `project:read` | List persisted nodes with optional `kind`, `host`, `method`, `query` and `limit` filters. |
| `get_surface_graph` | `project:read` | Return a bounded view of persisted nodes, edges and the latest crawl run. |

Every call requires the current conversation to be bound to a project. Graph
rows are stored per project in `discovery_runs`, `discovery_nodes` and
`discovery_edges`; deleting a project cascades those rows. Re-crawling the same
surface upserts nodes by `(project_id, node_key)` and edges by
`(project_id, from_node_id, to_node_id, kind)` instead of duplicating them,
keeping the first/last run IDs, earliest observed depth and creation timestamps.

### What is collected

Each crawl is `GET`-only and never submits a form or issues a non-`GET` method:

- **Pages and links** — `<a href>`, `<area href>`, `<base href>`, iframes, meta
  refresh, in-scope redirect `Location` targets, `robots.txt` `Sitemap:`
  directives and sitemap `<urlset>`/`<sitemapindex>` entries.
- **Forms, without submitting them** — action URL, method, enctype and named
  fields, with their input types and `required` flag.
- **Scripts and assets** — `<script src>` bodies are fetched once and scanned as
  text for absolute URLs and quoted root-relative paths; inline `<script>` text
  gets the same text scan. Stylesheets, icons, images, media and preload links
  are recorded as asset nodes.
- **API declarations** — fetched OpenAPI 3.x / Swagger 2.0 or Postman Collection
  v2.1 documents yield one endpoint node per declared path and HTTP method (`GET`
  and `POST` on the same path stay separate nodes), plus the specification
  title, version and declared base URLs.

The script scan is a regular-expression text pass, **not** a JavaScript engine:
it cannot evaluate computed URLs, bundles built at runtime or browser-rendered
single-page applications, and it can record strings that are not real endpoints.
Those candidate paths are never fetched by the crawler.

### Graph vocabulary

| Node kind | Meaning |
| --- | --- |
| `page` | Fetched HTML document (or a link discovered but not fetched because of a limit) |
| `endpoint` | Declared API operation or script-discovered candidate path |
| `form` | HTML form operation (keyed by method, action and sorted field names) |
| `script` | Fetched or discovered JavaScript resource |
| `asset` | Stylesheet, image, media, font, archive or other static resource |
| `robots` | `robots.txt` document and its recorded `Allow`/`Disallow` lines |
| `sitemap` | Sitemap or sitemap index document |
| `api_spec` | OpenAPI / Swagger specification document |

| Edge kind | From → to |
| --- | --- |
| `link` | Page → linked page, iframe or meta-refresh target |
| `form` | Page → form operation |
| `script` | Page → script resource |
| `asset` | Page → static asset |
| `iframe` | Page → iframe document |
| `sitemap` | Sitemap → child sitemap or page URL |
| `robots_sitemap` | `robots.txt` → declared sitemap |
| `redirect` | Requested URL → in-scope redirect target |
| `spec_endpoint` | API spec → declared endpoint operation |
| `inline_script` | Page → endpoint candidate found in inline script text |
| `script_endpoint` | Script → URL/path candidate found in script text |

## Optional passive technology hints

With `tech_fingerprint.enabled: true` (default off) the crawler also runs the
local-only passive analyzer over each response it already fetched and stores
detections under `attributes.technologies`; `crawl_surface` returns a deduplicated
`technologies` summary. No extra request is made, cookie values are never
returned, and detections are spoofable hints rather than proof. See
[Passive HTTP technology fingerprinting](tech-fingerprinting.md).

## Optional passive JavaScript capture analysis

With `js_analysis.enabled: true` (default off) the crawler also statically
analyzes each fetched script node and page inline script it already has, with
no extra requests: it stores a bounded, secret-value-free summary under
`attributes.javascript_analysis` (scripts) or
`attributes.inline_javascript_analysis` (page inline scripts) and the crawl
response includes a merged `javascript_analysis` summary (including DOM-XSS
lead counts and bounded source-to-sink pair names). Secret candidate values,
query parameter values and source-code excerpts are never returned or stored in
those summaries, source maps are never fetched, and analysis results are leads,
not proof. See [Passive JavaScript capture analysis](js-analysis.md).

## Optional passive HTTP hardening header analysis

With `header_analysis.enabled: true` (default off) the crawler also runs the
local-only hardening header analyzer over each response it already fetched and
stores a compact summary under `attributes.header_analysis` (`lead_count`,
`rule_counts`, `cookie_count`); `crawl_surface` returns a merged
`header_analysis` summary. No extra request is made, cookie values and raw
headers are never returned or stored, and leads are triage hints rather than
proof. See [Passive HTTP hardening header analysis](header-analysis.md).

## Safety model

Discovery uses the project's stored `scope_json` and is **fail closed**:

- **Explicit allowlist.** At least one `targets`, `domains` or `in_scope` entry
  is required. The shared parser also accepts scope-file style `in_scope` /
  `out_of_scope` arrays or objects (`targets`, `domains`, `urls`, `cidrs`),
  which normalize into the same allow and exclude rules, so pasting a scope
  document does not silently produce an empty allowlist. An empty, malformed or
  targetless `scope_json` still refuses the crawl with an error. Exclude rules
  always win.
- **Validated before every request.** Seeds are all validated before the first
  network request; every discovered link, form action, redirect target and
  queued URL passes the same check. Only `http` and `https` are accepted.
- **Cloud metadata is always blocked.** `169.254.169.254` and equivalent
  metadata addresses are refused even if listed in scope and even when
  `allow_private` is enabled.
- **Private targets require explicit opt-in.** Loopback, private, link-local,
  unspecified and multicast addresses are refused unless `allow_private: true`
  (intended for a scoped local lab).
- **DNS pinning at dial time.** The transport resolves the host, re-validates
  every resolved address against scope/excludes and the private/metadata rules,
  then dials the validated IP directly so a DNS rebinding between the URL check
  and the socket connect cannot redirect the request. Environment proxies are
  disabled for the crawl transport.
- **Hard bounds.** Pages, link depth, response body bytes, per-request timeout,
  whole-crawl duration, discovered nodes per run, extracted references per page,
  form fields, sitemap entries and API endpoints are all capped. Truncation and
  skipped counts are reported on the run record.

Discovery uses a plain HTTP client with **no** authenticated session, cookies or
browser state, and does not execute JavaScript. `robots.txt` `Allow`/`Disallow`
lines are recorded as metadata; they are not used as a crawl allow/deny list
because an authorized assessment targets what the scope permits. Crawls still
follow only `Sitemap:` directives that pass scope and safety checks.

## Honest limits

The graph is machine-observed discovery metadata, not proof of testing or
exploitability. A node means the crawler saw a reference or declaration; it does
not mean the endpoint exists, accepts the method, is reachable with credentials
or is vulnerable. `crawl_surface` does not count as vulnerability testing in the
host-level [surface coverage](surface-coverage.md) ledger.

This is not a full web scanner or browser crawler. It does not:

- submit forms, authenticate, replay sessions or test `POST`/`PUT`/`DELETE`
  endpoints;
- execute JavaScript, capture XHR/fetch traffic or discover client-rendered
  routes (use the [live browser](live-browser.md) for browser-rendered flows);
- intercept proxy traffic, recurse GraphQL schemas, inspect WebSockets, or
  enumerate content with wordlists;
- parse source code or diff pull requests (see `kestrel diff-scope` for a
  changed-surface starting list);
- replace manual review or a class-aware exploit verification run.

Use the graph as a starting map: feed discovered endpoints, forms and API
operations into the agent's normal scoped testing workflow, then verify findings
with the evidence and proof gates.

## Example

```json
// crawl_surface
{"seeds": ["https://app.example.test/"], "max_pages": 10}
```

The response carries a `run_id`, counts by node kind, truncation/skip/error
counters, the effective limits and a short node preview. Follow up with:

```json
// list_surface_nodes
{"kind": "form", "method": "POST", "limit": 25}

// get_surface_graph
{"max_nodes": 150, "max_edges": 300}
```

Node and edge counts in `get_surface_graph` describe the bounded view returned
in that response; `truncated: true` means more rows exist in the project graph.
`get_surface_graph` also returns the latest crawl run's timestamps, seed list,
effective limits and counters.

## Configuration

See [Configuration Reference](configuration.md#bounded-surface-discovery) and the
commented `discovery:` block in `config.example.yaml`. The settings are read
when the discovery tools are registered, and the tools are re-registered when
configuration is applied through the API.

## Verification

Tests cover fail-closed scope parsing, excludes, CIDR/domain rules, private and
metadata refusal, mixed DNS answer rejection, HTML/robots/sitemap/OpenAPI/script
extraction, redirect refusal before network contact, page/depth/body limits,
deterministic ordering, idempotent graph upsert, project isolation, cascade
deletion, disabled-by-default registration, MCP tool validation and RBAC:

```bash
go test ./internal/discovery ./internal/database ./internal/config ./internal/app
```
