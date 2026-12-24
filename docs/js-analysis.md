# Passive JavaScript capture analysis

Passive JavaScript capture analysis turns a JavaScript text capture into
deterministic, redacted leads about endpoint references, query parameter names,
source-map references, possible embedded secret patterns and static DOM-XSS
source-to-sink candidates — without executing the script and without sending a
network request. Kestrel can scan a supplied capture on its own or summarize
scripts that an opt-in discovery crawl already fetched.

It is opt-in and off by default. With `js_analysis.enabled: false` the
`analyze_javascript_capture` tool is not registered and `crawl_surface` records
no JavaScript analysis attributes. The analyzer is local only: it never opens a
socket, never fetches a source map, never creates a finding and never counts in
coverage. Because it only scans caller-supplied text, host-looking strings in a
script capture (for example `script.src`) are not treated as command targets by
the engagement scope guard; network-capable tools remain guarded.

```yaml
js_analysis:
  enabled: true
```

## What it scans

The analyzer is a bounded text/regex pass over the supplied JavaScript — it is
deliberately **not** a JavaScript parser and never evaluates code. It reports:

- **Endpoint candidates** — absolute `http`/`https` URLs, `ws`/`wss` URLs and
  quoted root-relative paths such as `"/api/items"`. Reported endpoint values
  have userinfo, query strings and fragments stripped, scheme casing is
  normalized, and static asset extensions (`.js`, `.css`, images, fonts, media,
  archives, documents, etc.) are excluded. Query parameter **names** from the
  stripped query string are returned separately; parameter values are never
  returned. Protocol-relative `//host/...` references and a bare `/` are
  ignored.
- **Source-map references** — `//# sourceMappingURL=...` and
  `//@ sourceMappingURL=...` comments. Relative paths and absolute HTTP(S)
  references are listed with query strings and fragments removed and userinfo
  stripped; `data:` URIs are skipped. Source maps are **never fetched**.
- **Redacted secret candidates** — pattern matches for private-key blocks, AWS
  access key IDs, GitHub tokens, Slack tokens, Stripe live secret keys, Google
  API keys, JWTs, bearer tokens and generic secret-like key/value assignments
  (keys containing `secret`, `token`, `password`, `api_key`, `private_key`,
  `credential`, and similar). Placeholder values such as environment-variable
  expressions, `example`, `changeme`, `redacted`, repeated characters and URLs
  are filtered. A candidate reports only its pattern name, confidence, line,
  column and byte length — plus a bounded safe key name for generic assignments
  — **never the matched value**. Overlapping matches keep the
  higher-confidence rule.
- **Static DOM-XSS source-to-sink candidates** — common client-side sources
  (`location.search`, `location.hash`, `location.href`, `location.pathname`,
  `document.URL`, `document.documentURI`, `document.referrer`,
  `document.cookie`, `document.location`, `window.name`, `history.state`,
  `event.data`, `localStorage.getItem(...)`, `sessionStorage.getItem(...)`)
  matched against common execution/markup sinks (`innerHTML`, `outerHTML`,
  `insertAdjacentHTML`, `document.write`/`writeln`, `eval`, `Function`,
  `setAttribute` for event-handler/`srcdoc` attributes, `srcdoc`, `location.assign`/
  `replace`/`href`, `window.open`, `setTimeout`/`setInterval` and `.src`).
  A bounded same-script pass tracks simple `variable = source` assignments so a
  source reaching a sink through a local variable is reported with `via` and a
  downgraded confidence. Each lead reports only canonical source and sink names,
  confidence, line, column and optional variable name — **never a source-code
  excerpt or matched value**. Comment-only lines and comparison operators are
  skipped. This is a heuristic text pass, not a JavaScript parser, taint engine
  or browser.

All scans are bounded: at most 1 MiB of script text is analyzed per capture,
raw endpoint matches are capped and results truncate at 300 endpoints, 100 query
parameter names, 50 source maps, 100 secret candidates and 100 DOM-XSS leads,
plus 200 tracked variables (with variable names up to 64 characters), setting truncation flags. Results are sorted
deterministically. Empty lists are always encoded as `[]`.

## The tool

When `js_analysis.enabled: true` the MCP server registers one tool:

| Tool | Permission | Purpose |
| --- | --- | --- |
| `analyze_javascript_capture` | `agent:execute` | Statically scan a caller-supplied JavaScript capture for endpoint, source-map, redacted secret-candidate and DOM-XSS source-to-sink leads, with no execution and no network request. |

It does not require a project-bound conversation because it reads only the
capture passed in the tool arguments. Arguments:

| Argument | Type | Notes |
| --- | --- | --- |
| `script` | string, required | JavaScript text to scan, at most 1,048,576 bytes (1 MiB). Empty/whitespace-only input and larger captures are refused; pass a prefix. |

The response carries `provenance: "caller_supplied_script_capture"`,
`machine_observed: false`, `network_request_made: false`,
`script_executed: false`, the byte count and truncation flags, counts by
category, the endpoints / query parameter names / source maps / redacted secret
candidates / DOM-XSS leads, and caveats in `notes`.

```json
// analyze_javascript_capture
{
  "script": "const api = \"https://user:pass@api.example.test/v1/items?token=abc&page=2#frag\";\nfetch(\"/api/inline\");\nconst cfg = { password: \"s3cr3t-v4lue-98765\" };\nel.innerHTML = location.hash;\n//# sourceMappingURL=app.js.map"
}
```

Trimmed result shape:

```json
{
  "provenance": "caller_supplied_script_capture",
  "machine_observed": false,
  "network_request_made": false,
  "script_executed": false,
  "counts": {
    "endpoints": 2,
    "query_parameters": 2,
    "source_maps": 1,
    "secret_candidates": 1,
    "dom_xss_leads": 1
  },
  "endpoints": [
    {"kind": "absolute_url", "value": "https://api.example.test/v1/items", "line": 1, "column": 14},
    {"kind": "root_relative_path", "value": "/api/inline", "line": 2, "column": 8}
  ],
  "query_parameters": ["page", "token"],
  "source_maps": [
    {"value": "app.js.map", "line": 5, "column": 1}
  ],
  "secret_candidates": [
    {"pattern": "generic_secret_assignment", "confidence": "low", "line": 3, "column": 15, "length": 18, "key": "password"}
  ],
  "dom_xss_leads": [
    {"source": "location.hash", "sink": "innerHTML", "confidence": "high", "line": 4, "column": 4}
  ]
}
```

## Confidence vocabulary for secret candidates

| Confidence | Meaning | Patterns |
| --- | --- | --- |
| `high` | Well-known provider or key-format patterns that rarely match ordinary code, though hard-coded public keys and test fixtures still exist. | `private_key_block`, `aws_access_key_id`, `github_token`, `slack_token`, `stripe_live_secret_key`, `google_api_key` |
| `medium` | Structured token shapes that are common in sessions and can be public or expired. | `jwt`, `bearer_token` |
| `low` | Generic key/value assignment whose key name looks secret-like; high false-positive rate. | `generic_secret_assignment` |

Confidence is a triage hint, not evidence that a candidate is valid, live or
exposed. The matched value is discarded inside the analyzer and cannot be
retrieved from the result or from persisted graph attributes.

DOM-XSS lead confidence is also a triage hint: a direct source-to-sink match on
one statement uses the sink's base confidence (`high` for `innerHTML`,
`outerHTML`, `insertAdjacentHTML`, `document.write` and `eval`; `medium` for
`Function`, `setAttribute`, `srcdoc` and location/URL sinks; `low` for timers and
`.src`), while a flow that crosses a tracked local variable is downgraded one
level (for example `high` to `medium`). Local variable names longer than 64
characters are not tracked or reported. A lead never includes source code text
and is not proof that attacker-controlled input reaches the sink or executes in
a browser.

## Discovery crawl integration

When both `discovery.enabled: true` and `js_analysis.enabled: true`,
`crawl_surface` scans the responses it already fetched and never issues an
extra request:

- Each fetched `script` node gets a bounded, secret-value-free
  `attributes.javascript_analysis` summary (counts, deduplicated query
  parameter names, source-map references, secret-candidate pattern names and
  deduplicated DOM source-to-sink pairs).
- Each page with inline scripts gets a merged
  `attributes.inline_javascript_analysis` summary.
- The crawl response includes a merged `javascript_analysis` summary with
  `dom_xss_lead_count` / bounded `dom_xss_pairs`, `limits.javascript_analysis:
  true` and a `javascript_note` caveat.

Counts are summed per analyzed block; list fields are deduplicated and bounded.
Script bodies are scanned to the same 1 MiB prefix cap. Secret values, query
parameter values and source-code excerpts are never returned or stored in these
summaries; note that discovery's separate graph nodes record discovered endpoint
URLs as before, so avoid placing secrets in URLs you crawl.

## Honest limits

- **Text scan, not a parser.** Dynamic string construction, concatenation,
  minified indirection, encoded payloads and runtime configuration can hide
  endpoints or secrets, and ordinary strings can look like paths. Treat every
  item as a lead to verify in the context of the application.
- **Endpoints are candidates.** A referenced path may be dead, third-party,
  static, or out of scope. The analyzer performs no request and proves nothing
  is reachable or vulnerable; discovered endpoints do not count as testing and
  do not satisfy finding evidence or proof gates.
- **Secret candidates are not confirmed exposures.** A match may be a public
  key, fixture, placeholder, expired token or false positive. Kestrel does not
  validate credentials, call providers, or record findings automatically; only
  scoped testing and evidence binding can establish a finding.
- **Source maps are only listed.** The analyzer never downloads referenced maps
  or bundles, which may themselves be inaccessible or unrelated.
- **DOM-XSS leads are not taint analysis.** Variables are tracked only for
  simple same-script assignments with the heuristics described above; function
  parameters, object properties, aliasing, minification, dynamic access,
  multi-line expressions, sanitizers and framework virtual DOM behavior are not
  modeled. Sources or sinks constructed indirectly can be missed, and a
  reported pair can be a false positive or unreachable. Inline scripts fetched
  by discovery are analyzed, but HTML event-handler attributes are not parsed
  as script blocks, and external scripts are only analyzed when the crawler
  fetched them as script nodes.
- **Bounded analysis.** Only the first 1 MiB of a script is scanned, caps apply,
  and truncation is reported explicitly. No deobfuscation, beautification or
  execution is attempted.
- **No execution.** No script is executed and no network request is made by the
  analyzer; for rendered traffic use the [live browser](live-browser.md).

## Configuration reference

The setting is read when MCP tools are registered and the tools are
re-registered when configuration is applied through the API. See the
`js_analysis:` block in
[Configuration Reference](configuration.md#passive-javascript-capture-analysis)
and the commented block in `config.example.yaml`.

## Verification

Tests cover endpoint extraction and normalization (including userinfo, query,
fragment and static-asset stripping), source-map parsing without fetching,
secret-candidate detection with value non-disclosure, direct and propagated
DOM-XSS source-to-sink leads with confidence/non-disclosure, taint clearing and
lead caps, placeholder filtering, empty-input JSON shape, deterministic
ordering, byte-cap truncation, bounded summary merging, disabled-by-default
registration, tool validation and RBAC, and crawl opt-in without extra requests
or secret-value persistence:

```bash
go test ./internal/jsanalyze ./internal/discovery ./internal/config ./internal/app
```
