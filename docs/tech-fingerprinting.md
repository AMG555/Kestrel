# Passive HTTP technology fingerprinting

Passive HTTP technology fingerprinting turns captured response metadata into
deterministic, evidence-bearing hints about the software that produced it —
without sending an extra request. Kestrel can analyze a supplied response
capture on its own or attach the same hints to the nodes an opt-in discovery
crawl already fetched.

It is opt-in and off by default. With `tech_fingerprint.enabled: false` the
`analyze_http_fingerprint` tool is not registered and `crawl_surface` records no
technology attributes. The analyzer is local only: it never opens a socket and
never creates a finding.

```yaml
tech_fingerprint:
  enabled: true
```

## What it looks at

The analyzer accepts any combination of:

- **Response headers** — case-insensitive header names mapped to a string or an
  array of strings. Only the diagnostic headers used by the built-in rules are
  read for evidence (`Server`, `X-Powered-By`, `X-Generator`, generator/framework
  cache headers, CDN and platform request headers, `Link`, `Via`, `X-Cache`, etc.).
  `Set-Cookie` is parsed for cookie **names** only.
- **URL path** — the path component of an optional request URL. Query strings,
  fragments and credentials are ignored and never appear in output.
- **Response body prefix** — up to 512 KiB of text. Markers cover common CMS
  assets, meta-framework payloads, front-end framework attributes, API
  documentation bundles, popular libraries and analytics snippets.

Evidence values are bounded and control characters are stripped. Cookie values
are never returned. In a discovery crawl, only textual media types (or an
HTML-like/script response without a content type) are passed to body marker
matching; binary responses contribute headers only.

## The tool

When `tech_fingerprint.enabled: true` the MCP server registers one tool:

| Tool | Permission | Purpose |
| --- | --- | --- |
| `analyze_http_fingerprint` | `agent:execute` | Deterministically analyze a caller-supplied HTTP response capture with no network request. |

It does not require a project-bound conversation because it reads only the
capture passed in the tool arguments. Arguments:

| Argument | Type | Notes |
| --- | --- | --- |
| `url` | string, optional | Only the path is inspected. |
| `headers` | object, optional | Header name → string or array of strings; at most 200 header names and 256 values. |
| `body` | string, optional | At most 512 KiB; larger input is refused, and the analyzer scans at most the first 512 KiB. |

At least one of `url`, `headers` or `body` is required. The response carries
`provenance: "caller_supplied_capture"`, `machine_observed: false`,
`network_request_made: false`, `detection_count`, `body_scanned_bytes`,
`body_truncated`, `analyzer_truncated`, the detections, and the passive-hints
caveat in `notes`.

```json
// analyze_http_fingerprint
{
  "url": "https://app.example.test/_next/static/app.js",
  "headers": {
    "Server": "nginx/1.25.3",
    "X-Powered-By": "Express",
    "Set-Cookie": "session=redacted; Path=/; HttpOnly"
  },
  "body": "<script>window.__NEXT_DATA__={}</script>"
}
```

An example trimmed result:

```json
{
  "provenance": "caller_supplied_capture",
  "machine_observed": false,
  "network_request_made": false,
  "detection_count": 3,
  "detections": [
    {
      "name": "Express",
      "category": "framework",
      "confidence": "high",
      "evidence": [{"source": "header", "key": "x-powered-by", "value": "Express"}]
    },
    {
      "name": "Next.js",
      "category": "framework",
      "confidence": "high",
      "evidence": [{"source": "body", "key": "marker", "value": "__next_data__"}]
    },
    {
      "name": "nginx",
      "category": "server",
      "version": "1.25.3",
      "confidence": "high",
      "evidence": [{"source": "header", "key": "server", "value": "nginx/1.25.3"}]
    }
  ]
}
```

## Detections and confidence

Detections use a closed category vocabulary: `server`, `framework`, `language`,
`cms`, `cdn`, `platform`, `frontend`, `library` and `analytics`. A detection may
include a version only when it was parsed from a bounded pattern in the observed
header or body. Confidence is a closed vocabulary:

| Confidence | Meaning |
| --- | --- |
| `high` | A dedicated response header or framework-generated marker directly names the technology (for example `Server: nginx/1.25.3`, `X-Powered-By: Express`, `X-Generator: Drupal 10`, an explicit `/_next/static/` or `__NEXT_DATA__` marker). |
| `medium` | A strong asset/CMS marker, framework-specific header context, or associated cookie name that can also appear for other reasons. |
| `low` | Weak contextual markers such as a generic cookie name. |

Multiple matches for the same technology are merged into one detection with up
to four bounded evidence items; the highest-confidence match wins. Detections
are sorted deterministically by category and name.

## Discovery crawl integration

When both `discovery.enabled: true` and `tech_fingerprint.enabled: true`,
`crawl_surface` runs the same analyzer over each response it already fetched and
stores detections under the node attribute `attributes.technologies` in the
project exploration graph. No additional request is made, and the crawl response
adds a deduplicated `technologies` summary (name, category, version, confidence,
node count and up to five sample URLs) plus a `fingerprint_note` caveat.
`list_surface_nodes` and `get_surface_graph` return the per-node attributes.

The same caveat applies: crawl fingerprints describe observed response metadata,
not proven software inventory.

## Honest limits

- **Passive and spoofable.** A server or application controls its own headers,
  cookies and body. Any value here can be forged, copied from a framework, or
  removed by a proxy. Treat every detection as a hypothesis to confirm through
  normal scoped testing.
- **No version-to-vulnerability claims.** Kestrel does not map a detected
  version to CVEs or advisories here. Use `web_search`, advisory research and
  scoped verification for that.
- **No active discovery.** The analyzer does not port-scan, request extra paths,
  execute JavaScript, inspect TLS certificates, authenticate, or follow
  redirects. For surface mapping use the bounded [discovery crawler](discovery.md);
  for browser-rendered traffic use the [live browser](live-browser.md).
- **Limited body context.** Only a 512 KiB prefix of textual responses is
  inspected in a crawl; markers can be absent from minified or dynamically
  rendered output, and markers in prose or custom code can produce false
  positives.
- **Not testing or a finding.** A detection does not count in surface coverage,
  does not satisfy finding evidence or proof gates, and must never be recorded
  as a vulnerability by itself.

## Configuration reference

The setting is read when MCP tools are registered and the tools are
re-registered when configuration is applied through the API. See the
`tech_fingerprint:` block in
[Configuration Reference](configuration.md#passive-http-technology-fingerprinting)
and the commented block in `config.example.yaml`.

## Verification

Tests cover header, cookie-name, body and URL rules; version extraction;
case-insensitive and multi-value headers; cookie-value non-disclosure;
evidence bounding and sanitization; body truncation; deterministic ordering;
disabled-by-default registration; tool validation and RBAC; and crawl opt-in
without extra requests or cookie leakage:

```bash
go test ./internal/techfingerprint ./internal/discovery ./internal/config ./internal/app
```
