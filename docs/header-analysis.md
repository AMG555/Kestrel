# Passive HTTP hardening header analysis

Passive HTTP hardening header analysis turns a supplied HTTP response header
capture into deterministic, bounded leads about security-relevant header and
cookie attributes — without sending a network request. Kestrel can analyze a
response header map on its own or attach a compact summary to nodes an opt-in
discovery crawl already fetched.

It is opt-in and off by default. With `header_analysis.enabled: false` the
`analyze_http_headers` tool is not registered and `crawl_surface` records no
header analysis attributes. The analyzer is local only: it never opens a
socket, never executes anything, never creates a finding and never counts in
coverage.

```yaml
header_analysis:
  enabled: true
```

## What it checks

The tool takes response headers as a case-insensitive name → string or array
mapping and an optional request URL. Only the URL scheme is used (for
HTTPS-only HSTS and cookie-`Secure` expectations); query strings, fragments
and credentials are ignored and never returned. Header names longer than 256
bytes or containing non-token characters are skipped and counted in
`skipped_headers`; values are capped at 8 KiB each and total processed values
at 256.

- **Content-Security-Policy** — on HTML responses (`Content-Type: text/html` or
  `application/xhtml+xml`) a missing or empty CSP is a lead. Present policies
  are parsed as bounded directive lists (up to 64 directives per policy) and
  the effective script policy (`script-src`, falling back to `default-src`) is
  checked for `'unsafe-inline'`, `'unsafe-eval'` and wildcard `*`. A nonce/hash
  source makes `'unsafe-inline'` ignored. Multiple CSP header fields are
  intersected conservatively: a capability is only reported when every policy
  allows it. A CSP with no effective script restriction on any policy reports a
  single missing-script-policy lead. A `frame-ancestors` directive (other than
  a wildcard-only value) counts as clickjacking protection.
- **Strict-Transport-Security** — on an `https` URL a missing header is a lead.
  A present header is checked for a missing/invalid/duplicate `max-age` or one
  below 180 days (15,552,000 seconds; zero is reported as disabling HSTS). On
  a plaintext `http` URL an HSTS header is reported as ignored rather than
  missing. Missing HSTS is not flagged when the URL scheme is unknown.
- **X-Content-Type-Options** — a missing header is a low-confidence lead; a
  present header whose single value is not `nosniff` is a high-confidence
  invalid-value lead.
- **Clickjacking protection** — on HTML responses, a missing `X-Frame-Options`
  without a CSP `frame-ancestors` directive is a lead; an `X-Frame-Options`
  value that is not `DENY` or `SAMEORIGIN` (including `ALLOWALL` or multiple
  values) is reported as invalid when no CSP `frame-ancestors` protection is
  present.
- **Referrer-Policy** — on HTML responses a missing header is a low-confidence
  lead; an effective policy of `unsafe-url` (using the last recognized token in
  a comma-separated fallback list) is a medium-confidence lead.
- **Set-Cookie attributes** — each `Set-Cookie` header is parsed into a cookie
  **name**, optional `__Host-` / `__Secure-` prefix and boolean attribute flags
  only. Cookie values are never stored, returned, logged or included in lead
  details. Leads cover missing `Secure` on an HTTPS response, missing
  `HttpOnly`, missing or invalid `SameSite`, `SameSite=None` without `Secure`,
  and `__Host-` / `__Secure-` prefix requirement violations. Invalid cookie
  names or unparseable lines are counted in `skipped_cookies`; at most 50
  cookies are summarized.
- **CORS** — wildcard `Access-Control-Allow-Origin: *` is a low-confidence lead,
  or high-confidence when `Access-Control-Allow-Credentials: true` is also
  present; `null` is a medium-confidence lead; multiple or comma-separated
  allow-origin values are reported as invalid. A specific non-wildcard origin
  produces no CORS lead because it cannot be judged without the request origin.

Every lead carries a closed `rule`, `category`, `confidence` (`high`, `medium`
or `low`), the canonical header name, the cookie name for cookie rules, and a
fixed bounded `detail` phrase. Detail text never echoes raw header or cookie
values.

## The tool

When `header_analysis.enabled: true` the MCP server registers one tool:

| Tool | Permission | Purpose |
| --- | --- | --- |
| `analyze_http_headers` | `agent:execute` | Locally classify hardening header and cookie attributes from a supplied response header map with no network request. |

It does not require a project-bound conversation because it reads only the
headers passed in the tool arguments. Arguments:

| Argument | Type | Notes |
| --- | --- | --- |
| `headers` | object, required | Header name → string or array of strings; at most 200 header names and 256 values, 8 KiB per value. |
| `url` | string, optional | Only the scheme (`https`/`http`/other/unknown) is used; at most 2048 bytes. |

The response carries `provenance: "caller_supplied_header_capture"`,
`machine_observed: false`, `network_request_made: false`,
`response_executed: false`, the detected `url_scheme` and
`content_type_class`, `analysis_truncated`, `skipped_headers`,
`skipped_cookies`, counts (`leads`, `cookies`, `by_category`, `by_rule`),
the parsed cookie summaries, the leads and caveats in `notes`.

```json
// analyze_http_headers
{
  "url": "https://app.example.test/login",
  "headers": {
    "Content-Type": "text/html; charset=utf-8",
    "Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline'",
    "Strict-Transport-Security": "max-age=31536000",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Set-Cookie": "sid=redacted; Path=/; Secure"
  }
}
```

Trimmed result shape:

```json
{
  "provenance": "caller_supplied_header_capture",
  "machine_observed": false,
  "network_request_made": false,
  "response_executed": false,
  "url_scheme": "https",
  "content_type_class": "html",
  "counts": {
    "leads": 3,
    "cookies": 1,
    "by_rule": {
      "cookie_missing_httponly": 1,
      "cookie_missing_samesite": 1,
      "csp_unsafe_inline": 1
    }
  },
  "cookies": [
    {"name": "sid", "secure": true, "http_only": false, "same_site": "unspecified"}
  ],
  "leads": [
    {"rule": "cookie_missing_httponly", "category": "cookie", "confidence": "low", "header": "Set-Cookie", "cookie": "sid", "detail": "cookie lacks the HttpOnly attribute"},
    {"rule": "cookie_missing_samesite", "category": "cookie", "confidence": "low", "header": "Set-Cookie", "cookie": "sid", "detail": "cookie lacks the SameSite attribute"},
    {"rule": "csp_unsafe_inline", "category": "csp", "confidence": "medium", "header": "Content-Security-Policy", "detail": "unsafe-inline is allowed by the effective script policy"}
  ]
}
```

## Rule vocabulary

| Category | Rules |
| --- | --- |
| `csp` | `csp_missing`, `csp_empty`, `csp_script_policy_missing`, `csp_unsafe_inline`, `csp_unsafe_eval`, `csp_wildcard_script_source` |
| `hsts` | `hsts_missing`, `hsts_invalid_max_age`, `hsts_short_max_age`, `hsts_ignored_over_http` |
| `x_content_type_options` | `x_content_type_options_missing`, `x_content_type_options_invalid` |
| `frame_protection` | `clickjacking_protection_missing`, `x_frame_options_invalid` |
| `referrer_policy` | `referrer_policy_missing`, `referrer_policy_unsafe_url` |
| `cookie` | `cookie_missing_secure`, `cookie_missing_httponly`, `cookie_missing_samesite`, `cookie_samesite_invalid`, `cookie_samesite_none_without_secure`, `cookie_prefix_violation` |
| `cors` | `cors_wildcard_origin`, `cors_wildcard_with_credentials`, `cors_null_origin`, `cors_multiple_allow_origin` |

Leads are sorted deterministically by category, rule, cookie, header and
detail, and capped at 100 with `analysis_truncated` set when the cap or any
input bound is hit.

## Discovery crawl integration

When both `discovery.enabled: true` and `header_analysis.enabled: true`,
`crawl_surface` runs the same local analyzer over the headers of responses it
already fetched and never issues an extra request. Each response node with at
least one lead or cookie summary receives a compact
`attributes.header_analysis` object (`lead_count`, summed `rule_counts` and
`cookie_count`), and the crawl response includes a merged `header_analysis`
summary plus `header_analysis_note`. Cookie values, raw headers and raw header
line content are never returned or stored in these summaries.

## Honest limits

- **Passive configuration hints, not findings.** A missing header or cookie
  attribute can be intentional (for example a JSON API, a static download, a
  non-session preference cookie) and intermediaries or applications can add,
  remove or alter headers. A lead does not prove exploitability, data exposure
  or a vulnerability and never counts as testing or coverage.
- **CSP parsing is bounded and approximate.** It is not a browser policy engine:
  it does not resolve nonces/hashes, strict-dynamic, report-only policies,
  worker/manifest directives, browser fallback behavior, comma-separated policy
  lists inside one header, or all source-expression syntax. Treat reported
  weaknesses as candidates to confirm with the actual policy and browser
  behavior; a clean result does not prove a strong policy.
- **Only the URL scheme is used.** Host, path, query and credentials are ignored.
  HSTS absence is only evaluated for a known `https` URL; an unknown scheme
  skips that check and an `http` URL reports a present HSTS header as ignored.
  HTML-only checks require `Content-Type: text/html` or
  `application/xhtml+xml`; an unknown content type skips them.
- **Set-Cookie parsing is intentionally simple.** It summarizes cookie names
  and recognized attributes from each header line; quoted values containing
  semicolons, malformed headers, obsolete attributes and cookie storage/domain
  behavior are not fully modeled. Cookie values are never returned, but cookie
  names themselves appear in output and should be treated as untrusted target
  data.
- **CORS cannot be judged without the request origin.** Only the unambiguous
  documented response-header contradictions are reported; a specific or
  reflected origin is not labeled.
