# Web search tool (`web_search`)

The agent can research a target's stack, a product's documentation or a CVE
advisory through an operator-configured search provider. The tool is **off by
default**: with `web_search.enabled: false` it is not registered, the provider
is never dialed, and an unconfigured build behaves exactly as before.

## Configuration

```yaml
web_search:
  enabled: true
  provider: brave            # brave (default) or tavily
  api_key: "<your search API key>"   # never logged, never returned to the agent
  # base_url: https://api.search.brave.com  # optional relay/test endpoint
  timeout_seconds: 15        # default 15
```

`api_key` is read from the config and is used only in the request header to the
provider. It is never written to tool output, errors, the audit log or the
console response. (The key is not interpolated from `${VAR}` placeholders in
`config.yaml`; set it directly in `config.yaml` and restart — the Settings page
has no web-search form.)

## What it does

- Registers one read-only tool, `web_search`, with `query` (capped at 400
  characters) and optional `limit` (default 5, max 10).
- Calls Brave's Web Search API or Tavily's Search API and returns a short
  numbered list of title, URL and snippet.
- The text is framed as external untrusted content, and the tool result passes
  through the same untrusted-output boundary as every other tool result.
- Errors report the provider's HTTP status and a bounded body snippet; the API
  key is never included.

## Network boundary

Search is a research aid, not a target probe. When enabled, the startup code
exempts **only the configured provider host** from the target egress guard (and
from the politeness governor), exactly as model endpoints are exempted. Every
other host still obeys the scope file, and the agent's target tools are
unchanged. If `base_url` is set, only that host is exempted.

## Tests

- `internal/websearch/websearch_test.go` — Brave and Tavily parsing, request
  headers, result limit/cleaning, key-free errors, provider validation.
- `internal/app/web_search_tools_test.go` — disabled means unregistered; enabled
  tool returns bounded results with the untrusted-data reminder and never leaks
  the key; empty query is refused without dialing.
