# Tool call blocking

Call blocking (`tool_guard`) checks internal MCP tools, external MCP tools, and HTTP MCP calls immediately before execution, independently of HITL approvals and allowlists.

The standalone `cmd/mcp-stdio` service also loads these rules. As a separate process, it requires a restart to pick up settings saved by the web application.

Government-domain protection is enabled by default, including when an older config omits `tool_guard`. The default rule matches government-domain forms such as `.gov`, `.gov.cn`, and wildcards, ignoring case.

## Where to configure

There is no Call blocking page in the current React console. Configure rules in the `tool_guard` section of `config.yaml`, or through the config API. Manual YAML edits require a restart; saving through `PUT /api/tool-guard` validates the rules, writes only the `tool_guard` YAML section, and applies the policy immediately.

```yaml
tool_guard:
  enabled: true
  rules:
    - id: government-domains
      name: Government website protection
      enabled: true
      pattern: '(?i)...'            # Go/RE2 syntax
      message: '{match} detected; check the target and authorization scope.'
    - id: no-internal-metadata
      name: Metadata endpoint protection
      enabled: true
      pattern: '169\.254\.169\.254'
      message: 'Blocked metadata endpoint on {tool}.'
```

A non-null `tool_guard` section must explicitly provide `enabled` and `rules` (use `rules: []` for no rules). Rules use Go/RE2 syntax; lookarounds and backreferences are unsupported. Up to 100 rules are allowed, with patterns and reminder templates capped at 4096 bytes each. The first matching enabled rule supplies the reminder. Saving validates every rule, including disabled rules; validation or write failure preserves the existing protection.

Reminder placeholders are `{match}` (matched text), `{tool}` (tool name), and `{rule}` (rule name). An optional named group `(?P<match>...)` selects the matched text. Empty templates use a default reminder.

## Testing a configuration

Use `POST /api/tool-guard/test` with a tool name, JSON arguments and the `config` to evaluate. Testing compiles the provided configuration as-is (including its `enabled` flags), never executes the tool, and never updates the active policy:

```bash
curl -k https://127.0.0.1:8080/api/tool-guard/test \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "config": {
      "enabled": true,
      "rules": [{
        "id": "no-internal-metadata",
        "name": "Metadata endpoint protection",
        "enabled": true,
        "pattern": "169\\.254\\.169\\.254",
        "message": "Blocked metadata endpoint"
      }]
    },
    "toolName": "http_request",
    "arguments": {"url": "http://169.254.169.254/latest/meta-data/"}
  }'
```

The response is `{"blocked": true, "match": {...}}` on a match or `{"blocked": false}` otherwise. Match fields are `ruleId`, `ruleName`, `matchedText`, and `message`.

## Runtime behavior

Checks inspect the tool name, serialized JSON, nested strings and keys, and up to three rounds of common URL percent decoding. Blocked calls are recorded with status `blocked` and the reason preserved; the Tool History page displays that status text (its current status filter lists completed, failed, running and pending). Monitoring counts blocks separately and excludes them from failed calls and the success-rate denominator. At startup after an upgrade, clearly identifiable legacy guard-block records are migrated to this status. MCP results retain `isError: true` alongside `blocked: true` so the agent knows the request did not execute. External MCP policy blocks do not count as provider failures for circuit breaking. Updated rules cannot cancel calls already dispatched.

Viewing and testing require `config:read`. Saving requires `config:write` with global scope, and configuration changes are audited. HITL approvals, edited arguments, and approval allowlists cannot bypass the execution check.

Text matching cannot establish target ownership from IP addresses, DNS aliases, redirects, file contents, or arbitrary obfuscation. Independent execution paths such as direct terminals and optional agent local tools are outside the MCP guard. Benign references to a protected domain in parameter text may also be blocked. Retain HITL and maintain rules against the actual authorized scope.

## API endpoints

- `GET /api/tool-guard` (alias `GET /api/tool-guard/config`): active `{enabled, rules}` configuration.
- `PUT /api/tool-guard` (alias `PUT /api/tool-guard/config`): save that structure, explicitly providing both `enabled` and `rules`. Rules contain `id`, `name`, `enabled`, `pattern`, and `message`. Unknown fields and trailing JSON are rejected; request body limit is 1 MiB.
- `POST /api/tool-guard/test`: accepts `{config, toolName, arguments}` and returns `{blocked, match?}`. Match fields are `ruleId`, `ruleName`, `matchedText`, and `message`.
