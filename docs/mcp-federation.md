# MCP Federation


Kestrel uses MCP as the primary tool protocol. Tools can be built-in, YAML-backed, Skill-local, or provided by external MCP servers.

## Built-In MCP

The internal MCP server registers:

- YAML command tools;
- security execution tools;
- knowledge tools;
- project fact tools;
- C2 tools;
- WebShell tools;
- batch task tools;
- vision analysis.

Agents usually call these internally without extra setup.

## HTTP MCP

```yaml
mcp:
  enabled: true
  host: 0.0.0.0
  port: 8081
  auth_header: "X-MCP-Token"
  auth_header_value: "random-secret"
  allow_global_access: false
```

The standalone listener serves `/mcp`; the main Web server also exposes `/api/mcp`. Both require either a user Bearer session with `mcp:execute` or, when `allow_global_access: true` is explicitly enabled, the configured static service header. Always set a strong auth value and restrict network access.

### Conversation context for raw HTTP MCP

Raw HTTP MCP callers do not have an Agent request context, so conversation-bound built-in tools need an explicit `X-Kestrel-Conversation-ID` header naming a conversation visible to the authenticated principal's RBAC scope:

```bash
curl -k https://127.0.0.1:8080/api/mcp \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -H "X-Kestrel-Conversation-ID: <conversation-id>" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"record_decision","arguments":{"hypothesis":"h","action":"a"}}}'
```

- The server verifies that the conversation exists and that the principal may access it for `mcp:execute` before dispatching **any** method. A duplicate, empty, nonexistent, or out-of-scope conversation is rejected fail-closed with `403` JSON naming the header; a scope of `all` does not bypass the existence check.
- A valid header binds both MCP and Agent conversation context (and the conversation's project when set) so conversation-bound tools and project-scoped authorization resolve the same conversation.
- Omitting the header is allowed for methods such as `tools/list` and non-conversation tools, but conversation-bound tool calls fail closed with an actionable message telling the caller to supply the header or invoke from an Agent conversation.
- For SSE, a `GET` handshake with `Accept: text/event-stream` and a valid header binds that conversation to the session; later session `POST`s inherit it. A conflicting conversation header on a session `POST` is rejected fail-closed instead of overriding the stored session context.
- The direct tool execution route (`POST /api/tools/:name/execute`) applies the same header validation and binding before dispatch. An explicit `conversation_id` tool argument that conflicts with the bound conversation or its project is rejected fail-closed rather than overriding the request context.

## External MCP Lifecycle

1. Register config: name, type, command/URL, environment.
2. Start connection: stdio process or HTTP/SSE client.
3. Pull tool list: names, descriptions, schemas.
4. Expose to Agent: affected by role, tool_search, HITL.
5. Execute: validate args, call, monitor.
6. Recover: handle process/network failure.
7. Stop/delete: remove runtime and config.

Debug by locating the failed step. `kestrel doctor` includes an **External MCP Readiness** check that reports configured/enabled/disabled counts and local prerequisite problems (missing stdio command in `PATH`, missing or invalid HTTP/SSE URL, unsupported transport) without starting servers or dialing endpoints. `GET /api/external-mcp` returns the same structured readiness summary alongside server status and tool counts. Configured servers default to enabled unless `disabled: true` or explicit `external_mcp_enable: false` is set; enabled tools still require a successful connection and global `mcp:external:execute` authorization. Built-in tools are native Go probes and management tools — Kestrel does not bundle a scanner suite.

External MCP configuration stores `${VAR}` / `${VAR:-default}` placeholders rather than resolved secrets; runtime copies are expanded when a client is created. `PUT /api/external-mcp/:name` validates the transport before saving, and starting an unknown server is a `404`; a persistence or start failure rolls back the in-memory enable flag and manager config. Readers without global `mcp:write` (the permission granted at `all` scope) see URL userinfo/query values and fragments, raw args, env values, and header values masked as `***` (keys and endpoint host/path stay visible). Stored connection and disconnect error messages are scrubbed of URL credentials and expanded placeholder values before being returned.

## Tool Naming

Good names are stable, specific, and action-object oriented:

```text
burp_send_to_repeater
asset_lookup_domain
cloud_list_public_buckets
```

Avoid:

```text
run
execute
scan
tool1
```

Specific names improve tool_search and reduce misuse.

## Security Review

Before connecting an external MCP, ask:

- Can it read/write local files?
- Can it execute commands?
- What network does it access?
- Does it send data to third parties?
- Are tool descriptions trustworthy?
- Can output contain prompt injection?
- Should it run under a separate OS user or container?

## Source Anchors

- External manager: `internal/mcp/external_manager.go`
- Recovery: `internal/mcp/connection_recovery.go`
- Tool adapter: `internal/einomcp/mcp_tools.go`
- Handler: `internal/handler/external_mcp.go`
- Invoke notification: `internal/einomcp/tool_invoke_notify.go`
