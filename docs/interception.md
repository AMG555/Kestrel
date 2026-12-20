# HITL interception policy, turbo and scope gate

Kestrel's existing human-in-the-loop (HITL) flow decides **whether** a tool call
needs approval. The optional **interception policy** layer adds deterministic
rules on top of that decision: it can allow or deny a call that already required
approval, grant a bounded per-task turbo exception, or enforce a project
target-scope gate.

It is additive and off by default. With `interception.enabled: false` (the
default) no rule, turbo toggle or scope gate is consulted; every approval
behaves exactly as before and the default tool inventory is unchanged. The
layer registers no new MCP tools and is never available in hosted demo mode.

```yaml
interception:
  enabled: false
  turbo:
    enabled: false
    default_ttl_seconds: 300   # default 300, hard cap 86400
    max_ttl_seconds: 3600      # default 3600, hard cap 86400
  rules:
    - name: deny-metadata
      action: deny
      tool: http_request
      arguments_regex: '(?i)(169\.254\.169\.254|metadata\.google)'
      reason: cloud metadata endpoints are never allowed
    - name: allow-read-only-browse
      action: allow
      tool: browser_*
      reason: read-only browser inspection
```

Configuration is validated even while disabled, so a malformed rule (duplicate
name, invalid action, bad regular expression, oversized condition, invalid TTL
range) fails configuration loading instead of being silently skipped and later
enabled by one boolean flip.

## How a decision is made

Rules, the scope gate and turbo are only evaluated **after** the existing HITL
check has already decided the call requires approval. A tool the existing HITL
configuration never interrupts is untouched by this layer.

For a call that would otherwise wait for a human or the Audit Agent, the order
is:

1. **Deny rules.** Every matching deny rule rejects the call. Deny rules always
   win over allow rules, even if the allow rule is listed first.
2. **Project scope gate.** If the conversation is bound to a project that has
   the scope gate enabled, every target extracted from the tool arguments must
   be inside the project's `scope_json` allowlist and not excluded. A missing
   or malformed scope, an unreadable project or a call with no extractable
   target is refused fail closed.
3. **Allow rules.** The first matching allow rule approves the call.
4. **Turbo.** If per-task turbo is enabled in configuration, active for this
   conversation and the tool is not on the closed dangerous-tool list, the call
   is approved.
5. Otherwise the normal human or Audit Agent approval flow continues unchanged.

An invalid policy at evaluation time (for example if it could not compile)
rejects the call with provenance `rule:policy_invalid` rather than failing open.
Argument inspection is bounded at 1 MiB; arguments above that limit are denied.

### Rules

Each rule has a validated lowercase name, an action (`allow` or `deny`), a tool
pattern and optional bounded conditions:

- `tool` is an exact name or a trailing wildcard prefix such as `browser_*`.
- `arguments_contains` requires every listed substring to occur in the raw
  argument JSON or any decoded string argument value (up to 16 entries, 256
  characters each).
- `arguments_regex` is a Go RE2 expression matched against the raw argument JSON
  or any decoded string argument value (at most 512 bytes).
- `argv_prefix` matches when a command-bearing string argument parses with the
  quote-aware command parser into argv tokens beginning with the listed tokens
  (first token compared by base name, case-insensitively; up to 16 tokens).
- Conditions inside one rule are ANDed. `reason` is recorded as the approval
  comment when the rule decides the call.

### Provenance

Every automatic decision is recorded as a terminal row in `hitl_interrupts`
with `decided_by` set to one of:

- `rule:<name>` — a rule decided the call;
- `turbo` — the per-task turbo exception approved it;
- `scope_gate` — the project scope gate refused it.

The HITL log API and console preserve these exact labels (a malformed rule label
falls back to `human`) so reviewers can tell which mechanism decided a call.
Process events use the same `hitl_rejected` / `hitl_resumed` vocabulary as a
human decision. Policy approvals still call the same approved-execution
tracking path as human approvals.

## Per-task turbo

Turbo is a bounded auto-approval exception for one conversation. It requires
both `interception.enabled: true` and `interception.turbo.enabled: true`; it
cannot be turned on by the API alone.

- `GET /api/hitl/turbo?conversationId=<id>` reports the persisted toggle, its
  read-time effective state, the actor/expiry and the configured TTL bounds.
- `PUT /api/hitl/turbo` with `{conversationId, enabled, ttlSeconds}` flips it.
  Enabling requires `ttlSeconds` within the configured default/maximum (0 uses
  the default; negative or above-cap values are refused; hard cap 86 400 s).
- Expiry is evaluated at read time, so an idle conversation can never keep an
  expired exception alive, and disabling clears the expiry.
- Turbo **never** auto-approves tools on the closed dangerous-tool list:
  shell/terminal execution, file writes/deletes/patches, WebShell/C2
  execution and mutation, batch task creation/start, traffic replay, live
  browser actions and workspace staging. External MCP tools are checked by
  their final segment after `::`.
- Each flip is written to the platform audit log (`turbo_toggle`) with the
  actor, conversation ID, enabled/effective state, TTL and expiry.

## Project target-scope gate

The scope gate is a per-project fail-closed check against the project's stored
`scope_json`. It reuses the same allowlist/exclude semantics as discovery,
performed statically without DNS or network I/O.

- Targets are extracted from decoded tool arguments: explicit target-shaped
  fields (`target`, `host`, `url`, `domain`, `ip`, and similar), embedded
  `http(s)` URLs and command-bearing string arguments. At most 32 targets are
  inspected; more fails closed.
- Every extracted target must pass the scope check. Excludes win. A missing or
  malformed `scope_json`, or a call from which no target can be extracted, is
  refused while the gate is enabled.
- The gate runs before allow rules and turbo, so an out-of-scope call can never
  be approved by them.
- `GET /api/projects/:id/scope-gate` reports the persisted toggle; `PUT` with
  `{enabled}` flips it. Each flip is audited (`scope_gate_toggle`) with the
  actor and project ID.

## API, permissions and demo mode

Both control endpoints fail closed with `403` when `interception.enabled` is
false and in hosted demo mode, where the paths are also denied by the demo
guard. They reuse existing RBAC permissions and resource access:

| Method | Path | Permission | Extra check |
| --- | --- | --- | --- |
| `GET` | `/api/hitl/turbo` | `hitl:read` | conversation access |
| `PUT` | `/api/hitl/turbo` | `hitl:write` | conversation access |
| `GET` | `/api/projects/:id/scope-gate` | `project:read` | project access |
| `PUT` | `/api/projects/:id/scope-gate` | `project:write` | project access |

The handler returns `403` when the feature is off, `400` on malformed input or
out-of-bounds TTL, `404` for an unknown conversation or project, and `403` for
a caller without access to the resource. All successful flips are recorded in
the append-only audit log.

## Honest limits

- This layer refines approval only. It is not a sandbox, a scope enforcer for
  tools that never trigger HITL, or a replacement for command blocking,
  egress guards and project scope enforcement on tool execution. A tool or
  argument path that is never inspected by HITL is outside its reach.
- Rule matching is deterministic pattern matching over a bounded argument view.
  Obfuscated or dynamically constructed arguments can evade string/regex/argv
  conditions, so rules are a guardrail and not a proof of safety.
- Target extraction is heuristic and fail-closed for the gate (unknown calls
  with no extractable target are refused when the gate is enabled), but it is
  not a general URL parser for every possible tool schema.
- Turbo is a convenience exception, bounded in time, actor-recorded and
  restricted away from dangerous tools; it does not widen scope, bypass RBAC,
  or turn off the scope gate or deny rules.
- The hosted demo never exposes these controls.
