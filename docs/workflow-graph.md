# Kestrel Workflows Guide

This document describes **Workflows** as implemented by the current build: the
workflow graph format, node configuration, data passing, role binding, runtime
behavior, human-in-the-loop (HITL) pauses, dry-run and validation APIs, run
inspection/replay, and package export/import.

Workflows are persisted graph definitions stored in SQLite. Kestrel compiles a
graph to an Eino `compose.Workflow` and executes it only through a **role-bound
chat request**. There is no standalone "run workflow" HTTP shortcut and no
canvas editor.

---

## 1. Where to find Workflows

- **Web console**: **Workflows** in the sidebar (`/workflows`).
- **HTTP API**: `/api/workflows` and `/api/workflow-package-*` (see
  [docs/api-reference.md](api-reference.md) for authentication).
- **Storage**: workflow definitions, runs, and node runs are persisted in the
  application SQLite database. Operational workflow checkpoints are written to
  `data/workflow-checkpoints` relative to the server working directory (the
  engine defaults to that path; embedded/tests can override it).

### What the Workflows page does

The page is a definition manager with a **read-only SVG preview**:

- Lists workflow definitions from `GET /api/workflows` (disabled definitions
  are hidden unless the request passes `includeDisabled=true` or
  `include_disabled=1`).
- **+ New Workflow** creates a definition with `id`, `name`, optional
  `description`, and a **Graph JSON** text area. The form sends
  `{id, name, description, graph}` to `POST /api/workflows`.
- Cards show `enabled`/`disabled`, `validation_error` when a stored graph fails
  validation, and a **Delete** button (`DELETE /api/workflows/:id`). Delete
  fails with `409` if any AI testing role still references that workflow ID.
- Selecting a card shows the definition metadata and an SVG preview of the
  nodes and edges using each node's `position`. The preview is display-only.
- Inline validation on the form only checks that the text is a JSON object with
  a `nodes` array. The server validates the graph when saving.

The page intentionally does **not** provide:

- graph editing after creation (use `PUT /api/workflows/:id` through the API);
- canvas drag/drop, auto-layout, or edge editing;
- a Run button, run polling view, or workflow-run console;
- a Dry-run button, Validate button, or natural-language draft form;
- a Role Management UI for binding a workflow to an AI testing role.

To validate, dry-run, generate a draft, inspect runs, or import/export packages,
use the API examples in this guide. To bind a workflow to an AI testing role,
edit `roles/*.yaml` or call the `/api/roles` API (Section 3).

---

## 2. Execution model (read this before configuring)

1. A workflow definition is stored with `id`, `name`, optional `description`,
   `version`, `enabled`, and `graph_json`.
2. A chat request that names an **AI testing role** (`role` field) runs the
   workflow bound to that role when all of the following are true:
   - the role exists in the loaded roles map and is `enabled: true`;
   - the role has a non-empty `workflow_id`;
   - `workflow_policy` is empty or `auto` (an explicit `off` disables automatic
     workflow execution);
   - the bound workflow definition exists and is `enabled: true` at run time.
3. There is no direct graph-execution endpoint. `POST /api/workflows` stores a
   definition; it does not run it.
4. Role-bound execution is entered from the agent chat handlers (for example
   `POST /api/eino-agent` and `POST /api/eino-agent/stream`; the multi-agent
   chat endpoints share the same role check). Otherwise the request proceeds as
   normal agent chat.
5. Each run creates a `workflow_runs` row and one `workflow_nodes` row per
   executed node. Graph validation is re-run when the graph is parsed for
   execution.
6. A workflow is an Eino graph built from **real** and **simulated** node
   implementations:
   - real runs execute `start`, `condition`, `output`, `end`, MCP `tool`
     calls, `agent` nodes (single-agent or deep-agent modes), and interactive
     `hitl` nodes;
   - dry runs simulate `tool`, `agent`, and `hitl` nodes without calling tools
     or models (Section 9).

### What is `previous`?

`previous` is the output map of the node that most recently ran before the
current node (`state.LastOutput`). For `start` it contains the workflow inputs;
for `condition` it contains `matched`; for `tool`/`agent` it contains
`output`; for `output` it contains the produced value; and so on. Each node's
output map includes a structured envelope plus compatibility fields (Section 7).

### What is `outputs`?

`outputs` is the run's accumulated output-variable map (`state.Outputs`). Nodes
with an `output_key` write to it:

- `agent` writes its response string to `state.Outputs[output_key]`;
- `tool` writes its (possibly truncated) raw output string to
  `state.Outputs[output_key]` when `output_key` is configured;
- `output` writes the resolved value to `state.Outputs[output_key]`.

`outputs` is returned in the workflow run's final `output_json` and rendered in
the chat response. It is also addressable from later nodes with
`{{outputs.<key>}}` or `FieldBinding {from:"outputs", field:"<key>"}`.

### Inputs

Role-bound runs construct workflow inputs as:

```json
{
  "message": "<user message>",
  "conversationId": "<conversation id>",
  "projectId": "<project id, if any>",
  "role": "<role name>",
  "workflowId": "<workflow id>",
  "workflowVersion": 1
}
```

The `start` node's `input_keys` field is **not** used to inject or validate
runtime inputs; the runtime `start` node always emits the inputs above. Dry-run
inputs are passed explicitly in the `inputs` object.

---

## 3. Bind a workflow to an AI testing role

AI testing roles are the entries in `roles/*.yaml` (loaded from `roles_dir`,
relative to the configuration file directory) and managed by the `/api/roles`
API. They are distinct from platform RBAC roles under `/api/rbac/*`.

Relevant `config.RoleConfig` fields:

| Field | JSON/YAML key | Meaning |
|---|---|---|
| Role name | `name` | Map key / name used in the chat `role` field |
| Enabled | `enabled` | Role must be enabled for workflow routing |
| Workflow ID | `workflow_id` | ID of the workflow definition to run |
| Workflow version | `workflow_version` | Stored for binding metadata; **runtime selects the latest stored definition by ID** |
| Workflow policy | `workflow_policy` | `auto` (or empty) runs the workflow; `off` leaves normal chat behavior |
| Prompt | `user_prompt` | Role prompt used for normal chat / agent context |
| Tools | `tools` | Role tool list for normal chat / agent nodes |

Example `roles/triage.yaml`:

```yaml
name: Triage
description: Run the triage workflow for each message
user_prompt: ""
icon: "🛰️"
workflow_id: triage-flow
workflow_policy: auto
enabled: true
```

Direct YAML edits require a server restart. API-managed roles are saved to
role files and update the in-memory config:

```bash
# List AI testing roles
curl -ks https://127.0.0.1:8080/api/roles \
  -H "Authorization: Bearer $TOKEN"

# Create a role bound to a workflow
curl -ks -X POST https://127.0.0.1:8080/api/roles \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{
    "name": "Triage",
    "description": "Run the triage workflow",
    "user_prompt": "",
    "workflow_id": "triage-flow",
    "workflow_policy": "auto",
    "enabled": true
  }'

# Update (rename or rebind) a role
curl -ks -X PUT "https://127.0.0.1:8080/api/roles/Triage" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"name":"Triage","workflow_id":"triage-flow-v2","workflow_policy":"auto","enabled":true}'

# Delete a role (the built-in "default" role cannot be deleted)
curl -ks -X DELETE "https://127.0.0.1:8080/api/roles/Triage" \
  -H "Authorization: Bearer $TOKEN"
```

Role API behavior:

- `GET /api/roles` returns `{roles:[...]}`; `GET /api/roles/:name` returns
  `{role}` or `404`.
- Role names are validated: non-empty, at most 64 runes, no leading/trailing
  spaces, no `..`, no path/filename characters (`/\:*?"<>|`), no control
  characters, and no filename conflict with an existing role.
- `POST /api/roles` rejects duplicates with `400 "role already exists"`. It
  validates `workflow_id` when provided (the workflow must exist) and
  force-enables the new role (`enabled` is saved as `true` even if `false` was
  sent). Use `PUT /api/roles/:name` to disable it.
- `PUT /api/roles/:name` validates any `workflow_id`, supports renaming (old
  role file removed; a target name conflict returns `409`), and returns
  `{message:"Role updated", role}`.
- `DELETE /api/roles/:name` refuses `default` with `400`, deletes the role file,
  and returns `{message:"Role deleted"}`.
- Role mutations require the `roles` permission and process-global `all` scope.

### Trigger a role-bound workflow

Send a normal chat request naming the role:

```bash
# Non-streaming
curl -ks -X POST https://127.0.0.1:8080/api/eino-agent \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"message":"Assess the target","role":"Triage"}'

# Streaming (SSE events over POST)
curl -ksN -X POST https://127.0.0.1:8080/api/eino-agent/stream \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"message":"Assess the target","role":"Triage"}'
```

Non-streaming role-bound runs return JSON including `agentMode:"workflow"`,
`workflowRunId`, `workflowStatus`, `awaitingHitl`, `response`,
`conversationId`, `assistantMessageId`, and finalization fields (`finalized`,
`finalizable`, `status`, `completionReason`, `evidenceVerified`,
`evidenceRefs`, `pendingExecutionIds`, `missingChecks`). A rejected HITL run is
finalized as `status:"cancelled"` with `completionReason:"workflow_rejected"`.

Streaming role-bound runs emit progress events and finish with a `response`
event whose data includes `agentMode:"workflow"`, `workflowRunId`,
`workflowStatus` (`completed`, `awaiting_hitl`, or `rejected`), and
`awaitingHitl`. If the run pauses at HITL, the stream waits for the decision
(using an in-process waiter channel plus a 500 ms database poll of the run's
`pending_hitl_json` decision) and then continues or finishes with a rejection
response.

Status values for workflow runs: `running`, `awaiting_hitl`, `completed`,
`rejected`, `failed`, and `cancelled` (for example if the wait is cancelled).

---

## 4. Graph schema and validation

A stored workflow's `graph_json` (or request `graph`/`graph_json`) is a JSON
object:

```json
{
  "nodes": [
    {
      "id": "start-1",
      "type": "start",
      "label": "Start",
      "position": {"x": 120, "y": 60},
      "config": {}
    }
  ],
  "edges": [
    {"id": "edge-1", "source": "start-1", "target": "output-1", "label": "", "config": {}}
  ],
  "config": {"schema_version": 1}
}
```

- Each node has a unique non-empty `id`, a `type`, optional `label` and
  `position`, and `config` (free-form object).
- Edges have `source` and `target` referencing existing nodes, optional unique
  `id` (non-empty IDs must not repeat), optional `label`, and optional
  `config`.
- `position` (x/y) is used by the read-only SVG preview and to sort outgoing
  edges deterministically for branches and joins.

### Allowed node types

| Type | Purpose | Key requirements (validation) |
|---|---|---|
| `start` | Entry point; emits workflow inputs | No incoming edges; at least one outgoing edge |
| `tool` | Call a registered MCP tool | `tool_name`; optional `arguments` JSON object string or `argument_bindings`; optional positive integer `timeout_seconds`; optional `output_key` |
| `agent` | Run a single- or deep-agent call | Non-empty `instruction` **or** a parseable `input_binding`; non-empty `output_key`; optional `agent_mode` |
| `condition` | Evaluate an expression and branch | Non-empty valid `expression`; 1–2 outgoing edges, each labelled yes/no or true/false (unique branches) |
| `hitl` | Human approval checkpoint | No required config keys; optional `prompt`, `prompt_binding`, `reviewer` |
| `output` | Write a value to the run outputs | Non-empty `output_key`; no outgoing edges; at least one incoming edge |
| `end` | Terminal result node | No outgoing edges; at least one incoming edge |

### Validation gates

Both save-time validation and `POST /api/workflows/validate` enforce:

1. At least one node; unique non-empty node IDs; known node type.
2. Edge source/target exist; no empty endpoint; no self-loops; non-empty edge
   IDs unique.
3. At least one `start` and at least one `output`.
4. Topology: `start` has no incoming and at least one outgoing; `output`/`end`
   have at least one incoming and no outgoing; every other node has both
   incoming and outgoing edges.
5. Node config rules from the table above, plus condition branch label rules.
6. The graph is a DAG (cycle detection).
7. Every node is reachable from a `start` node and can reach an `output` or
   `end` node.
8. Compilation as an Eino workflow succeeds.

Save-time validation is also enforced by `POST /api/workflows` and
`PUT /api/workflows/:id`; an invalid graph is rejected with `400` and a message
prefixed `"failed to compile workflow graph: "`.

---

## 5. Node configuration details

### 5.1 Start

```json
{"id": "start-1", "type": "start", "label": "Start", "config": {}}
```

Runtime output (map) includes:

```json
{
  "kind": "start",
  "node_id": "start-1",
  "node_type": "start",
  "status": "completed",
  "output": "<message>",
  "typed": {"kind":"start","node_id":"start-1","node_type":"start","status":"completed","output":"<message>","message":"<message>","conversationId":"...","projectId":"..."},
  "message": "<message>",
  "conversationId": "...",
  "projectId": "..."
}
```

`input_keys` is not interpreted at runtime or validation.

### 5.2 Tool

```json
{
  "id": "scan-1",
  "type": "tool",
  "label": "Run scanner",
  "config": {
    "tool_name": "nmap_scan",
    "arguments": "{\"target\":\"{{inputs.message}}\",\"fast\":true}",
    "timeout_seconds": 120,
    "output_key": "scan_result",
    "join_strategy": "all_merge"
  }
}
```

- `arguments` is a JSON object string. `{{path}}` templates are expanded
  **after** parsing the JSON so quoted strings/newlines in state values remain
  data. An empty/missing `arguments` means `{}`.
- `argument_bindings` is a map of argument name to `FieldBinding`:

  ```json
  "argument_bindings": {
    "target": {"from": "inputs", "field": "message"}
  }
  ```

  When `argument_bindings` is non-empty it is used instead of `arguments`
  (and `arguments` validation is skipped).
- `timeout_seconds` must be a positive integer; it becomes the tool context
  deadline.
- Tool output is truncated for the node output/state using the configured
  `multi_agent.eino_middleware.reduction_max_length_for_trunc` limit (default
  12000 bytes; over-limit output keeps head/tail with a marker pointing to the
  tool execution ID). `output_key` stores the (truncated) raw output string.
- If the tool result has `is_error: true`, or execution fails, the node is
  marked `failed` and the workflow fails.

### 5.3 Agent

```json
{
  "id": "analyze-1",
  "type": "agent",
  "label": "Analyze",
  "config": {
    "agent_mode": "eino_single",
    "instruction": "Review the upstream output and summarize the risk.",
    "input_binding": {"from": "previous", "field": "output"},
    "output_key": "analysis",
    "join_strategy": "all_merge"
  }
}
```

- `agent_mode` defaults to `eino_single`. Modes `eino_single`, `single`, and
  `chat` use the single-agent chat runner (`RunEinoSingleChatModelAgent`). Any
  other non-empty mode (for example `deep`, `plan_execute`, `supervisor`) uses
  the deep-agent runner (`RunDeepAgent`) with that mode.
- `instruction` and `input_binding` determine the message:
  - both present: `Upstream input:\n<resolved input>\n\nNode instruction:\n<instruction>`;
  - only `instruction`: the instruction;
  - no `instruction` (requires `input_binding`): a message built from the
    resolved input (or `previous.output` when empty).
- `input_binding` defaults to `{from:"previous", field:"output"}`.
- `output_key` is required and receives the agent's response string.
- Runtime emits a `workflow_agent_output` event with the response and
  enrichment fields (`nodeId`, `label`, `mode`, `inputSource`, `inputPreview`,
  `mcpExecutionIds`). Agent events also carry `workflowNodeId` and
  `workflowRunId`.
- Each agent node is compiled as an Eino subgraph
  (`<id>__agent_prepare -> <id>__agent_execute -> <id>__agent_finalize`).
- The node output includes `mode` and `mcp_execution_ids`.

### 5.4 Condition

```json
{
  "id": "cond-1",
  "type": "condition",
  "label": "Critical finding?",
  "config": {
    "expression": "{{previous.output}} contains \"critical\"",
    "join_strategy": "all_merge"
  }
}
```

- `expression` is required and syntax-validated at save time (operators,
  templates, and `matches` regexes).
- A condition node must have 1 or 2 outgoing edges. Every outgoing edge needs a
  branch hint: `edge.label` or `edge.config.branch` equal to one of `yes`/`y`/
  `true` (true branch) or `no`/`n`/`false` (false branch). Duplicate branch
  hints are rejected. Missing labels fail validation with:
  `condition node "..." outgoing edges must be labelled yes/no or true/false`.
- Runtime output contains `condition` (the expression) and `matched` (bool).
  Branch selection uses `conditionMatched(state)` from the condition's emitted
  output. If an older/unlabelled conditional edge is encountered, runtime falls
  back to sorted outgoing edge order instead of labels, but such graphs do not
  pass current validation.
- `workflow_node_result`/`workflow_branch_taken`/`workflow_branch_skipped`
  events report the matched result and branch decisions.

### 5.5 HITL (human-in-the-loop)

```json
{
  "id": "approve-1",
  "type": "hitl",
  "label": "Approve action",
  "config": {
    "prompt": "Proceed with the high-risk action?",
    "prompt_binding": {"from": "previous", "field": "output"},
    "reviewer": "human",
    "join_strategy": "all_merge"
  }
}
```

- Prompt resolution order: `prompt_binding` (if parseable) → `prompt` string →
  `previous.output` binding. `reviewer` defaults to `human` (metadata only).
- Real runs pause **before** the HITL node via Eino interrupt/checkpoint
  (`WithInterruptBeforeNodes` for the compiled HITL node IDs; checkpoint ID is
  the workflow run ID).
- The pause progress event is `workflow_hitl_waiting` with
  `workflowRunId`, `nodeId`, `label`, `prompt`, `reviewer`, `mode:"interactive"`,
  and `resumeApi:"/api/workflows/runs/<runId>/resume"`.
- The run is persisted with `status:"awaiting_hitl"` and
  `pending_hitl_node_id` set. The `pending_hitl_json` column is an internal
  persistence detail:
  - the initial pause through `RunRoleBoundWorkflow` stores a partial summary
    object (`workflowId`, `workflowName`, `workflowVersion`, `workflowRunId`,
    `status`, `outputs`, `executedNodes`, `skippedNodes`,
    `pendingHitl:{nodeId,label,prompt}`, `engine`);
  - the interrupt extractor also builds richer metadata (`nodeId`, `label`,
    `prompt`, `reviewer`, `checkpointId`, `interrupt`, `resumePayload`) which can
    appear on pauses detected during a resumed invocation;
  - recording a decision adds top-level `decision` (`approved`/`rejected`) and
    `comment`, which is what the streamed wait polls for.
  Clients should rely on `status`, `pending_hitl_node_id`, run/node records, and
  the resume API rather than parsing internal `pending_hitl_json` fields.
- On decision, the runtime sets internal inputs `_hitl_approved`,
  `_hitl_comment`, and `_hitl_node_id` and continues/resumes the graph. A
  rejected run finishes with status `rejected` (and streams emit
  `workflow_hitl_rejected`). Approved continuation emits `workflow_hitl_resumed`.

### 5.6 Output

```json
{
  "id": "out-1",
  "type": "output",
  "label": "Result",
  "config": {
    "output_key": "result",
    "source_binding": {"from": "previous", "field": "output"},
    "static_value": ""
  }
}
```

- `output_key` is required by validation. The value is `static_value` when
  non-empty; otherwise `source_binding` (default
  `{from:"previous", field:"output"}`).
- Writes `state.Outputs[output_key] = value` and emits `output_key` and
  `outputs` fields in its node output map.

### 5.7 End

```json
{
  "id": "end-1",
  "type": "end",
  "label": "End",
  "config": {
    "result_binding": {"from": "outputs", "field": "result"}
  }
}
```

- `result_binding` (if parseable) overrides `source_binding`; both default to
  `previous.output`.
- The `end` node returns the envelope only (it does not write to `outputs`) and
  has no outgoing edges.

### 5.8 `join_strategy` for converging nodes

Nodes with multiple incoming edges merge upstream node outputs before running.
Supported strategies:

| Strategy | Behavior |
|---|---|
| `all_merge` | Merges all upstream outputs; upstream `output` values become an array under `output`, and inputs are listed under `upstreams` |
| `last_by_canvas` | Uses the last upstream output sorted by target canvas position |
| `first_non_empty` | Uses the first upstream output whose `output` is non-empty/not null |
| `fail_fast` | Fails the join if any upstream output has a non-empty `error` or `is_error: true`; otherwise merges like `all_merge` |

**Default:** an omitted, empty, or config-without-`join_strategy` value is
normalized to `all_merge` by `joinStrategy()` **before** validation. An
explicit unknown strategy is rejected by validation with
`node "..." uses unknown merge strategy: ...`. (Because the default is applied
first, the validator's separate "must declare a merge strategy" branch is not
reachable in current code; multi-upstream nodes default honestly to
`all_merge`.)

---

## 6. Data passing: bindings, templates, expressions

### 6.1 FieldBinding

A `FieldBinding` can be a JSON object or a JSON object string:

```json
{"from": "previous", "field": "output"}
```

- `field` defaults to `output` when empty.
- `from` aliases:
  - `previous` or `prev` (also empty): reads from `state.LastOutput`; if
    `field` is `output` returns `LastOutput["output"]`.
  - `inputs` or `input`: reads from `state.Inputs`; `field:""` returns the whole
    inputs map.
  - `outputs`: reads from `state.Outputs`.
  - any other value: treated as a path base resolved from top-level inputs or
    node outputs (`valueFromPath(from + "." + field)`).
- If `field` starts with `$` or `.`, it is evaluated as a JSONPath/JQ-style
  path against the selected root (for `previous`, against `LastOutput`; for
  `inputs`, against `state.Inputs`; for `outputs`, against `state.Outputs`; for
  other `from`, against the resolved root value).

Config keys that accept a binding:

| Node | Config key | Purpose |
|---|---|---|
| agent | `input_binding` | Upstream input for the agent message |
| output | `source_binding` | Value to emit (unless `static_value` set) |
| end | `result_binding` | Result value (overrides `source_binding`) |
| hitl | `prompt_binding` | Prompt text |
| tool | `argument_bindings` (`map[string]FieldBinding`) | Tool argument values |

### 6.2 Template syntax

In `arguments` strings (and flat string fields read via `cfgString`), templates
use double braces:

```text
{{inputs.message}}
{{previous.output}}
{{outputs.scan_result}}
{{node-1.output}}
```

- Allowed path characters inside `{{...}}`: letters, digits, `_`, `.`, `-`.
- A single-template string in expression operands or template resolution
  returns the resolved value (typed when used in `jsonpath`/`jq` helpers);
  inside longer text templates values are stringified.
- `resolveTemplate("")` resolves to `previous.output`.
- Path resolution:
  - `inputs.*` / `input.*` → workflow inputs;
  - `previous.*` / `prev.*` → last node output map;
  - `outputs.*` → accumulated outputs;
  - otherwise the first segment is looked up in `inputs`, then `NodeOutputs`
    keyed by node ID, then dotted fields walk maps.
- Missing paths resolve to an empty string `""`.
- Tool `arguments` templates are expanded after JSON parsing, so values with
  quotes/newlines stay inside string values.

### 6.3 Condition expressions

Expressions support:

- OR groups split on ` || `, AND terms split on ` && `;
- comparison operators (checked in this order):
  `>=`, `<=`, `==`, `!=`, ` contains `, ` matches `, `>`, `<`;
- operands may be templates, literals, or JSON helpers;
- string comparisons trim whitespace and surrounding single/double quotes
  (`cleanComparable`);
- numeric comparisons parse both sides as float64 (non-numeric comparisons are
  false);
- `contains` is substring containment;
- `matches` compiles the right side as a Go regular expression (validated at
  save time when static);
- a bare operand is truthy unless its cleaned, lowercased value is empty,
  `false`, `0`, or `null`.

JSON helpers:

```text
jsonpath(value, "$.path")
jq(value, ".path")
```

Only a safe path subset is supported: paths must start with `$` or `.`; support
dot fields and bracket segments (`[0]`, `["key"]`); wildcards, recursive
descent `..`, and expressions `*?()|` are rejected. String inputs are decoded
as JSON when possible before traversal.

Static expression syntax validation occurs when saving/validating a graph and
when validating conditional outgoing edges.

### 6.4 Edge conditions and branching

- Edges may carry `config.condition` or `config.expression`. An edge condition
  is evaluated with the same expression engine; the first matching outgoing
  edge (in canvas-sorted order) is taken.
- If any outgoing edge has a condition, validation validates each condition and
  allows at most one unconditional outgoing edge (the default branch).
- For `condition` nodes, branch hints (`label`/`config.branch`) determine the
  true/false target; validation requires every outgoing edge to have a unique
  hint.
- Outgoing edges are sorted deterministically by target node canvas position
  (`y` then `x`, then target ID).

---

## 7. Structured node outputs and envelopes

Node outputs are persisted in `workflow_node_runs.output_json` and emitted in
progress events. Every output map includes:

| Field | Meaning |
|---|---|
| `kind` | Node kind (`start`, `condition`, `tool`, `agent`, `hitl`, `output`, `end`) |
| `node_id` | Node ID |
| `node_type` | Node type |
| `status` | Node status (`completed`, `failed`, `simulated`, `skipped`, etc.) |
| `output` | Primary output value |
| `typed` | Typed envelope copy (`NodeOutputEnvelope` plus typed fields) |
| `duration_ms` | Execution duration added by the runtime |
| `finished_at` | RFC3339Nano completion time added by the runtime |

Compatibility fields by node type:

- `start`: `message`, `conversationId`, `projectId`
- `condition`: `condition`, `matched`
- `tool`: `tool_name`, `arguments`, `execution_id`, `is_error`
- `agent`: `mode`, `mcp_execution_ids`
- `hitl`: `prompt`, `reviewer`, `approved`, `mode` (`"interactive"`)
- `output`: `output_key`, `outputs` (map of the single written key/value)
- `end`: envelope only

---

## 8. Full example: agent, condition, HITL, and outputs

```json
{
  "nodes": [
    {"id": "start-1", "type": "start", "label": "Start", "position": {"x": 80, "y": 40}, "config": {}},
    {"id": "agent-1", "type": "agent", "label": "Analyze request", "position": {"x": 80, "y": 140}, "config": {
      "agent_mode": "eino_single",
      "instruction": "Summarize the user's request and flag any critical risk.",
      "output_key": "analysis",
      "join_strategy": "all_merge"
    }},
    {"id": "cond-1", "type": "condition", "label": "Critical risk?", "position": {"x": 80, "y": 260}, "config": {
      "expression": "{{previous.output}} contains \"critical\"",
      "join_strategy": "all_merge"
    }},
    {"id": "hitl-1", "type": "hitl", "label": "Approve action", "position": {"x": 40, "y": 380}, "config": {
      "prompt_binding": {"from": "previous", "field": "output"},
      "prompt": "Proceed with the high-risk action?",
      "reviewer": "human",
      "join_strategy": "all_merge"
    }},
    {"id": "output-1", "type": "output", "label": "Approved result", "position": {"x": 40, "y": 500}, "config": {
      "output_key": "approved_result",
      "source_binding": {"from": "outputs", "field": "analysis"},
      "join_strategy": "all_merge"
    }},
    {"id": "output-2", "type": "output", "label": "Standard result", "position": {"x": 240, "y": 380}, "config": {
      "output_key": "result",
      "source_binding": {"from": "outputs", "field": "analysis"},
      "join_strategy": "all_merge"
    }}
  ],
  "edges": [
    {"id": "e1", "source": "start-1", "target": "agent-1"},
    {"id": "e2", "source": "agent-1", "target": "cond-1"},
    {"id": "e3", "source": "cond-1", "target": "hitl-1", "label": "yes", "config": {"branch": "true"}},
    {"id": "e4", "source": "cond-1", "target": "output-2", "label": "no", "config": {"branch": "false"}},
    {"id": "e5", "source": "hitl-1", "target": "output-1"}
  ],
  "config": {"schema_version": 1}
}
```

Notes:

- The condition's outgoing edges carry both a human label and `config.branch`
  (required by validation).
- `start` input bindings use `inputs` or `outputs` as needed. The output nodes
  reference `outputs.analysis` written by the agent.
- `hitl-1` pauses the real run for approval; on approval, `output-1` runs. On
  rejection the run finishes as `rejected` without reaching the outputs.

### Common mistakes

| Symptom | Cause |
|---|---|
| `condition node ... outgoing edges must be labelled yes/no or true/false` | Condition edges have no `label` or `config.branch`, or use duplicate branches |
| `agent node ... must have an output variable name` | Missing `output_key` |
| `tool node ... must have an MCP tool selected` | Missing `tool_name` |
| `workflow contains a cycle...` | Graph is not a DAG |
| `node ... is unreachable` or `cannot reach any output/end node` | Disconnected or dangling node |
| `node ... uses unknown merge strategy` | Explicit `join_strategy` not one of the four supported values |
| `workflow ID cannot be changed via edit` | `PUT /api/workflows/:id` body `id` differs from path ID |
| Delete returns `409 workflow is still referenced by a role...` | Unbind the workflow from all roles first |
| Role chat did not execute workflow | Role missing/disabled, `workflow_policy:"off"`, or workflow disabled |

---

## 9. Workflow definition API, validation, and dry-run

### Definition CRUD

`POST /api/workflows` accepts:

```json
{
  "id": "triage-flow",
  "name": "Triage flow",
  "description": "Optional description",
  "version": 1,
  "enabled": true,
  "graph": {"nodes": [], "edges": [], "config": {}}
}
```

- `graph` or `graph_json` is accepted; if both are absent the server stores an
  empty graph, which fails validation.
- On create, `id` and `name` are required. New IDs must start with a letter or
  digit, contain only letters, digits, underscores, or hyphens, and be at most
  128 bytes. `enabled` defaults to `true`, `version` defaults to `1` when <= 0.
- `PUT /api/workflows/:id` edits in place (legacy dotted IDs remain editable);
  body `id`, if present, must equal the path ID (`400 "workflow ID cannot be
  changed via edit"`). Missing definitions return `404`.
- Duplicate create returns `409` (`ErrWorkflowAlreadyExists`).
- Save validates the graph (`400 "failed to compile workflow graph: ..."`),
  invalidates the compiled workflow cache, records an audit entry, and returns
  `200 {"message":"workflow saved","workflow":{...}}` where `workflow` is the
  stored definition (`graph_json` string; no `validation_error` field on this
  response).
- `GET /api/workflows` returns `{"workflows":[...]}` with each item including
  computed `validation_error` when the stored graph is invalid; disabled
  workflows require `includeDisabled=true` or `include_disabled=1`.
- `GET /api/workflows/:id` returns `{"workflow":{...}}` or `404`.
- `DELETE /api/workflows/:id` returns `200 {"message":"workflow deleted"}`;
  referenced workflows return `409` with
  `"workflow is still referenced by a role, please unbind it first"`; cache is
  invalidated and the delete is audited.

### Validate without saving

```bash
curl -ks -X POST https://127.0.0.1:8080/api/workflows/validate \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"graph":'"$(cat triage-flow.json)"'}'
```

Responses:

- valid: `200 {"ok":true}`
- invalid: `400 {"ok":false,"error":"..."}` (for missing graph, invalid JSON, or
  graph validation failure)

Body accepts `graph` or `graph_json`. Requires `workflow:execute`.

### Dry-run without executing tools or models

```bash
curl -ks -X POST https://127.0.0.1:8080/api/workflows/dry-run \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{
    "graph": '"$(cat triage-flow.json)"',
    "inputs": {"message": "check target.example"}
  }'
```

Response:

```json
{
  "result": {
    "outputs": {"result": "..."},
    "nodeOutputs": {"start-1": {"...": "..."}},
    "executed": ["Start", "Analyze request"],
    "skipped": ["Approve action"],
    "trace": [
      {"nodeId": "start-1", "label": "Start", "type": "start", "status": "completed", "error": "", "output": {"...": "..."}, "previous": {"...": "..."}}
    ],
    "metrics": {},
    "replayScript": [
      {"step": 1, "nodeId": "start-1", "type": "start", "status": "completed", "output": "{...json string...}"}
    ]
  }
}
```

Behavior:

- The graph is validated first; invalid graphs return `400 {"error":"..."}`.
- Missing `inputs.message` defaults to `""`.
- `start`, `condition`, `output`, and `end` execute their real logic and report
  status `completed`.
- `tool` validates/resolves its arguments but does not call the tool; it
  reports status `simulated`, output `"[dry-run] tool call skipped"`, and
  `execution_id:"dry-run"`.
- `agent` does not call the model; it reports status `simulated` and output
  `"[dry-run] agent execution skipped"` (and still writes `output_key`).
- `hitl` is simulated as approved (status `simulated`).
- Validates `graph`/`graph_json`; requires `workflow:execute`.
- Dry-run returns `nodeOutputs`/`outputs`/`executed`/`skipped`/`trace`/
  `replayScript`; its `metrics` map is currently returned without runtime
  accumulation. Real runs accumulate `node_count`, `duration_ms`,
  `tool_call_count`, and agent token/cost fields when reported by agent events.

### Progress events in real role-bound runs

Streaming runs emit events such as:

`workflow_start`, `workflow_node_start`, `workflow_node_result`,
`workflow_tool_start`, `workflow_agent_output`,
`workflow_branch_taken`/`workflow_branch_skipped`,
`workflow_hitl_checkpoint`, `workflow_hitl_waiting`, `workflow_paused`,
`workflow_hitl_resumed`, `workflow_hitl_rejected`, `workflow_done`.

---

## 10. Run inspection, replay, pending HITL, and resume

### Run detail

```bash
curl -ks https://127.0.0.1:8080/api/workflows/runs/$RUN_ID \
  -H "Authorization: Bearer $TOKEN"
```

Response: `{"run": {...}, "nodeRuns": [ {...} ]}`.

`run` is the `workflow_runs` record (`id`, `workflow_id`, `workflow_version`,
`conversation_id`, `project_id`, `role_id`, `status`, `input_json`,
`output_json`, `error`, `pending_hitl_node_id`, `pending_hitl_json`,
`started_at`, `finished_at`). Each node run includes `id`, `run_id`, `node_id`,
`status`, `input_json`, `output_json`, `error`, `started_at`, `finished_at`.
Node `input_json` includes `nodeId`, `nodeType`, `label`, `inputs`, `previous`,
and `join:{strategy,incoming}`. Node `output_json` includes the structured
output map (with runtime-added `status`, `duration_ms`, `finished_at`).

Access: users with `all` scope can read any run; other scopes require access to
the run's conversation.

### Replay (read-only)

```bash
curl -ks https://127.0.0.1:8080/api/workflows/runs/$RUN_ID/replay \
  -H "Authorization: Bearer $TOKEN"
```

Response:

```json
{
  "workflowRunId": "...",
  "steps": [
    {
      "step": 1,
      "nodeRunId": "...",
      "nodeId": "start-1",
      "status": "completed",
      "input": {"...": "..."},
      "output": {"...": "..."},
      "error": "",
      "startedAt": "...",
      "finishedAt": "..."
    }
  ]
}
```

Replay is a projection of saved node runs; it does **not** re-execute the
workflow or tools.

### Pending HITL runs

```bash
# All pending runs visible to the caller (up to 50, newest first)
curl -ks https://127.0.0.1:8080/api/workflows/runs/pending \
  -H "Authorization: Bearer $TOKEN"

# Filter to one conversation
curl -ks "https://127.0.0.1:8080/api/workflows/runs/pending?conversationId=$CONV_ID" \
  -H "Authorization: Bearer $TOKEN"
```

Response: `{"runs":[...]}` with runs in `awaiting_hitl` status. Access is
enforced (runs are filtered by conversation access; `conversationId` is
checked when supplied).

### Resume

```bash
curl -ks -X POST https://127.0.0.1:8080/api/workflows/runs/$RUN_ID/resume \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"approved": true, "comment": "approved for the authorized scope"}'
```

- Request body: `approved` (bool, required), optional `comment`.
- Non-`awaiting_hitl` runs return
  `400 {"error":"workflow run is not in awaiting approval status: <status>"}`.
- The endpoint records the decision in `pending_hitl_json` (`decision` and
  `comment`) and tries to wake an active streaming waiter.
- If a waiter is active, response is:
  `{"workflowRunId":"...","status":"delegated","streamResuming":true,"approved":true}`
  and the streamed chat continues.
- Otherwise the endpoint resumes synchronously and returns
  `{"response":"...","workflowRunId":"...","status":"completed|rejected|awaiting_hitl","awaitingHitl":false}`.
- Rejection sets run status `rejected`; approval sets internal inputs and
  continues execution. A resumed run that pauses at another HITL node returns
  `status:"awaiting_hitl"` and `awaitingHitl:true`.
- Requires `workflow:execute`.

---

## 11. Natural-language draft generation

`POST /api/workflows/generate-draft` returns a draft graph and audit
information without saving, dry-running, or executing anything. Requires
`workflow:write`.

Request:

```json
{
  "prompt": "Scan the authorized host, flag critical findings, ask for approval before remediation, and write a summary",
  "options": {
    "include_objective": true,
    "allow_schedule": false,
    "allow_high_risk": false
  },
  "available_tools": [
    {"key": "nmap_scan", "name": "Nmap", "enabled": true}
  ]
}
```

Response:

```json
{
  "result": {
    "graph": {"nodes": [], "edges": [], "config": {}},
    "meta": {"id": "...", "name": "...", "description": "...", "enabled": true},
    "generator": "llm",
    "audit": {
      "savable": true,
      "validation": [],
      "missing_fields": [],
      "risk_warnings": [],
      "assumptions": [],
      "high_risk": false,
      "needs_hitl": false
    },
    "capabilities": [{"label": "portscan", "tool_name": "nmap_scan"}],
    "stats": {"nodes": 4, "edges": 3}
  }
}
```

Important behavior:

- The handler **requires a configured platform AI channel** with both
  `api_key` and `model` set. It calls the LLM generator
  (`GenerateDraftFromLLM`); there is **no offline heuristic fallback** in the
  HTTP handler.
- If no usable AI channel is configured it returns
  `502 {"error":"large model generation failed: AI channel has no api_key or model configured"}`
  (or the platform-config-unavailable variant).
- LLM output is normalized and validated before being returned; unsavable
  output is rejected as an error.
- Successful drafts are audited (`workflow` `generate_draft`). The endpoint
  never stores the result; pass a reviewed graph to `POST /api/workflows` to
  save it.
- The Workflows page has no natural-language draft UI; call the endpoint
  directly.

---

## 12. Workflow packages (export, inspect, import)

Workflow packages are deterministic ZIP archives containing exactly one
workflow definition. They carry no credentials or executable content.

### Export

```bash
curl -ks -D headers.txt \
  https://127.0.0.1:8080/api/workflows/triage-flow/package \
  -H "Authorization: Bearer $TOKEN" -o triage-flow.csapkg.zip
```

- Response `200`, `Content-Type: application/zip`,
  `Content-Disposition: attachment; filename="<id>.csapkg.zip"`,
  `ETag: "<sha256>"`, and `X-Workflow-Package-SHA256: sha256:<hex>`.
- Archive entries:
  - `manifest.json`
  - `checksums.sha256`
  - `workflows/<id>.json`
- Uses `zip.Store` with fixed epoch timestamps and canonical JSON, so repeated
  exports of the same stored definition produce identical bytes.
- Manifest shape:

  ```json
  {
    "package_format": "kestrelai.workflow-package",
    "format_version": "1.0",
    "package_id": "pkg_<first16ofcontenthash>",
    "created_at": "<RFC3339>",
    "items": [
      {
        "type": "workflow",
        "path": "workflows/<id>.json",
        "source_id": "<id>",
        "source_revision": 1,
        "content_hash": "sha256:...",
        "graph_hash": "sha256:..."
      }
    ]
  }
  ```

- Requires `workflow:read` on the package route (and existence of the
  definition; `404 WFPKG_WORKFLOW_NOT_FOUND` if absent).

### Inspect (pre-check)

```bash
curl -ks -X POST https://127.0.0.1:8080/api/workflow-package-inspections \
  -H "Authorization: Bearer $TOKEN" \
  -F "file=@triage-flow.csapkg.zip"
```

- Accepts multipart `file`; archive max 10 MiB, extracted max 20 MiB.
- Validates ZIP safety (no traversal/absolute paths/symlinks/duplicates/
  undeclared files), manifest/checksum consistency, single workflow, and graph
  validation (`WFPKG_WORKFLOW_INVALID` if invalid).
- Returns `201 {"inspection": {...}}` with:
  - `id` (`wpi_...`), `status:"ready"`, `expires_at` (30 minutes);
  - `package`: `package_format`, `format_version`, `package_id`,
    `package_hash`;
  - `workflow`: `source_id`, `name`, `description`, `source_revision`,
    `enabled`, `content_hash`, `graph_hash`, `node_count`, `edge_count`;
  - `conflict`: `state` (`none` / `identical` / `id_conflict`) and
    `local_workflow` when a local definition exists;
  - `warnings: []`.
- Inspections are actor-scoped and consumed on import.
- `GET /api/workflow-package-inspections/:inspectionId` returns
  `{"inspection":...}`; expired inspections return `409`
  `WFPKG_INSPECTION_EXPIRED`; unknown IDs return `404`.

### Import

```bash
curl -ks -X POST https://127.0.0.1:8080/api/workflow-package-imports \
  -H "Authorization: Bearer $TOKEN" \
  -H "Idempotency-Key: $(uuidgen)" \
  -H "Content-Type: application/json" \
  -d '{
    "inspection_id": "wpi_...",
    "resolution": {"action": "create"},
    "confirm_overwrite": false
  }'
```

- `Idempotency-Key` header is required and must be a UUID; replaying the same
  actor/key with the same request returns the original result with `200` (new
  successful import returns `201`). Reusing the key with a different request
  returns `WFPKG_IDEMPOTENCY_KEY_REUSED`.
- `resolution.action`:
  - `create`: only when inspection conflict state is `none`; result `created`.
  - `keep_existing`: when local definition exists; result `kept_existing`
    (or `skipped_identical` when hashes match).
  - `overwrite`: when conflict state is `id_conflict` and
    `confirm_overwrite:true`; result `overwritten` (bumps local version).
  - `rename`: when conflict state is `id_conflict`; requires
    `resolution.new_workflow_id`; result `renamed`.
  - Actions other than `rename` must omit `new_workflow_id`
    (`WFPKG_INVALID_ACTION`).
- Response `201 {"import": {...}}` (or `200` replay) includes `id`
  (`wpii_...`), `inspection_id`, `status:"succeeded"`, `result`, `action`,
  `source_workflow_id`, `target_workflow_id`, `applied_at`, and the resulting
  workflow summary (`id`, `version`, `content_hash`, `graph_hash`).
- `GET /api/workflow-package-imports/:importId` returns `{"import":...}` for
  the actor.
- Errors use `{"error":{"code":"WFPKG_...","message":"..."}}` (with optional
  `details`). Codes include `WFPKG_FILE_REQUIRED`, `WFPKG_FILE_TOO_LARGE`,
  `WFPKG_INVALID_ARCHIVE`, `WFPKG_UNSUPPORTED_FORMAT`,
  `WFPKG_MULTIPLE_WORKFLOWS`, `WFPKG_CHECKSUM_MISMATCH`,
  `WFPKG_INVALID_MANIFEST`, `WFPKG_WORKFLOW_INVALID`,
  `WFPKG_IDEMPOTENCY_KEY_REQUIRED`, `WFPKG_IDEMPOTENCY_KEY_REUSED`,
  `WFPKG_INVALID_ACTION`, `WFPKG_INVALID_RENAME_ID`,
  `WFPKG_INSPECTION_NOT_FOUND`, `WFPKG_INSPECTION_EXPIRED`,
  `WFPKG_INSPECTION_CONSUMED`, `WFPKG_ID_CONFLICT`,
  `WFPKG_OVERWRITE_CONFIRMATION_REQUIRED`, `WFPKG_CONFLICT_CHANGED`.
- Mutations require `workflow:write` and process-global `all` scope; imports
  invalidate the compiled cache and are audited.

---

## 13. Permissions and operational notes

- Endpoint permissions:
  - definitions and packages: `workflow:read` / `workflow:write` /
    `workflow:delete` (mutations additionally require `all` scope);
  - the `install_playbook` MCP tool writes a shared workflow definition and
    therefore also requires `workflow:write` with `all` scope;
  - `POST /api/workflows/validate`, `POST /api/workflows/dry-run`, and
    `POST /api/workflows/runs/:runId/resume`: `workflow:execute`;
  - `POST /api/workflows/generate-draft`: `workflow:write`;
  - package inspections/imports: `workflow:write`;
  - run detail/replay/pending: access via conversation scope or `all` scope.
- Checkpoints: workflow runs use a file checkpoint store under
  `data/workflow-checkpoints` relative to the server working directory by
  default. These files are needed to resume paused HITL runs; do not delete
  them while runs are awaiting approval. Storage cleanup has a category for
  workflow checkpoints (default retention 7 days in the example config).
- Deleting a workflow that a role references is blocked until the role is
  rebound/removed.
- Workflow edges and nodes are evaluated with workspace state; no workflow
  execution is available on the hosted demo beyond its bounded surface.

---

## 14. Code references (for developers)

| Area | Files |
|---|---|
| HTTP workflow definition/validate/dry-run/draft | `internal/handler/workflow.go` |
| Runs, replay, pending, resume | `internal/handler/workflow_run.go` |
| Role-bound chat integration and finalization | `internal/handler/workflow_integration.go` |
| Role CRUD/validation | `internal/handler/role.go`, `internal/handler/role_validation.go` |
| Package export/inspect/import handlers | `internal/handler/workflow_package.go`, `internal/workflow/package/{exporter,inspector,manifest}.go` |
| Graph schema/validation/expressions/bindings | `internal/workflow/{validation,graph_types,state,expression,jsonpath,bindings,join}.go` |
| Engine, Eino compile, branches, node execution | `internal/workflow/{engine,eino_compile,eino_branch,node_exec,nodes,agent_subgraph,checkpoint_store}.go` |
| HITL wait/resume | `internal/workflow/{hitl_wait,eino_compile}.go` |
| Dry run | `internal/workflow/dry_run.go` |
| Draft generation | `internal/workflow/draft_generator.go` |
| Persistence | `internal/database/workflow.go`, `internal/database/workflow_package.go` |
| Console page | `web/src/pages/Workflows.jsx` |
| Permissions/scope | `internal/security/rbac_middleware.go` |

---

## 15. Troubleshooting

| Symptom | Check |
|---|---|
| Workflow card shows **Invalid graph** | Read the `validation_error`; use `POST /api/workflows/validate`; fix node/edge configs |
| Chat with a bound role runs normal chat instead | Role not found/disabled, empty `workflow_id`, `workflow_policy:"off"`, or workflow disabled/missing |
| Role save fails with workflow not found | Create/save the workflow first; roles validate `workflow_id` |
| Workflow delete returns 409 | Find the role referencing it (`GET /api/roles`), rebind/delete the role, then delete the workflow |
| Dry-run leaves tool/agent steps as `simulated` | Expected: dry-run never calls tools or models |
| Draft generation returns 502 | Configure an AI channel with `api_key` and `model` in `config.yaml` (or `PUT /api/config`) and apply it |
| HITL run pause never resumes | Resume with `POST /api/workflows/runs/:runId/resume`; ensure the paused run's conversation/role is still valid and checkpoint files exist |
| Conditional branches go the wrong way | Check the expression's `previous.matched`/`output`, branch labels (`yes`/`no` or `true`/`false`), and canvas `position` ordering for fallback cases |
| Multi-upstream node gets unexpected values | Inspect `join_strategy` behavior (default is `all_merge`) and upstream `output` values |
| Package import rejected with checksum/format error | Export a package from Kestrel; verify the ZIP was not modified; packages must contain exactly the expected three files |

---

## 16. Best practices

- Keep graphs small, explicit, and readable; set `output_key` on every agent
  and every output node.
- Put a `condition` before any risky or expensive branch; add a `hitl` node for
  high-risk or irreversible actions.
- Use `output` nodes for the final values you want in run results and consult
  `outputs.<key>` from downstream nodes.
- Test with `POST /api/workflows/validate` and `POST /api/workflows/dry-run`
  before binding a role.
- Bind only reviewed graphs to roles; use `workflow_policy:"off"` to disable
  automatic routing without removing the binding.
- Do not delete workflow checkpoint files while a run is awaiting approval.
- Review generated drafts carefully; draft generation does not save or execute
  anything and is not a guarantee of safe logic.
- Use package inspect/import for sharing definitions across instances instead
  of copying ad-hoc JSON; keep the `Idempotency-Key` stable for retried imports.
