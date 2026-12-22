# Task exploration graph and intent queue

The **task exploration graph** is an opt-in, persistent per-conversation record
of what an agent is trying to achieve, what it plans to do next and what it
observed, anchored to the shared project surface. It lives alongside the
[discovery graph](discovery.md): discovery's graph is **machine-observed HTTP
surface metadata** for a project, while this graph is **agent-stated
coordination metadata** for one task.

It is opt-in and off by default. With `exploration.enabled: false` none of the
six tools below are registered, no table row is written and the default tool
inventory is unchanged.

```yaml
exploration:
  enabled: false
  # max_nodes: 500             # per project, default 500, hard cap 5000
  # max_edges: 1000            # per project, default 1000, hard cap 10000
  # max_open_intents: 50       # pending+claimed per project, default 50, hard cap 500
  # claim_lease_seconds: 0     # 0 = claims never expire automatically; hard cap 86400 (24h)
```

## What it is

When enabled on a self-hosted deployment (hosted demo mode never registers
these tools), six project-scoped MCP tools are available:

| Tool | Permission | Purpose |
| --- | --- | --- |
| `record_exploration_node` | `project:write` | Record a `goal`, `fact`, `finding` or `hint` node, optionally linked from a parent and anchored to project resources. |
| `link_exploration_nodes` | `project:write` | Add a directed lineage edge (`spawns`, `derived_from`, `yields`, `proves`) between two nodes in the same task graph. Re-linking the same pair and kind is idempotent. |
| `add_exploration_intent` | `project:write` | Queue a pending `intent` node, optionally linked from a parent (default edge `spawns`). |
| `claim_exploration_intent` | `project:write` | Atomically claim the oldest pending intent in this task graph for a named worker, or report `claimed: false` when the queue is empty. When `exploration.claim_lease_seconds` is set, claims older than the lease are returned to pending first and the response includes `lease_seconds`. |
| `update_exploration_intent` | `project:write` | Finish a claimed intent (`completed` requires a result, `failed`, `cancelled`) or release it back to `pending` with an empty result. The `claimed_by` worker must match the claim. |
| `get_exploration_graph` | `project:read` | Return a bounded view of nodes, edges, anchors, open-intent count and truncation state, optionally filtered by `kind` and `status`. |

Every call requires the current conversation to be bound to a project. The
tools authorize against the project with `project:write` or `project:read` on
the caller's permission scope, so a user cannot read or write another
project's graph.

## Data model and bounds

Nodes carry a closed kind vocabulary — `goal`, `intent`, `fact`, `finding`,
`hint` — plus bounded title (200 runes) and body (4000 runes). Only `intent`
nodes carry a lifecycle status from the closed set `pending`, `claimed`,
`completed`, `failed`, `cancelled`; other node kinds may not set a status,
claimant or result.

Edges use a closed vocabulary — `spawns`, `derived_from`, `yields`, `proves` —
with an optional label of at most 200 runes. Anchors link a node to an existing
resource owned by the same project: an asset (`asset`), a finding (`finding`), a
discovered surface node (`surface`) or a project fact (`fact`). Anchors are
validated in the same transaction as the node insert, so a dangling or
cross-project reference is refused: an anchor to a missing resource or one owned
by another project is rejected.

Rows live in `exploration_nodes`, `exploration_edges` and `exploration_anchors`
in the platform SQLite database, scoped to `(project_id, conversation_id)`.
Node, edge and open-intent limits are enforced transactionally per project;
deleting a project or conversation cascades its graph rows. Concurrent claims
are serialized inside a transaction so two workers cannot claim the same
pending intent. With `claim_lease_seconds` greater than zero (default `0`,
disabled, hard cap 86400), the claim transaction first returns claimed intents
whose `updated_at` is older than the lease to pending, so a crashed worker does
not block the queue forever; the old worker's later update is then refused
because the claim belongs to another worker (or is free). A lease does not
renew itself; finish or release an intent before the lease ends if the work is
still running. `get_exploration_graph` caps a single read at 1000 nodes and
2000 edges and reports `truncated: true` when a smaller limit applies.

## Honest limits

The graph is **agent-stated coordination metadata**, not proof of anything:

- A `fact`, `finding` or `hint` node is what the agent says it observed or
  suspects. It is not machine-observed evidence, does not create a finding
  record, and does not enter the [surface coverage](surface-coverage.md) ledger
  or report proof strength.
- An `intent` is a plan, not authorization. Claiming or completing an intent
  never widens scope, bypasses HITL approval, grants capabilities or permits a
  tool call. All existing scope, egress and capability guards still apply.
- Anchors prove only that the referenced row exists in the project at write
  time; they do not make the node's content valid or verified.
- The graph is for coordination, resumability and operator review. It is not a
  scanner, crawler or evidence store — use
  [discovery](discovery.md) for machine-observed HTTP surface metadata and
  [finding evidence](finding-evidence.md) for proof.

The tools are not registered in hosted demo mode, even if the configuration
enables exploration. See [Configuration](configuration.md#task-exploration-graph-and-intent-queue)
for the full key reference.
