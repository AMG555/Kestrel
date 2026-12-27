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
| `add_exploration_intent` | `project:write` | Queue a pending `intent` node, optionally linked from a parent (default edge `spawns`) and with optional `blocked_by`, `any_of` and `required_fact_keys` prerequisites. |
| `claim_exploration_intent` | `project:write` | Atomically claim the oldest **ready** pending intent in this task graph for a named worker. Blocked intents stay pending and are skipped. Returns `claimed: false` with `pending`/`ready`/`blocked` counts and `blocked_reasons` when no ready intent exists. When `exploration.claim_lease_seconds` is set, expired claims are returned to pending first and readiness is re-evaluated. |
| `update_exploration_intent` | `project:write` | Finish a claimed intent (`completed` requires a result, `failed`, `cancelled`) or release it back to `pending` with an empty result. The `claimed_by` worker must match the claim. Recording an outcome does not rewrite it if a prerequisite later becomes unsatisfied; graph evaluation reports it as invalidated. |
| `get_exploration_graph` | `project:read` | Return a bounded view of nodes, edges, anchors, open-intent count, derived `ready_intents`/`blocked_intents`/`invalidated_intents` IDs with stable `intent_reasons`, and truncation state, optionally filtered by `kind` and `status`. |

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

### Prerequisites and derived readiness

An `intent` node may declare up to 20 unique prerequisites in total at creation
time (other node kinds may not declare any):

- `blocked_by` — intent IDs that must all be `completed` and not invalidated.
- `any_of` — intent IDs where at least one must be `completed` and not
  invalidated; a list is only satisfied by a valid completed candidate.
- `required_fact_keys` — keys of existing project facts whose confidence must
  remain active (anything other than `deprecated`).

`blocked_by` and `any_of` cannot contain the same ID. Every referenced intent
must already exist in the same `(project_id, conversation_id)` task graph and be
an `intent` node; every required fact key must exist in the same project. A
deprecated fact is accepted as a prerequisite at creation and immediately blocks
the intent until restored. Because references must point at existing nodes and
new intents are created pending, prerequisites are immutable after creation and
the plan is acyclic by construction.

Readiness and invalidation are **derived on every read and every claim** from
the full task graph and the current project-fact states; nothing derived is
persisted:

- A pending intent is **ready** when every `blocked_by` dependency is completed
  and valid, every non-empty `any_of` list has at least one completed and valid
  member, and every required fact key exists and is active. Otherwise it is
  **blocked**.
- A `claimed` or `completed` intent whose prerequisites are no longer satisfied
  is reported as **invalidated** without changing its stored lifecycle status.
  Invalidation propagates transitively: a completed dependency that becomes
  invalidated blocks its pending dependents and invalidates its claimed or
  completed dependents.
- Deprecating a required fact yields `required_fact_revoked:<key>`; deleting it
  yields `required_fact_missing:<key>`. Restoring the deprecated fact reverses
  the blocks and invalidations on the next evaluation; the stored statuses and
  results are never rewritten.

Stable reason codes in `blocked_reasons` / `intent_reasons` are
`blocked_by:<id>:<missing|pending|claimed|failed|cancelled|invalidated>`,
`any_of_unsatisfied` plus `any_of:<id>:<missing|pending|claimed|failed|cancelled|invalidated>`
when no candidate is valid, `required_fact_revoked:<key>` and
`required_fact_missing:<key>`. `failed` and `cancelled` intents are not
themselves reported as blocked or invalidated; they can never satisfy a
prerequisite.

Claiming only considers ready pending intents, so a worker never receives an
intent whose prerequisites are unsatisfied. When no ready intent exists the
claim response includes `pending`, `ready`, `blocked` and per-intent
`blocked_reasons`. `get_exploration_graph` evaluates the full task graph before
applying filters or read limits so a filtered view still reports accurate
readiness for the intents it returns; its derived ID lists and reasons cover
only returned intent nodes.

Rows live in `exploration_nodes`, `exploration_edges` and `exploration_anchors`
in the platform SQLite database, scoped to `(project_id, conversation_id)`.
Prerequisites are stored on `exploration_nodes` in `blocked_by_json`,
`any_of_json` and `required_fact_keys_json`; existing databases are migrated
with default empty lists. Node, edge and open-intent limits are enforced
transactionally per project; deleting a project or conversation cascades its
graph rows. Concurrent claims are serialized inside a transaction so two
workers cannot claim the same pending intent. With `claim_lease_seconds` greater
than zero (default `0`, disabled, hard cap 86400), the claim transaction first
returns claimed intents whose `updated_at` is older than the lease to pending,
then evaluates readiness, so a crashed worker does not block the queue forever
and a reclaimed intent whose prerequisites were revoked is returned as blocked
rather than claimed. The old worker's later update is then refused because the
claim belongs to another worker (or is free). A lease does not renew itself;
finish or release an intent before the lease ends if the work is still running.
`get_exploration_graph` caps a single read at 1000 nodes and 2000 edges and
reports `truncated: true` when a smaller limit applies.

## Honest limits

The graph is **agent-stated coordination metadata**, not proof of anything:

- A `fact`, `finding` or `hint` node is what the agent says it observed or
  suspects. It is not machine-observed evidence, does not create a finding
  record, and does not enter the [surface coverage](surface-coverage.md) ledger
  or report proof strength.
- An `intent` is a plan, not authorization. Claiming or completing an intent
  never widens scope, bypasses HITL approval, grants capabilities or permits a
  tool call. All existing scope, egress and capability guards still apply.
- Prerequisites are coordination constraints, not verification. Completing an
  intent records the worker's claimed result without validating that any work
  was performed or succeeded, and required fact keys check only the project
  fact record's confidence state at evaluation time — not that the fact is
  true, current or independently evidenced. Derived ready/blocked/invalidated
  state says only whether prerequisite consistency currently holds.
- Anchors prove only that the referenced row exists in the project at write
  time; they do not make the node's content valid or verified.
- The graph is for coordination, resumability and operator review. It is not a
  scanner, crawler or evidence store — use
  [discovery](discovery.md) for machine-observed HTTP surface metadata and
  [finding evidence](finding-evidence.md) for proof.

The tools are not registered in hosted demo mode, even if the configuration
enables exploration. See [Configuration](configuration.md#task-exploration-graph-and-intent-queue)
for the full key reference.
