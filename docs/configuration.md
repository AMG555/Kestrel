# Configuration Reference


The main configuration file is `config.yaml`. Most sections are edited in the file (restart to apply unless documented as hot-applied below); a subset can also be changed through the Web console or config API.

## Core Sections

```yaml
server:
  host: 0.0.0.0
  port: 8080
  tls_enabled: true
  # Optional: other trusted Web integrations; Chromium extensions need no entry.
  # cors_allowed_origins:
  #   - https://trusted-integration.example
auth:
  session_duration_hours: 12
ai:
  default_channel: openai-main
  channels:
    openai-main:
      name: OpenAI Main
      provider: openai_compatible
      base_url: https://api.openai.com/v1
      api_key: sk-...
      model: gpt-4.1
agent:
  max_iterations: 12000
  max_tool_calls: 0   # server-enforced cap on assessment tool calls per run; 0 disables
  tool_timeout_minutes: 60
```

Change the initial `admin` password from the Web UI after first login. Use HTTPS or a trusted reverse proxy in any shared environment.

Unknown keys: YAML ignores a key it does not recognise, so a typo (or a key nested one level too deep) silently does nothing. Kestrel reports every such key as a `[CONFIG]` warning at start-up and in the **Config Keys** check of `kestrel doctor`, with the dot-path of each key so it can be corrected.

Valid Chromium `chrome-extension://<32-character-extension-id>` origins are recognized automatically. The extension must still obtain host permission and authenticate with a password and Bearer token. `server.cors_allowed_origins` remains available as an exact allowlist for other trusted Web integrations; wildcards are not accepted, and changing it requires a restart. A reverse proxy that terminates a different public hostname than the one Kestrel sees in `Host` must allow that public origin here (or via the comma-separated `KESTREL_CORS_ALLOWED_ORIGINS` environment variable), otherwise browser module and API requests from that hostname are rejected as cross-origin.

### Web terminal posture

The operator Web terminal (`POST /terminal/run`, `/terminal/exec`, `/terminal/run/stream`, and the interactive PTY at `GET /terminal/ws`) runs arbitrary shell commands as the Kestrel process user. It is restricted to the admin-only `terminal:execute` permission and records command and WebSocket session open/close audit events. The WebSocket handshake validates browser `Origin` against the request host or an exact `server.cors_allowed_origins` entry; non-browser clients that omit `Origin` still require an authenticated session or token. Set `security.terminal_disabled: true` to disable all Web terminal endpoints on deployments that do not need interactive shell access. The default is `false`, preserving existing admin terminal behavior. This posture is read from the configuration file at startup and is not hot-applied through the config API or `POST /api/config/apply`; change the file and restart to change it. `kestrel doctor` reports the active **Web Terminal Posture** without changing permissions.

### External MCP readiness

Configured external MCP servers default to enabled unless `disabled: true` or explicit `external_mcp_enable: false` is set; an explicit false is honored at startup and creates no connection attempt. `GET /api/external-mcp` returns a `readiness` object with configured/enabled/disabled counts and local prerequisite issues, and `kestrel doctor` reports the same **External MCP Readiness** check without launching servers or dialing remote endpoints. External MCP tools remain unavailable until a server connects and the caller has global `mcp:external:execute` scope. Built-in tools are native Go probes and management tools, not a bundled scanner suite.

External MCP `${VAR}` / `${VAR:-default}` placeholders are preserved in stored configuration (`GET /api/external-mcp`, `PUT /api/external-mcp/:name`, and `config.yaml`); the manager expands a private runtime copy when creating a client, so config round-trips do not resolve secrets and environment changes apply on reconnect. Callers receive the raw stored external MCP view only when `mcp:write` is granted at `all` scope, matching the process-global configuration-management boundary. Everyone else receives a redacted view: URL userinfo/query values and fragments, raw `args`, `env` values, and `headers` values are masked while endpoint host/path and variable names remain visible. Stored connection and disconnect error messages are also scrubbed of URL credentials and expanded placeholder values before being returned.

HTTP MCP clients must bind conversation context with `X-Kestrel-Conversation-ID` for conversation-bound tools; see [mcp-federation.md](mcp-federation.md).

## AI Channels

`ai` is the recommended model configuration entry. Configure `ai.default_channel` and `ai.channels` in `config.yaml` and restart Kestrel, or update them through the config API (`PUT /api/config` with an `ai` object, then `POST /api/config/apply`). The Web console's Settings page shows the active provider and copyable examples but does not edit channels. The legacy `openai` field remains as a backward-compatible runtime field; on load, Kestrel ensures a default channel exists and synchronizes the resolved `ai.default_channel` into runtime `openai`.

There is **no offline rule-based model fallback**. The shipped `config.example.yaml` contains a placeholder `qwen-max` channel; replace its key/model/base URL or add your own channel. Supported dialects are `openai_compatible` (default; any OpenAI-compatible endpoint, including local servers such as Ollama, vLLM or LM Studio) and `claude` (Eino's native Anthropic Messages API component). Ollama is used through its OpenAI-compatible `/v1` endpoint — there is no separate Ollama provider.

```yaml
ai:
  default_channel: openai-main
  channels:
    openai-main:
      name: OpenAI Main
      provider: openai_compatible
      base_url: https://api.openai.com/v1
      api_key: sk-...
      model: gpt-4.1
      max_total_tokens: 120000
      max_completion_tokens: 16384
      reasoning:
        mode: on
        effort: high
        allow_client_reasoning: true
        profile: openai_compat
    claude-main:
      name: Claude Main
      provider: claude
      # No /v1 suffix: the Anthropic SDK appends /v1/messages itself. An empty
      # base_url also uses the SDK default (https://api.anthropic.com).
      base_url: https://api.anthropic.com
      api_key: sk-ant-...
      model: claude-sonnet-4-5
      # prompt_cache defaults to on for provider: claude
```

| Field | Meaning |
| --- | --- |
| `ai.default_channel` | Default channel ID for new conversations and requests without an explicit channel. |
| `ai.channels.<id>` | Channel config. IDs are normalized to lowercase letters, digits, and hyphens. |
| `name` | Display name in the Web UI; falls back to the ID. |
| `provider` | `openai_compatible` or `claude`. OpenAI-compatible channels map to runtime `openai`; Claude channels use Eino's native Anthropic Messages API component. May be left empty when `model` carries a `<provider>:` prefix (see below). |
| `base_url/api_key/model` | Required for real runs. OpenAI-compatible endpoints include their version path (for example `https://api.openai.com/v1` or `http://localhost:11434/v1` for Ollama); Claude uses the host root (`https://api.anthropic.com`) because the SDK appends `/v1/messages`. Local OpenAI-compatible servers accept any non-empty `api_key` value. |
| `max_total_tokens` | Shared context budget for compression, attack-chain generation, multi-agent summaries, and similar paths. |
| `max_completion_tokens` | Per-response output cap; default is used when empty. |
| `reasoning` | Default reasoning fields for the channel. Gateway support varies; try `mode: off` first when a provider rejects requests. |
| `prompt_cache` | Anthropic message caching: mark the stable system+tools prefix so a run pays for it once instead of every turn. Unset = automatic (on for `provider: claude`, off for a DeepSeek endpoint); set `true`/`false` to force. Adds `cache_control` breakpoints only and never changes what is sent, so it is inert for providers that ignore them. |

`model` may carry an explicit provider prefix, `<provider>:<model-id>`, so one string pins both the request dialect and the model id:

```yaml
channels:
  anthropic:
    model: claude:claude-sonnet-4-5   # dialect = claude, model = claude-sonnet-4-5
  openai:
    model: openai:gpt-4.1             # dialect = openai, model = gpt-4.1
```

The recognised prefixes are `openai`, `openai_compatible`, `claude` and `anthropic`; any other colon (an Ollama tag such as `llama3:8b`, or a gateway-local `namespace:model`) is left in the model id. An explicit `provider` always wins and leaves the model byte-for-byte, so setting both is a misconfiguration — the prefix is then *not* stripped and would be sent to the API as part of the model id; `kestrel doctor`'s **Model References** check warns about it. When the prefix selects the dialect and `api_key` is empty, the credential is read from that provider's canonical environment variable (`OPENAI_API_KEY` / `ANTHROPIC_API_KEY`) at request time; it is never written back to `config.yaml`, so the secret can stay in the environment.

The chat page reads saved channels into the “AI Channel” selector. A non-empty request `aiChannelId` selects a channel for that run/session without sending API credentials through the prompt path. Empty `aiChannelId` follows `ai.default_channel`.

## AI Channel Management

Configuration file editing plus a restart is the primary path. The config API exposes the same data for automation:

- `GET /api/config` returns the current config with secrets masked, including provider API keys, `mcp.AuthHeaderValue`, and robot bot/app tokens and secrets. Saving the masked `********` marker back through `PUT /api/config` preserves the stored value; an explicit replacement or empty value is applied as sent.
- `PUT /api/config` accepts an `ai` object (`default_channel` and `channels`).
- `POST /api/config/apply` reconciles runtime components after a change.
- `POST /api/config/test-openai` probes an API key, base URL and model.
- `POST /api/config/list-models` lists models for a channel.

Generic `${VAR}` expansion is **not** performed across arbitrary config fields. Environment credentials work only through the documented paths: `JWT_SECRET` for `auth.jwt_secret` when it is empty; a `<provider>:` model prefix with an empty `api_key` for `OPENAI_API_KEY` / `ANTHROPIC_API_KEY`; and `${VAR}` expansion at external MCP client creation (stored config keeps placeholders) and in `identity_testing` profile headers.

## Per-worker model channels and rotation

Delegated workers in `deep` and `supervisor` orchestration can run on a configured AI channel, either individually or rotated across a list:

```yaml
multi_agent:
  worker_model_rotation_channels: [primary, backup] # default [] (off); existing ai.channels IDs only
  sub_agents:
    - id: recon
      name: Recon
      instruction: Enumerate the target surface.
      channel: backup      # optional explicit channel; takes precedence over rotation
      model: gpt-4o-mini   # optional model id override applied on top of the chosen channel
      effort: low          # optional reasoning effort applied on top of the chosen channel
```

- Rotation assigns `worker_model_rotation_channels` round-robin, in effective worker order (YAML plus Markdown agents after merge), to workers that do not set an explicit `channel`.
- An explicit `channel` takes precedence and does not advance the rotation cursor. `model` and `effort` overrides still apply on top of that worker's selected channel.
- Every rotation entry and explicit channel is resolved once through `ai.channels` before any model or tool is built. An unknown ID fails the run closed at start; it does not silently fall back to the primary model.
- With no rotation list and no explicit channel, workers inherit the run's primary model exactly as before. Default is off.
- This is deterministic selection, not automatic failover. `strict_llm` keeps cross-model failover disabled; the configured channel is used as-is.
- Worker summarization middleware and model provenance/pricing follow that worker's selected channel rather than the primary channel.
- `plan_execute` has no delegated worker pool and stays on the primary model. Markdown agent front matter supports `channel` alongside `model` and `effort`, and the markdown agent CRUD API round-trips all three.
- `GET /api/config` exposes `multi_agent.worker_model_rotation_channels`; `PUT /api/config` accepts, normalizes (trims/dedupes, preserving order), validates against the effective `ai.channels` (including channels added in the same update), and persists it. `kestrel doctor` warns about unresolved worker channel references.

## Hot-Apply Boundaries

`POST /api/config/apply` coordinates model config, tool description mode, MCP tool registration, knowledge components, robot restarts, and C2 runtime reconciliation. It does not make every field instantly effective.

| Section | Usually hot-applies | Extra action |
| --- | --- | --- |
| `ai.default_channel` / `ai.channels` | new requests use the resolved default or selected channel | running streams keep their current state; reload config for the frontend channel list |
| `openai` | compatibility field, usually synchronized from the default AI channel | prefer maintaining new config in `ai.channels` |
| `multi_agent.worker_model_rotation_channels` | new runs resolve worker channels | running runs keep their startup selection |
| `agent.max_iterations` | new tasks | existing tasks continue |
| `agent.max_tool_calls` | new tasks | default `0` (off); caps assessment tool calls, bookkeeping tools stay allowed |
| `hitl.tool_whitelist` | new approval checks | pending approvals are not re-decided |
| `knowledge.enabled` | initializes/updates components | scan and index are still required |
| `knowledge.embedding` | updates retriever/indexer config | rebuild index for existing vectors |
| `robots` | restarts long-lived connections | platform callback settings must still match |
| `c2.enabled` | reconciles C2 runtime | verify existing listeners/sessions manually |
| `server.port/tls` | usually needs process restart | listener settings are not ordinary hot state |
| `security.terminal_disabled` | startup/config-file only | not exposed through `PUT /api/config`; restart after editing |

## Fallback Relationships

- `vision.api_key/base_url/provider` can inherit from the resolved default AI channel.
- `hitl.audit_backend` chooses `openai` (default) or `typesafe` (TypeSafe Jev).
- `hitl.audit_model` can inherit from the resolved default AI channel when `audit_backend` is `openai`. TypeSafe keys are never inherited.
- `hitl.audit_agent_prompt` is a chat system prompt on `openai`, and a Jev `operatorPolicy` overlay on `typesafe`. The built-in default prompt is not copied into Jev state.
- `knowledge.embedding.base_url/api_key` can inherit from model settings.
- rerank config can inherit from embedding/openai.
- `database.knowledge_db_path` can be separate or reuse the main DB.

When debugging, inspect both the child config and the fallback parent.

## Finding reliability

When models are mixed — for example a cheap sub-agent model (see `multi_agent.sub_agents[].model`) — a finding that model inferred should not read the same as one a strong model stood behind. Kestrel records the model id that produced each finding (`source_model`) and, at export time, classifies it into a coarse tier and derives a confidence cap.

```yaml
finding_reliability:
  enabled: true # default true; set false to disable
  # rules:                # optional; replaces the built-in heuristic table
  #   - pattern: opus
  #     tier: frontier
  #   - pattern: mini
  #     tier: economy
```

- The annotation is **separate from** the analysis-only `confidence` field: it never overwrites what the agent claimed. SARIF carries `reliability`, `modelTier`, `sourceModel` and (when the cap cut below the claim) `reliabilityDiscounted`; the Markdown report prints a `Reliability` line naming the source model and whether it was discounted.
- A finding proven by the non-LLM verification oracle is exempt: evidence outranks model tier, so it is never discounted.
- Only a model matched by a rule is annotated; an unrecognised or unrecorded model is left alone, so no noise is produced.
- Custom `rules` replace the built-in table and are matched case-insensitively as substrings, first match wins.

## Cost estimate

Kestrel already records token usage per run, model and orchestration (including every sub-agent). Supplying per-million-token rates turns that usage into a monetary estimate.

```yaml
pricing:
  enabled: true
  currency: USD
  max_run_usd: 0        # per-run spend ceiling; 0 disables it
  warn_fraction: 0.8    # warn once priced spend reaches this fraction of max_run_usd
  rates:
    - model: gpt-4o-mini        # case-insensitive substring match, first match wins
      input_per_mtok: 0.15
      output_per_mtok: 0.60
      cached_input_per_mtok: 0.075
    - model: gpt-4o
      input_per_mtok: 2.50
      output_per_mtok: 10.00
      cached_input_per_mtok: 1.25
```

- `kestrel cost` prints a per-model estimate and total; `kestrel cost -project <id>` or `kestrel cost -conversation <id>` scopes it to one engagement or one run. `-cost-json` emits the same as JSON.
- Cached prompt tokens are billed at the cached rate and the remainder at the input rate, so a prompt is never double-billed; if no cached rate is set, cached tokens fall back to the input rate rather than being billed at zero.
- A model with no matching rate is reported as **unpriced** and excluded from the total — never guessed. An estimate therefore never silently under- or over-states spend. Failed runs are still counted, because usage is recorded independently of run success.
- The token-usage API (`GET /api/conversations/token-usage` and `/api/conversations/:id/token-usage`) carries a `cost` block with the same estimate.

### Run spend ceiling

`max_run_usd` turns the same priced usage into a live cap. One guard is shared by a run's supervisor, its sub-agents and the plan-execute executor, so all of their turns count against a single ceiling:

- A run emits a single warning as its priced spend crosses `warn_fraction` (default `0.8`) of the cap.
- When priced spend reaches the cap, the run is stopped before the model is called again and reported as `budget_exhausted` — a hard completeness reason, never a clean completion, and distinct from a user cancel, a timeout or a provider failure.
- The cap is only enforceable for models that match a rate. An unpriced turn is counted as unpriced and **never** treated as free, so it cannot advance the cap; `kestrel doctor`'s **Run Spend Ceiling** check warns when `max_run_usd` is set but the model in use has no matching rate (the cap would never fire).

### Workspace staging

The session workspace (`agent.workspace_root_dir`, default `tmp/workspace`, isolated per project or conversation) is the directory the agent is told to read from and write to. `kestrel stage <file>... -project <id>` copies a local wordlist or specification into it, applying the same credential guard to the destination that the agent's file tools use and refusing an absolute or `..` path, a symlinked path component, an over-cap file (default 256 MiB), or an existing destination without `-stage-force`. Each staged file is recorded with its source path, size and SHA-256 in an append-only `.kestrel/staged.jsonl` manifest inside the workspace; `kestrel stage -stage-list` reads it back. Staging is **curation and provenance**, not OS-level isolation: it keeps an agent reading its inputs from its own directory and records exactly what it was given.

## Web search and finding merge

Both are opt-in and off by default (`config.example.yaml` carries commented
blocks).

```yaml
web_search:
  enabled: false            # true registers the web_search tool
  provider: brave           # brave | tavily
  api_key: ""               # never logged or returned; set directly in config.yaml (no console form)
  # base_url: https://api.search.brave.com
  timeout_seconds: 15

dedupe:
  merge_on_record: false    # fold a near-duplicate into the existing finding
  # evidence_containment: 0.60
  # evidence_jaccard: 0.40
```

With `web_search.enabled: false` no search tool exists and no provider is
dialed. When enabled, only the configured provider host is exempted from the
target egress scope guard. See [web-search.md](web-search.md). Finding merge is
described in [finding-merge.md](finding-merge.md).

## Automatic verification and toolchain

Record-time automatic impact verification is opt-in and off by default. When
disabled, no oracle probe is sent and no verification row is written.

```yaml
verification:
  auto_verify_on_record: false   # true runs the bounded oracle after record_vulnerability
  timeout_seconds: 8             # whole attempt; default 8, hard cap 30
  allow_private: false           # loopback/RFC1918 lab targets only; metadata/link-local stay blocked
```

The target must be an absolute http/https URL. Cloud metadata, link-local,
multicast and unspecified addresses are always refused; loopback/RFC1918
targets require `allow_private: true`. When `security.scope_file` is set, an
unreadable scope file fails closed and the destination must be in scope.
Guarded probing ignores proxies and redirects and bounds the attempt to at most
30 seconds. Generic reflection, XXE without an explicit XML body and SSRF
without a configured OOB callback sink are skipped with an explicit reason;
XSS differential verification requires a `text/html` response. A verdict row
is persisted only when a probe actually ran, and the finding is never mutated,
merged or dropped. See [auto-verification.md](auto-verification.md).

The external scanner toolchain has no dedicated config key; `kestrel toolchain
check` inspects the configured tool recipes (`security.tools_dir` and inline
`security.tools`). Curated profiles and opt-in installation are described in
[toolchain.md](toolchain.md).

## Agent-reported test coverage

The endpoint/component x risk-area coverage ledger is opt-in and off by default:

```yaml
test_coverage:
  enabled: false   # true registers record_test_coverage and list_test_coverage
```

When disabled (the default) neither tool is registered and reports keep their
existing shape. When enabled, the agent can record what it tested per surface
and risk area; entries are stamped `agent_reported` and appear in the report
with a machine-observed reconciliation against recorded executions and
findings. The host-level Surface Coverage ledger is independent and always
derived from recorded state. See [surface-coverage.md](surface-coverage.md).

Findings can also carry optional server-validated `cwe`, `cve` and
`cvss_vector` fields through `record_vulnerability`; a CVSS v3.1 base vector has
its score calculated and stored by the server, and the canonical report uses it
in preference to a severity default.

## Operation-level API inventory, review and test planning

The operation-level OpenAPI/Swagger/Postman inventory, declaration-review and
test-planning tools are opt-in and off by default:

```yaml
api_testing:
  enabled: false             # true registers ingest_api_spec, list_api_operations, record_api_operation_test, get_api_coverage, review_api_spec, plan_api_tests
  # max_spec_bytes: 1048576  # workspace file cap, min 1024, hard cap 4 MiB
  # max_operations: 500      # per inventory, hard cap 1000; hitting it sets truncated
```

With `api_testing.enabled: false` none of the tools exist, no workspace file is
read and no inventory table is written. When enabled, `ingest_api_spec` parses
an OpenAPI 3.x, Swagger 2.0 or Postman Collection v2.1 document from the
project's session workspace with the same path-confinement, symlink,
credential-path and size guards as staging; it persists the detected format,
declared operation metadata plus the source SHA-256 (never raw specification
bytes, Postman request bodies or auth/header/query/variable values) and makes
no network request. `list_api_operations`
and `get_api_coverage` match declared operations to the agent-reported coverage
ledger by exact canonical `METHOD /path`, so a concrete instance path never
covers a templated operation and untested declarations are reported as
`untested`. `record_api_operation_test` verifies the operation is declared and
writes the same `agent_reported` ledger entry as `record_test_coverage`.
`review_api_spec` applies deterministic declaration-review rules to the persisted
metadata (base-URL and parsing caveats, anonymous or deprecated operations,
request-body and path-parameter declarations, credential-like query parameters,
unrestricted or XML content types) and returns attention observations with
non-severity priorities. `plan_api_tests` derives bounded operation-level test
hypotheses mapped to the coverage ledger's risk areas and reconciles them by
exact `METHOD /path` plus risk area, leaving blocked items open and omitting
closed ones unless `include_closed` is set. Both tools are local only, emit
`machine_observed: false`, and never create findings or send traffic.
Declarations and plan items are specification metadata and test hypotheses, not
proof an endpoint exists, was tested or is vulnerable, and this inventory does
not replace the host-level machine-observed Surface Coverage ledger. See
[api-testing.md](api-testing.md).

## Bounded surface discovery

The bounded surface crawler and exploration graph are opt-in and off by default:

```yaml
discovery:
  enabled: false             # true registers crawl_surface, list_surface_nodes, get_surface_graph
  # max_pages: 25            # hard cap 200
  # max_depth: 2             # hard cap 5
  # max_body_bytes: 262144   # hard cap 2 MiB
  # timeout_seconds: 10      # hard cap 60
  # max_duration_seconds: 60 # hard cap 300
  # allow_private: false     # local lab only; cloud metadata remains blocked
```

With `discovery.enabled: false` no discovery tool exists and no crawl request is
made. When enabled, `crawl_surface` performs bounded `GET`-only crawling
validated against the project's `scope_json` allowlist and excludes (fail-closed:
an empty or malformed scope refuses the crawl), pins validated DNS answers at
dial time, always refuses cloud metadata endpoints and refuses loopback/private
targets unless `allow_private` is set. `list_surface_nodes` and
`get_surface_graph` read the persisted project graph. Graph data is
machine-observed discovery metadata, not proof of testing or exploitability. See
[discovery.md](discovery.md).

## Task exploration graph and intent queue

The persistent per-task exploration graph and intent queue are opt-in and off by
default, separate from the machine-observed [discovery graph](discovery.md):

```yaml
exploration:
  enabled: false             # true registers record_exploration_node, link_exploration_nodes,
                             # add_exploration_intent, claim_exploration_intent,
                             # update_exploration_intent and get_exploration_graph
  # max_nodes: 500           # per project, default 500, hard cap 5000
  # max_edges: 1000          # per project, default 1000, hard cap 10000
  # max_open_intents: 50     # pending+claimed per project, default 50, hard cap 500
  # claim_lease_seconds: 0   # 0 = claim never expires automatically; hard cap 86400 (24h)
```

With `exploration.enabled: false` no exploration tool is registered, no graph
row is written and the default tool count is unchanged (160 on a zero-config
server). When enabled on a self-hosted deployment, every tool requires the
current conversation to be bound to a project and authorizes against that
project (`project:write` for writes and claims, `project:read` for reading the
graph). Nodes use the closed kinds `goal`, `intent`, `fact`, `finding`, `hint`;
edges use `spawns`, `derived_from`, `yields`, `proves`; anchors must reference an
existing asset, finding, discovery surface node or project fact owned by the
same project. Intent statuses are closed (`pending`, `claimed`, `completed`,
`failed`, `cancelled`) and claims are atomic across workers. An intent may also
declare up to 20 creation-time prerequisites across `blocked_by` (all referenced
intents must be completed and valid), `any_of` (at least one must be completed
and valid) and `required_fact_keys` (same-project fact keys that must remain
active); references are validated to existing same-task intents and existing
project facts, keeping the plan acyclic. Readiness, the ready frontier and
transitive invalidation when a required fact is deprecated or deleted are
derived on every graph read and claim from the full task graph and current fact
states — never persisted, and restoring the fact clears the derived state
without rewriting recorded intent outcomes. Claims only select ready pending
intents and report blocked counts/reasons when none is ready. With
`claim_lease_seconds` greater than zero, the next claim atomically returns a
claimed intent whose `updated_at` is older than the lease to pending before
re-evaluating readiness and selecting work, so a crashed worker cannot hold an
intent forever; `0` keeps claims exclusive until a worker releases or finishes
them. Nodes and anchors are scoped to the task (project + conversation), limits
and open-intent counts are enforced transactionally per project, and deleting
a project or conversation cascades its graph rows. The graph is agent-stated
coordination metadata: never proof that a target was tested, never a finding,
never coverage, and queued intents or prerequisites never widen scope or
capability guards. Hosted demo mode never registers these tools. See
[exploration.md](exploration.md).

## Passive HTTP technology fingerprinting

Passive, local-only HTTP technology fingerprinting is opt-in and off by default:

```yaml
tech_fingerprint:
  enabled: false             # true registers analyze_http_fingerprint
```

With `tech_fingerprint.enabled: false` no analyzer tool exists and discovery
crawls record no technology attributes. When enabled, `analyze_http_fingerprint`
(`agent:execute`) deterministically inspects a supplied response capture
(response headers, optional URL path and at most a 512 KiB body prefix) and sends
**no network request**. It returns bounded evidence-bearing hints in a closed
category/confidence vocabulary, parses `Set-Cookie` names only (never values),
ignores URL query strings/fragments/credentials, and never creates findings.
Detections are spoofable passive hints, not proof of software/version and not a
vulnerability verdict. When `discovery.enabled` is also true, `crawl_surface`
attaches the same passive detections to nodes it already fetched (no extra
requests) under `attributes.technologies` and summarizes them in its response.
See [tech-fingerprinting.md](tech-fingerprinting.md).

## Passive JavaScript capture analysis

Passive, local-only static analysis of supplied JavaScript captures is opt-in
and off by default:

```yaml
js_analysis:
  enabled: false             # true registers analyze_javascript_capture
```

With `js_analysis.enabled: false` no analyzer tool exists and discovery crawls
record no JavaScript analysis attributes. When enabled,
`analyze_javascript_capture` (`agent:execute`) performs a bounded, non-executing
text/regex scan of a caller-supplied script (at most 1 MiB) and sends **no
network request**. It returns candidate endpoint references (with query
strings, fragments and userinfo stripped, static assets excluded), query
parameter names only, source-map references (never fetched), redacted
secret-candidate indicators (pattern, confidence, location and length — never
the matched value) and static DOM-XSS source-to-sink candidates (canonical
source/sink names, confidence, location and optional variable only — never a
source excerpt; a bounded simple-assignment text pass, not a parser or browser).
Results are leads, not proof that an endpoint exists or is in scope, that a
candidate secret is valid or exposed, or that a vulnerability exists; the tool
never creates findings. When `discovery.enabled` is also true, `crawl_surface`
statically analyzes scripts it already fetched and inline scripts (no extra
requests), storing bounded summaries under `attributes.javascript_analysis` /
`attributes.inline_javascript_analysis` and returning a `javascript_analysis`
summary with `javascript_note`. See [js-analysis.md](js-analysis.md).

## Passive JWT capture analysis

Passive, local-only inspection of supplied compact JWT/JWS tokens is opt-in and
off by default:

```yaml
jwt_analysis:
  enabled: false             # true registers analyze_jwt_capture
```

With `jwt_analysis.enabled: false` no analyzer tool exists. When enabled,
`analyze_jwt_capture` (`agent:execute`) base64url-decodes a caller-supplied
compact JWT/JWS token (at most 16 KiB, optional leading `Bearer `) and sends
**no network request**. It never verifies a signature, cracks a secret or
fetches `jku`/`x5u`/JWKS URLs, and it never returns the raw token or signature
bytes. It reports the algorithm family, safe header fields, sorted parameter
names, key-material/remote-key presence, sanitized registered claims and
timestamps relative to an optional `reference_time`, and bounded scalar claims
whose values are omitted when the claim name looks credential- or PII-shaped.
It also reports deterministic review leads (unsigned/unknown algorithm,
embedded or remote key references, `crit`, suspicious `kid`, duplicate
top-level JSON keys, sensitive claim names, expiration/lifetime issues). Leads
are not proof, findings or coverage. See [jwt-analysis.md](jwt-analysis.md).

## Passive reflection context analysis

Passive, local-only classification of a supplied probe reflection in a response
capture is opt-in and off by default:

```yaml
reflection_analysis:
  enabled: false             # true registers analyze_reflection_capture
```

With `reflection_analysis.enabled: false` no analyzer tool exists. When enabled,
`analyze_reflection_capture` (`agent:execute`) locates an exact probe in a
caller-supplied response (at most 1 MiB) and sends **no network request** and
executes nothing. It reports bounded occurrences with approximate context (HTML
text, tag/attribute area, quoted/unquoted attribute value, comment,
declaration/CDATA, script block/string/template/comment, style block, raw-text
element or non-HTML document), raw or recognized encoded/partial forms, optional
baseline overlap and deterministic review leads such as breakout syntax,
event-handler/`srcdoc`/URL-scheme contexts or encoded-only reflections. It is an
approximate tokenizer, not a browser or full JavaScript parser. It also
returns a bounded benign next-probe plan (`probe_suggestions`) per observed
context using a closed strategy vocabulary and deterministic marker: harmless
custom elements, data attributes, quote closures or benign script marker
assignments only, with no script tag, event handler, URL scheme or network
callback. Suggestions are planning hints, nothing is sent or executed by the
tool, and results are leads, not proof of XSS, findings or coverage. See
[reflection-analysis.md](reflection-analysis.md).

## Passive HTTP hardening header analysis

Passive, local-only analysis of supplied HTTP response headers is opt-in and
off by default:

```yaml
header_analysis:
  enabled: false             # true registers analyze_http_headers
```

With `header_analysis.enabled: false` no analyzer tool exists and discovery
crawls record no header analysis attributes. When enabled,
`analyze_http_headers` (`agent:execute`) inspects a caller-supplied response
header map (and optional URL scheme) and sends **no network request**. It
returns bounded deterministic leads about CSP (missing/empty on HTML, weak or
missing effective script policy), HSTS (missing on HTTPS, invalid/zero/short
`max-age`, ignored over HTTP), `X-Content-Type-Options`, clickjacking
protection (`X-Frame-Options` or CSP `frame-ancestors`), `Referrer-Policy`,
`Set-Cookie` attributes (Secure, HttpOnly, SameSite and `__Host-`/`__Secure-`
prefix requirements) and CORS allow-origin contradictions. Cookie values are
never parsed into output — only cookie names, prefix and attribute flags are
returned — and lead details are fixed phrases that never echo raw header or
cookie content. Results are triage hints, not proof, findings or coverage. When
`discovery.enabled` is also true, `crawl_surface` attaches compact summaries to
responses it already fetched (no extra requests) under
`attributes.header_analysis` and returns a merged `header_analysis` summary
with `header_analysis_note`. See [header-analysis.md](header-analysis.md).

## Passive WordPress surface inventory

Passive, local-only inventory of WordPress component references in
caller-supplied captures is opt-in and off by default:

```yaml
wordpress_surface:
  enabled: false             # true registers analyze_wordpress_capture
```

With `wordpress_surface.enabled: false` no analyzer tool exists. When enabled,
`analyze_wordpress_capture` (`agent:execute`) accepts any combination of a page
HTML capture (at most 1 MiB), REST route-index JSON responses (at most 8
captures, 512 KiB each), plugin readme and theme stylesheet captures (at most 16
each, with a validated slug) and an optional URL whose path only is inspected.
It sends **no network request**, executes nothing, queries no bundled or
external vulnerability database and never creates a finding or coverage. It
reports bounded WordPress signals, version candidates, plugin/theme slugs with
status, confidence and bounded evidence, and filtered REST namespace
candidates. An optional caller-supplied offline `advisories` catalog (up to
256 numeric version rules) can correlate observed versions as low-confidence
`potentially_affected` or `not_evaluated` triage hints, with references reduced
to scheme/host/path only; nothing is downloaded, scored or auto-mapped to a
finding. REST namespaces are shared and deliberately marked ambiguous,
readme/stylesheet captures are only associated with the caller-supplied slug,
and all results are passive, spoofable hints — not installation proof, findings
or vulnerability claims. See [wordpress-surface.md](wordpress-surface.md).

## Lossless tool-output token optimization

The Eino tail pipelines can shrink the model-facing copy of tool results before
each model call without changing stored tool executions or evidence. It is
opt-in and off by default:

```yaml
multi_agent:
  eino_middleware:
    token_optimize_enable: false        # true installs the optimizer on both classic and agentic paths
    token_optimize_min_dedup_bytes: 256 # min normalized result size eligible for duplicate collapse (floor 64)
```

With `token_optimize_enable: false` model input is unchanged. When enabled, the
optimizer deterministically strips well-formed ANSI CSI/OSC escape sequences,
compacts valid JSON object/array results (preserving strings, key order and
number literals), and replaces earlier exact duplicates of long results with a
short hash-tagged marker while keeping the latest occurrence verbatim.
`tool_search` results are skipped, existing untrusted-output frames are preserved
around the rewritten payload, and the pass is idempotent and stable for prompt
caching. It makes no network request, executes nothing, and logs byte/count
statistics only. See [token-optimization.md](token-optimization.md).

## Passive code diff review

Passive, local-only heuristic review of supplied unified diffs is opt-in and off
by default:

```yaml
code_review:
  enabled: false             # true registers review_code_diff
```

With `code_review.enabled: false` no review tool exists. When enabled,
`review_code_diff` (`agent:execute`) deterministically scans added lines in a
caller-supplied unified diff (at most 1 MiB) against a closed rule catalog for
secrets, injection, XSS, weak crypto, unsafe deserialization, SSRF-prone dynamic
requests, dynamic file paths and risky configuration. It executes no code,
reads no repository and sends **no network request**; secret-rule excerpts are
omitted entirely, other excerpts are bounded and credential-redacted, and
results are regex-based review leads, not proof, findings or coverage. See
[code-review.md](code-review.md).

## Passive source scanning

Deterministic, local-only heuristic scanning of a configured source tree is
opt-in and off by default:

```yaml
sast:
  enabled: false             # true registers scan_source
  root: ""                   # existing non-root directory; relative paths resolve against this config file
  # max_findings: 200        # default 200, hard cap 500
```

With `sast.enabled: false` no tool exists. When enabled on a self-hosted
deployment, `scan_source` (`agent:execute`) scans regular files beneath
`sast.root` against a closed rule catalog across common languages, Dockerfile,
YAML, Terraform and configuration files, plus a conservative same-file
taint-lite pass from request sources to command/SQL/HTML/file/HTTP sinks. It
walks without following symlinks, refuses absolute/traversal/symlink requests
and excluded credential/vendor/build directories, executes no code and sends
**no network request**. Secret-rule excerpts are omitted; other excerpts and
taint-source snippets are bounded, control-stripped and credential-redacted.
Results are review leads, not findings or coverage. Hosted demo mode never
registers the tool. The local `kestrel sast` CLI command runs the same scanner
without a server or config. See [sast.md](sast.md).

## Propose-only auto-fix

Propose-only patching of a configured local source tree is opt-in and off by
default:

```yaml
autofix:
  enabled: false             # true registers propose_fix and enables /api/fix-proposals
  root: ""                   # existing non-symlink, non-root directory; relative paths resolve against this config file
  test_commands: []          # operator allowlist of shell lines run only in the disposable copy
  # command_timeout_seconds: 60   # default 60, hard cap 300
  # max_files: 5                  # default 5, hard cap 20
  # max_patch_bytes: 262144       # default 256 KiB, hard cap 1 MiB
```

With `autofix.enabled: false` no tool exists and the proposal API refuses with
`403`. When enabled on a self-hosted deployment, `propose_fix` (`agent:execute`)
parses a caller-supplied unified diff strictly and applies it only to a
disposable bounded copy of `autofix.root` (inside a tool sandbox when enabled,
otherwise a private temporary directory). Relative paths only; absolute paths,
traversal, backslashes, drive letters, symlinks, deletion, renames, binary and
combined diffs and excluded credential/vendor/build paths are rejected. Optional
allowlisted `test_commands` run in that copy through a shell with a scrubbed
environment, per-command timeout, process-group kill and bounded,
credential-redacted output; no command runs when the allowlist is empty and
verification is reported as `not_configured`. The configured source tree is
never mutated, and nothing is applied, committed, pushed or merged. Proposals
are persisted pending human review; `/api/fix-proposals` list/get and
approve/reject endpoints record decisions and audit entries only, guarded by
`fix_proposal:read` / `fix_proposal:write`. Hosted demo mode never registers the
tool and refuses the endpoints. See [autofix.md](autofix.md).

## Container tool sandbox

The per-run tool sandbox has two backends. The default `process` backend gives
each run an ephemeral working directory plus host Landlock read-only
confinement and optional uid/gid remap (configured under `security.sandbox`).
The optional `container` backend runs each command in a throwaway container
through a local Docker or Podman runtime. It is off unless `security.sandbox.mode`
is `auto` or `required`:

```yaml
security:
  sandbox:
    mode: required
    backend: container
    root: ""                    # parent for per-run ephemeral dirs; default <tmp>/kestrel-tool-sandbox
    writable_dirs: []           # extra host dirs bind-mounted read-write at the same path
    container:
      runtime: auto             # auto (docker then podman) | docker | podman
      image: kestrel-sandbox:latest
      memory_mb: 512            # 16..1048576
      cpus: 1                   # 0..256
      pids_limit: 256           # 1..65535
      user: "65534:65534"       # numeric uid or uid:gid inside the container
```

Every container is launched with `--pull=never`, `--network none`, a read-only
root filesystem (`--read-only`), `--cap-drop ALL`,
`--security-opt no-new-privileges:true`, the configured `--memory`, `--cpus`
and `--pids-limit` limits, a size-bounded writable tmpfs at `/tmp`, and the
run's ephemeral directory bind-mounted read-write at `/work`. The command runs
under an explicit `--entrypoint` override so an image entrypoint does not
interfere with the requested tool. An explicit working directory inside the
ephemeral sandbox is translated to `/work/...`; an explicit working directory
outside it is mounted read-only rather than hidden. Any configured
`writable_dirs` are also bind-mounted read-write at the same path; mount paths
containing `:`, `,` or control characters are rejected.

Only a small allowlisted environment is passed into the container (`PATH`,
`HOME=/tmp`, `TMPDIR`/`TMP`/`TEMP=/tmp`, and `LANG`, `LC_ALL`, `TZ`, `TERM` when
present). Host and caller environment variables are not forwarded, and the
runtime client process itself runs with a scrubbed environment containing only
what it needs to find its socket/socket directory (`PATH`, `HOME`,
`XDG_RUNTIME_DIR`, `DOCKER_HOST`, `CONTAINER_HOST`, and a sandbox `TMPDIR`).
On completion the runtime is asked to force-remove every container the run
created (`rm -f`, alongside `--rm`) and the ephemeral directory is deleted.

`required` mode fails start-up when the configured runtime executable is
unavailable, its daemon cannot answer, or the configured image is not present
locally (start-up probes the image with `image inspect` using the same scrubbed
runtime-client environment and a bounded timeout). It also refuses at the shell
choke point any command started outside a managed task's `ProcessScope`, so a
direct tool path cannot bypass the per-run sandbox. `auto` degrades to the
host-process sandbox and reports that honestly in the run's sandbox level; the
`Tool Sandbox` doctor check reports the actual posture and warns when the
runtime, daemon or local image is unavailable. The image must already exist
locally (pull is disabled) and must contain the tools the agent is expected to
execute. Container isolation is self-hosted only: the hosted demo does not
expose arbitrary local tool execution. The process-only `read_only`, `uid` and
`gid` fields are ignored by the container backend, which always uses a
read-only root. Container state is not a substitute for the separate process
guard: the runtime client is still contained by the per-task process guard,
while the container has no network, a read-only root, dropped capabilities and
resource limits. See `security.sandbox` in `config.example.yaml` and the
[security model](security-model.md).

## Hardened runtime profile

The individual sandbox, process-isolation and egress-scope controls can be
enabled separately. `security.hardened.enabled: true` (off by default) requires
all of them together and fails closed if any prerequisite is missing or cannot
be enforced on this host:

```yaml
security:
  hardened:
    enabled: true              # off by default; fail-closed bundle
  scope_file: scope.yaml       # relative to this config; -scope-file overrides
  process_isolation:
    mode: required
    cgroup_root: auto          # delegated cgroup v2 root; required
  sandbox:
    mode: required             # refuse start-up if confinement is unavailable
    backend: process           # or container (runtime + local image required)
    read_only: true            # process backend: Landlock filesystem confinement
    deny_network: true         # process backend: seccomp denies sockets/io_uring
    # container:
    #   runtime: auto
    #   image: kestrel-sandbox:latest
```

The process sandbox's `deny_network` applies whenever the sandbox is on,
independently of `read_only`: it installs a seccomp filter (Linux amd64/arm64)
that returns `EPERM` for TCP/UDP/raw/Unix sockets, `socketpair`,
bind/listen/accept/connect, send/receive, socket options and
`io_uring_setup`/`enter`/`register`; children inherit the filter, and tools
still work normally inside the ephemeral directory. The container backend
already enforces network denial with `--network none` and a read-only root.

The scope file must be readable, set `options.fail_closed: true` and
`options.block_cloud_metadata: true`, and declare at least one `in_scope`
CIDR, domain or URL. `-allow-imds` and `-scope-exempt` are refused when the
profile is enabled. The egress guard stops unconditionally exempting loopback
in hardened mode — `options.allow_localhost` and the scope rules decide
localhost/`127.0.0.1`/`::1`, while model-provider plumbing (and configured AI
channel base URLs, alert bots and the optional web-search provider host) stay
exempt so integrations work. `kestrel preflight` runs a blocking `Hardened
Profile` check and `kestrel doctor` reports the same prerequisites and the
actual host posture with remediation. See the
[security model](security-model.md#hardened-runtime-profile).

## Engagement testing windows

An engagement often permits testing only during agreed hours, and sometimes
reserves change-freeze or maintenance intervals when no traffic may be sent.
`security.testing_window` is an opt-in, default-off schedule enforced before
agent tools dispatch:

```yaml
security:
  testing_window:
    enabled: true
    authorized_windows:
      - start: "2026-01-15T09:00:00Z"
        end: "2026-01-15T17:00:00Z"
        label: "change-ticket-1234"
    blackout_windows:
      - start: "2026-01-15T12:00:00Z"
        end: "2026-01-15T13:00:00Z"
        label: "deploy freeze"
```

Timestamps must be full RFC 3339 instants with an explicit UTC offset (`Z` or
`±HH:MM`); timezone-naive timestamps, dates, missing seconds and other forms
are rejected, and accepted values are normalized to UTC. Start is inclusive and
end is exclusive. Blackout windows take precedence over authorized windows. The
whole block is validated even while disabled, and any malformed entry, a
non-increasing interval (`end` must be after `start`), an over-cap list or an
enabled schedule without any authorized window is a configuration error rather
than a partially loaded schedule. Optional labels are bounded and echoed in
diagnostics and refusal messages.

When enabled, the MCP server and external MCP manager refuse target-interacting
and command-executing tools outside authorized windows or inside a blackout
with a blocked tool result that names the next authorized opening instant when
one exists. Bookkeeping tools (recording findings, facts and status) and local
text-analysis tools that make no network request remain available.
Record-time automatic impact verification is skipped without sending a probe
when the schedule is closed. Evaluation fails closed if the clock ever yields
the zero time. `kestrel preflight` adds a blocking `Testing Window` check that
fails while the schedule is closed; `kestrel doctor` reports the current state
as OK/WARN and a malformed schedule as FAIL. The schedule gates agent tool
execution and record-time verification; it does not pause the server process,
timed model calls, or CLI commands the operator runs directly.

## Multi-identity access comparison

The multi-identity access comparison tool is opt-in and off by default:

```yaml
identity_testing:
  enabled: false             # true registers compare_identity_access
  # max_body_bytes: 65536    # per response, min 1024, hard cap 512 KiB
  # timeout_seconds: 10      # per identity request, hard cap 60
  # allow_private: false     # local lab only; cloud metadata remains blocked
  # profiles:
  #   admin:
  #     session_file: sessions/admin.json
  #   api-client:
  #     headers:
  #       Authorization: "Bearer ${KESTREL_API_TOKEN}"
```

With `identity_testing.enabled: false` no tool exists and no request is made.
When enabled, `compare_identity_access` requires a project-bound conversation,
uses the project's `scope_json` as a fail-closed allowlist, refuses cloud
metadata and (unless `allow_private` is set) loopback/private targets, accepts
only `GET` or `HEAD`, and returns bounded response metadata plus a descriptive
comparison. Profiles reference saved cookie sessions from `kestrel auth login`
and/or headers with `${VAR}` environment expansion; credential values are never
returned or logged. The result is a lead generator, not a vulnerability verdict.
See [identity-testing.md](identity-testing.md).

## Outbound traffic log and ingest

The outbound HTTP traffic recorder and its authenticated ingest API are off by
default:

```yaml
traffic:
  enabled: false             # true installs the recording RoundTripper
  ingest_enabled: false      # true exposes POST /api/traffic/ingest (audit:write)
  # max_body_bytes: 65536    # per-body capture bound, hard cap applies
  # max_exchanges: 5000      # oldest exchanges are dropped beyond this
  # include_hosts: []        # empty captures every non-excluded host
  # exclude_hosts: []        # empty uses the model-provider list
```

`traffic.enabled: false` leaves the process transport untouched. With
`traffic.ingest_enabled: true` and `traffic.enabled: true`, an authenticated
caller with `audit:write` can submit bounded batches of observed exchanges to
`POST /api/traffic/ingest`; each batch is validated atomically, redacted,
clipped to 256 KiB per body and stored with the caller's source label (default
`ingest`). The endpoint fails closed (`403`) when disabled or in hosted demo
mode, rejects malformed or oversized payloads (`400` / `413`), and writes an
audit row for accepted batches. Ingested records are caller-supplied data, not
independent observation. See [traffic-log.md](traffic-log.md).

## HITL interception policy, turbo and scope gate

The additive approval-policy layer over the existing HITL flow is opt-in and off
by default:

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
```

With `interception.enabled: false` every HITL approval behaves exactly as
before and no new tool is registered. When enabled, rules are consulted only
for a tool call that already requires approval: matching deny rules always win,
then the project scope gate (per-project opt-in, static fail-closed check of
extracted targets against `scope_json`), then the first matching allow rule,
then a configured per-task turbo exception (bounded TTL, never for the closed
dangerous-tool list), otherwise the existing human or Audit Agent flow
continues. Decisions are recorded with `decided_by` provenance
(`rule:<name>`, `scope_gate`, `turbo`) and use the existing HITL log and event
vocabulary. Malformed rules or TTL ranges fail configuration loading even while
disabled. Control endpoints `GET/PUT /api/hitl/turbo` and
`GET/PUT /api/projects/:id/scope-gate` fail closed (`403`) unless interception
is enabled, require the existing `hitl:read`/`write` or `project:read`/`write`
permissions plus resource access, record audited flips (`turbo_toggle`,
`scope_gate_toggle`) and are denied in hosted demo mode. See
[interception.md](interception.md).

## Local MITM interception proxy

Opt-in, local, loopback-only HTTP/HTTPS interception for clients that do not use
the platform's own transport. It is off by default, self-hosted only and
refused in the hosted demo:

```yaml
mitm:
  enabled: false             # true starts a loopback proxy (fails closed without a guard)
  listen_addr: 127.0.0.1:8888   # loopback only (127.0.0.0/8, ::1 or localhost)
  ca_dir: data/mitm-ca          # default beside this config file; key is 0600
  allowed_hosts: []             # exact domains, *.subdomains, IPs or CIDRs
  scope_file: ""                # optional toolguard scope.yaml; every host must satisfy both
  allow_private: false          # local lab only; cloud metadata remains blocked
  max_body_bytes: 65536         # per captured body, default 64 KiB, hard cap 1 MiB
  connect_timeout_seconds: 10   # hard cap 300
  idle_timeout_seconds: 120     # hard cap 3600
  ca_valid_days: 3650
  ca_rotate_before_days: 30
  max_connections: 128          # hard cap 4096
```

With `mitm.enabled: false` no listener, CA or tool is created and the default
tool count is unchanged. When enabled, startup fails closed without a non-empty
`allowed_hosts` or a valid `scope_file`, and a non-loopback `listen_addr` is
rejected. The guard validates DNS-resolved addresses, always blocks cloud
metadata, refuses private/loopback/link-local destinations unless
`allow_private: true`, and pins a validated address for the outbound dial.
HTTPS HTTP/1.1 and HTTP/2 are intercepted with per-host leaf certificates
issued from a local ECDSA P-256 root CA; WebSocket upgrades are tunnelled and
only the handshake is recorded. Captured exchanges are bounded, redacted and
stored in the traffic log with source `mitm` (readable at
`/api/traffic?source=mitm`); the CA private key is stored 0600 and never
exposed. `GET /api/mitm/status` and `GET /api/mitm/ca.crt` require `mitm:read`;
hosted demo startup refuses an enabled MITM proxy and its routes are denied. See
[mitm.md](mitm.md).

## Engagement task templates

The reusable engagement task-template catalog is opt-in for the agent and off
by default:

```yaml
task_templates:
  enabled: false               # true registers list_task_templates / get_task_template
  # dir: data/task_templates  # optional operator *.json directory, relative to this config
```

With `task_templates.enabled: false` the server reads no operator directory and
registers no task-template MCP tools, so the zero-config tool count is
unchanged. When enabled the shipped catalog (nine templates in nine closed
categories) is combined with the optional `dir` at start-up; an unreadable,
malformed, symlinked or conflicting directory fails start-up closed rather than
serving a partial catalog. The read-only tools require `workflow:read` and
return `id`, `title`, `category`, `summary`, `tags`, origin and resolved
`prerequisite` / `follow_up` / `related` relations. Templates are inert
guidance: they never widen scope, install tools or run anything themselves, and
scope/egress/approval/budget rules still apply. The `kestrel task-template`
CLI works offline against the embedded catalog plus any explicit
`-task-template-dir`, and exports/inspects deterministic checksummed archives.
See [task-templates.md](task-templates.md).

## Live browser and network capture

The operator-visible browser and its optional network capture are separate
opt-ins, both off by default:

```yaml
browser:
  enabled: false          # true launches/attaches a live browser session
  # network_capture: false # true records bounded request metadata (no headers/cookies/bodies)
  # network_capture_to_traffic: false # true allows explicit export of captured metadata to the traffic log
  # auth_capture_enabled: false # true injects security.auth_session_file cookies (one-shot or existing session; demo refused)
  # allow_private: false   # local lab only; cloud metadata stays blocked
  # max_sessions: 4
```

With `browser.enabled: false` no process is launched and every browser endpoint
reports unavailable. A session created with a non-empty `conversation_id` is
bound before launch to that conversation's project scope: the conversation must
exist and be bound to a project, and the project's `scope_json` must carry an
explicit fail-closed allowlist (missing, unbound, empty, malformed or targetless
scope refuses creation with HTTP `400`). Every session enables DevTools `Fetch`
request interception so explicit navigation, redirect targets and Fetch-visible
page-target HTTP(S) subresources are checked against the bound project scope,
the http/https/cloud-metadata/private-address rules and the process-wide egress
guard before being sent; a browser that cannot enable interception fails
closed, and refused requests fail with `BlockedByClient`. Sessions with an empty
`conversation_id` remain unbound but still enforce URL safety and the global
egress guard. Every session also installs a browser-level DevTools target guard
that pauses new page targets and closes them before load — all new page targets
on a locally launched browser, opener-attributed ones on a shared remote
endpoint — and fails session creation closed if the guard cannot be installed.
The check is a preflight of the URL and Go's current DNS answers,
not a DNS-pinned browser socket — Chromium resolves and opens its own
connections. CDP Fetch is also page-target scoped and does not reliably cover
WebSocket handshakes, worker/service-worker traffic, WebRTC/UDP, QUIC,
background traffic or targets on a shared `browser.remote_url` browser beyond
the attached session page, so it is not a network
sandbox; use host/container network policy when hard isolation is required. With `browser.network_capture: false` (the default even
when the browser is enabled) no DevTools Network command is sent and
`browser_network` / `GET /api/browser/:id/network` answer `enabled: false` with
an empty list. When enabled, capture retains at most 500 request-metadata
entries per session, redacts sensitive URL query values and never captures
headers, cookies, post data or bodies; evictions are counted in `dropped`.
`browser.network_capture_to_traffic` is a third opt-in (default `false`) that
exposes `POST /api/browser/:id/network/export` and the `browser_export_network`
MCP tool for explicit export of the captured metadata into the traffic log as
source `browser`; it is ineffective without `browser.network_capture`, requires
`browser:control` + `audit:write`, is denied in hosted demo mode, and still
stores metadata only (pending and non-`http(s)` entries are reported as
skipped). `browser.auth_capture_enabled` is a fourth opt-in (default `false`)
that lets `POST /api/browser/auth-capture`, `POST /api/browser/:id/auth` and
the `browser_capture_authenticated` MCP tool inject the cookie session from
`security.auth_session_file` into a throwaway one-shot capture or an existing
session; the saved path is never supplied by a request, cookies are scoped to
the saved login host (or a validated parent domain), expired cookies are
skipped, zero usable cookies fail closed, values are never returned or logged,
and hosted demo mode refuses the routes and registers no tool. One-shot
`export: true` additionally requires `browser.network_capture` +
`browser.network_capture_to_traffic` and `audit:write`. With all capture flags
off the default tool count is unchanged. `browser.*` is read at start-up. See
[live-browser.md](live-browser.md).

## Companies and cross-task asset hierarchy

Companies group existing projects for cross-task reporting. Company membership
never grants access to the projects or their resources, and the four company
MCP tools are always registered (the default tool count already includes them).
Inventory sync accepts an offline, caller-supplied JSON import by default and
is disabled by default. An optional `sync_connectors` block adds opt-in,
one-shot HTTP JSON GET connectors; both flags must be true for a connector
fetch:

```yaml
companies:
  inventory_sync_enabled: false   # true exposes POST /api/companies/:id/sync and `kestrel company sync`
  max_sync_bytes: 1048576         # raw payload cap, default 1 MiB, min 1 KiB, hard cap 4 MiB
  max_sync_assets: 1000           # asset records per payload, default 1000, hard cap 5000
  max_sync_projects: 100          # project attachments per payload, default 100, hard cap 500
  sync_connectors:                # default off; also requires inventory_sync_enabled: true
    enabled: false
    allow_private: false          # permit loopback/private CMDB or local lab destinations
    allow_insecure_http: false    # permit http:// (local lab only; https is the default)
    timeout_seconds: 15           # per-fetch timeout, hard cap 60
    max_response_bytes: 1048576   # response body cap, min 1024, hard cap 4 MiB
    connectors:                   # max 64 entries, IDs [a-z0-9][a-z0-9_-]{0,63}
      cmdb:
        url: https://cmdb.example.test/export
        token_env: KESTREL_CMDB_TOKEN   # optional; sent as Authorization: Bearer <value>
        ca_file: certs/cmdb-ca.pem      # optional PEM bundle, relative to the config file
```

With `companies.inventory_sync_enabled: false` the sync endpoint and CLI fail
closed (`403` / `config` error) without reading the payload or writing
anything. When enabled, sync validates the bounded payload, requires
`company:write` over the company plus independent `project:write` and
`asset:write` access for every affected project, attaches only projects the
caller can write, imports whitelisted asset fields through the normal
deduplicating asset importer, rolls back attachments made by a failed request,
and audits the source label, optional `connector_id`, SHA-256 digest and counts
without logging the payload or asset values. The offline endpoint makes no
network request. A connector is only reachable by configured ID (callers never
supply a URL); definitions are validated fail-closed at config load even while
disabled, and the connector set is built fail-closed at startup (token env
values and optional CA PEM files validated) only when both flags are true.
Fetches are bounded, redirect-free, proxy-free HTTPS-by-default GETs whose
resolved IPs are checked against metadata/link-local/private ranges (private
allowed only with `allow_private: true`), requiring a JSON content type and
bounded body; no bearer token, URL query string, upstream body or asset payload
is returned or audited. Connectors are manual one-shot pulls: no scheduler,
webhook, push/sync-back or vendor-specific CMDB integration ships. See
[companies.md](companies.md).

## Recommended Values

| Field | Conservative | Aggressive | Decide by |
| --- | --- | --- | --- |
| `agent.tool_timeout_minutes` | 10-30 | 60+ | long scanners |
| `shell_no_output_timeout_seconds` | 300-600 | 1200+ | quiet tools |
| `agent.quiescence_idle_seconds` | 0 (off) | slowest model turn x2 | silent/stalled runs |
| `pricing.max_run_usd` | 0 (off) | a few USD per engagement | cost blow-ups on a runaway run |
| `knowledge.indexing.batch_size` | 5-10 | 20+ | embedding API limits |
| `knowledge.indexing.rate_limit_delay_ms` | 300-800 | 0-100 | 429 frequency |
| `retrieval.top_k` | 3-5 | 8-12 | context budget |
| `similarity_threshold` | 0.35-0.45 | 0.5+ | recall vs precision |
| `audit.retention_days` | 15-30 | 90+ | compliance and disk |

## Runtime storage cleanup

```yaml
storage:
  auto_clean: false
  interval_minutes: 60
  orphan_grace_days: 1
  active_grace_hours: 24
  categories:
    workspace:
      enabled: true
      retention_days: 30
```

Reclaims disk space used by runtime artifacts. Configure it in `config.yaml` (or
`PUT /api/config` with a `storage` object) and use `POST /api/storage/cleanup`
for preview/execute (`dry_run=false` plus `confirm=true` for a real cleanup).
There is no Storage Cleanup console page.

- `auto_clean` is off by default: upgrading never deletes existing data behind an administrator's back. Manual preview and cleanup still work while it is off.
- `interval_minutes` is the background sweep interval (floor 5). `orphan_grace_days` is the minimum age before a directory whose conversation/project no longer exists is reclaimed. Sessions active within `active_grace_hours` are always skipped.
- A category `retention_days` of 0 disables age-based cleanup, but **orphaned directories are still reclaimed** — a directory whose session is gone has no retention value.
- Deletion is irreversible. The API requires `dry_run=false` together with `confirm=true` for a real cleanup; omitting `dry_run` is treated as a preview.

| Category | Default retention | Target directory |
| --- | --- | --- |
| `workspace` | 30 days | agent workspaces, `tmp/workspace` |
| `reduction` | 7 days | oversized tool-output spill, `tmp/reduction` |
| `conversation_artifacts` | 30 days | summaries and user-input ledger, `data/conversation_artifacts` |
| `plantask` | 30 days | multi-agent plan boards, `skills/.eino/plantask` |
| `c2_artifacts` | 30 days | C2 results/uploads/downstream/payloads, `tmp/c2` (cleaning a payload invalidates its download link) |
| `chat_uploads` | 90 days | conversation attachments, `chat_uploads` |
| `workflow_checkpoints` | 7 days | workflow run checkpoints, `data/workflow-checkpoints` |
| `diagnostic_logs` | 14 days | diagnostic logs, `log/diagnostic-*.log` |

## Change Template

Before changing config, write down:

```text
Purpose:
Sections:
Expected impact:
Rollback:
Validation endpoints:
```

After changing, validate the specific subsystem rather than trusting the save message.

## Source Anchors

- Config structs: `internal/config/config.go`
- Env expansion: `internal/config/envexpand.go`
- Config API and apply: `internal/handler/config.go`
- Route registration: `internal/app/app.go`
- C2 reconciliation: `internal/app/c2_lifecycle.go`

## Diagnostic logs

Alongside `log.output` (controlled by `log.level`), warnings and errors are saved as JSON Lines in `log/diagnostic-YYYY-MM-DD.log`, using the server’s local date. This independent warn-and-above output preserves existing context, caller information, and error stack traces; ordinary info/debug records are excluded and no extra request bodies or tool output are collected.

Configure `log.diagnostic_dir` (default `log`, relative to the working directory), `log.diagnostic_retention_days` (default 14, including today; nonpositive values use the default), or `log.diagnostic_disabled: true` to disable it. Restart after changing these settings. Files are created only when a diagnostic record is written; the first write each day removes expired files matching `diagnostic-YYYY-MM-DD.log`. Cleanup does not run while no diagnostic records are written. Write failures are reported to stderr without interrupting the primary log output.
