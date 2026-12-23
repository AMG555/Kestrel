# Agent and Role Guide


Agent behavior is shaped by roles, Markdown sub-agents, Skills, tool visibility, and HITL policy.

## Responsibility Boundaries

| Resource | Purpose | Not for |
| --- | --- | --- |
| Role | identity, tone, tool boundary, authorization rules | large reference material |
| Agent Markdown | multi-agent specialization, handoff format, local strategy | one-off facts |
| Skill | reusable procedures, checklists, templates, references | permission control |

Authorization boundaries belong in roles and HITL first, not only in Skills.

## Modes

| Mode | Good for | Poor fit |
| --- | --- | --- |
| `eino_single` | short tasks, interactive analysis | large multi-stage work |
| `deep` | dynamic task decomposition | strict sequential workflows |
| `plan_execute` | plan, execute, replan loops | frequent user interruption |
| `supervisor` | expert routing | vague or too many sub-agents |

Start with `eino_single`; use `plan_execute` for structured projects; use `deep` or `supervisor` when specialist agents matter.

## Markdown Sub-Agent

Example:

```yaml
---
name: Vulnerability Triage
id: vulnerability-triage
description: Validate, classify, and summarize vulnerability evidence
tools:
  - nmap
  - nuclei
bind_role: comprehensive-vulnerability-scan
max_iterations: 200
model: gpt-4o-mini      # optional: run this specialist on a cheaper model
effort: low             # optional: low | medium | high | max | xhigh
channel: backup         # optional: ai.channels ID; overrides worker model rotation for this agent
---
```

The body should define scope, tool order, output format, and prohibited actions.

`model`, `effort` and `channel` are **optional per-sub-agent overrides** (roadmap
item 2.16 and per-worker model channels). When omitted, the sub-agent uses the
global `openai.model` and `openai.reasoning.effort` (and, when worker rotation is
enabled, the channel assigned to it by rotation), exactly as before — the fields
are purely additive. Use them to run a routine specialist on a cheaper model,
lower reasoning effort or a specific configured AI channel without editing its
instruction, while the primary agent and other sub-agents keep the default. All
keys work the same in the YAML `sub_agents` list and in a Markdown sub-agent's
front matter. Explicit `channel` takes precedence over
`multi_agent.worker_model_rotation_channels` and does not advance the rotation
cursor; `model`/`effort` still apply on top of the selected channel. Unknown
channel IDs fail the run closed at start. Only the primary model selection is
overridden; global retry/failover policy still applies, and `strict_llm` keeps
cross-model failover disabled rather than silently switching channels.

### Worker Model Rotation

For `deep` and `supervisor` orchestration, `multi_agent.worker_model_rotation_channels`
can assign configured `ai.channels` IDs round-robin to delegated workers in
effective worker order. It is empty (off) by default. Workers with an explicit
`channel` keep it and are skipped by the cursor. Every entry in the rotation
list is validated at run start even if no worker would currently reach it; an
unknown ID fails the run before any model or tool is built. `plan_execute` runs
a planner/replanner/executor pipeline without a delegated worker pool, so it
stays on the primary model and does not rotate. See
[configuration.md](configuration.md#per-worker-model-channels-and-rotation),
`/api/multi-agent/markdown-agents` and `kestrel doctor` for config checks and diagnostics.

## Tool Visibility

With `tool_search`, the model initially sees only a subset of tools:

- visible in UI does not mean visible in current model context;
- `tool_search_always_visible_tools` are easier to call;
- clear tool descriptions improve search hits;
- sub-agent tool constraints still matter.

When a tool is not used, check role tools, sub-agent tools, tool_search config, and description.

## Output Format

Sub-agents should return structured results:

```markdown
## Conclusion
## Evidence
- Tool:
- Key output:
- Confidence:
## Risks
## Suggested next step
```

This helps the orchestrator continue and supports reporting.

## Source Anchors

- Markdown Agent parser: `internal/agents/markdown.go`
- Multi-agent preparation: `internal/handler/multi_agent_prepare.go`
- Orchestration: `internal/multiagent/eino_orchestration.go`
- Tool search middleware: `internal/multiagent/eino_middleware.go`
