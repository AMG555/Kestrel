# Repeat-call guard

An agent that has run out of ideas does not stop. It asks the same question
again: the same URL, the same arguments, the same answer. Nothing new arrives,
but every repeat costs a round, a tool execution and a slice of the run's
budget. In a bounded run — a shared demo, a CI gate, a spend-capped engagement —
the loop is what ends the assessment before the work does.

`internal/loopguard` detects exactly that loop and answers it locally.

## What it detects

A call is a repeat when all three parts are identical to an earlier call in the
same run:

1. the tool name,
2. the arguments, compared as canonical JSON (key order and whitespace cannot
   hide a repeat; a nested map is sorted the same way at every level),
3. the response, compared by SHA-256 of the tool's returned text.

After **three** consecutive identical answers, the fourth identical call is not
executed. The agent receives:

> This call was not executed: you have already called `http_request` with these
> exact arguments 3 times and received the same response each time. Repeating it
> will not produce new information. Change approach: try a different parameter,
> a different endpoint, or a different tool, or record what you have and move on.

A changed response resets the streak. A changed argument is a different call.

## What it deliberately ignores

Only **read-shaped** calls are tracked:

- tools whose names carry a read prefix (`get_`, `list_`, `search_`, `query_`,
  `read_`, `check_`, `browser_`, `scan_`, …) or appear in a small exact-name
  list (`replay_traffic`, `web_search`, …);
- HTTP-shaped tools whose `method` is `GET`, `HEAD`, `OPTIONS` or `TRACE`.

A write is never blocked, even when it returns an identical body. Two resources
that print the same confirmation are still two resources, and a state change is
never "already answered". `record_vulnerability`, `delete_asset`, `POST` and
friends pass straight through.

The guard does not judge whether the agent's plan is good; it only refuses to
pay twice for the same bytes.

## Where it runs

The check sits in the tool execution service (`internal/mcp`), the single seam
every tool call passes through, so it covers built-in tools, browser tools and
MCP tools alike and it sees the persisted result, not a model's summary of it.

The refusal is recorded as a normal completed execution with its own result, so
the console timeline shows what happened and why — it is an answer, not an
error.

## How it is configured

| Context | Setting | Default |
| --- | --- | --- |
| demo mode (`kestrel demo`) | `KESTREL_DEMO_LOOP_GUARD` | `3` |
| self-hosted server | not installed | off |

The guard is **off for a self-hosted run**: it changes how an agent is answered,
so it is demo posture rather than a silent default. The tracker is installed
with `loopguard.SetGlobal(loopguard.New(n))`; `n < 2` disables it.

## Tests

- `internal/loopguard/loopguard_test.go` — threshold, streak reset, write
  exclusion, scope isolation, canonical signatures, read classification.
- `internal/mcp/loopguard_execution_test.go` — through the real execution
  service: the fourth identical read does not invoke the tool, the refusal is a
  completed result, and a repeated write still executes.
