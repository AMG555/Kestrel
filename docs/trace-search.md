# Tool trace search (`search_tool_traces`)

Long runs compact their context. A response the agent saw twenty turns ago — a
header, a status line, a hidden parameter, a token, a path in an error page —
may no longer be in the transcript even though the platform still stores the
execution record. `search_tool_traces` lets the agent find that observation
again by searching the recorded tool executions, instead of re-sending the
request or guessing what it saw.

It is a read-only built-in tool, available in every run.

## Inputs

| Argument | Meaning |
| --- | --- |
| `query` | Case-insensitive text matched against tool name, arguments, output and error. Omit to list recent traces (filtered by the other fields). |
| `tool_name` | Only traces of this tool (e.g. `execute`, `http_request`, `browser_snapshot`). |
| `status` | Only traces with this status (`completed`, `failed`, `blocked`, …). |
| `project_wide` | Search every conversation in the current project, not only this conversation. Default `false`. |
| `limit` | Maximum traces returned (default 15, max 40). |
| `snippet_chars` | Context characters around each match (default 180, max 600). |

## Output

Indented JSON with the scope searched, the number of hits, and for each hit its
execution id, tool name, conversation, status, start time, a bounded arguments
preview and up to three snippets around the match (or a short output preview
when `query` is empty). An id can be passed to `get_tool_execution` for the full
record.

A trace stays inside the current conversation by default. `project_wide=true`
reaches sibling conversations of the same project so a worker can reuse what
another already observed; it requires project read permission and can never
cross a project boundary. The tool's auth policy requires `agent:execute` and
access to the current conversation.

## Why it matters

- **Less duplicate traffic.** A worker that needs a header again can search for
  it instead of re-fetching the endpoint.
- **No invented evidence.** Findings are checked against tool output; the tool
  gives the agent a way to retrieve the exact line it saw rather than
  paraphrasing it.
- **Coordination.** In multi-agent runs, a sibling's observation (an admin
  path, an error string) is searchable without copying whole transcripts.

## Tests

- `internal/app/trace_tools_test.go` — finds earlier output, honours tool/status
  filters, keeps conversation/project boundaries (sibling only under
  `project_wide`), safe UTF-8 snippet windows.
