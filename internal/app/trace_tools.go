package app

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"kestrel/internal/database"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"

	"go.uber.org/zap"
)

// registerTraceTools exposes recorded tool traces to the agent. A long run
// compacts its context, and a previous turn's output (an error page, a header,
// a hidden parameter, a token) may no longer be visible in the transcript even
// though the platform still has the execution record. These tools let the agent
// search and read those records instead of re-sending the request — or
// guessing what it saw.
//
// A trace is scoped to the current conversation by default; project_wide
// reaches the conversations of the same project so a worker can reuse what a
// sibling already observed. It never crosses a project boundary.
func registerTraceTools(mcpServer *mcp.Server, db *database.DB, logger *zap.Logger) {
	if mcpServer == nil || db == nil {
		return
	}

	mcpServer.RegisterTool(mcp.Tool{
		Name:             builtin.ToolSearchToolTraces,
		ShortDescription: "Search recorded tool output from earlier in this run",
		Description: "Search the tool executions recorded for this conversation (or, with project_wide=true, the whole project) " +
			"and return matching snippets from the outputs plus a bounded arguments preview. Use it when a response you saw earlier " +
			"is no longer in context, to find a header, status line, path, parameter or token from a previous tool call, or to check " +
			"whether a sibling agent already tested something. Returns execution ids you can pass to get_tool_execution for the full record. " +
			"Read-only; it never re-sends a request.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"query":         map[string]interface{}{"type": "string", "description": "Case-insensitive text to find in tool arguments, output, error or tool name. Omit to list recent traces (filtered by tool_name/status)."},
				"tool_name":     map[string]interface{}{"type": "string", "description": "Only traces of this tool (for example execute, http_request, browser_snapshot)."},
				"status":        map[string]interface{}{"type": "string", "description": "Only traces with this status (completed, failed, blocked, ...)."},
				"project_wide":  map[string]interface{}{"type": "boolean", "description": "Search every conversation in the current project, not only this conversation. Default false."},
				"limit":         map[string]interface{}{"type": "integer", "description": "Maximum traces to return (default 15, max 40)."},
				"snippet_chars": map[string]interface{}{"type": "integer", "description": "Characters of context around each match (default 180, max 600)."},
			},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		convID := conversationIDFromToolCtx(ctx)
		if convID == "" {
			return textResult("error: no active conversation; tool traces are scoped to a run", true), nil
		}

		limit := intArg(args, "limit", 15)
		if limit <= 0 {
			limit = 15
		}
		if limit > 40 {
			limit = 40
		}
		snippetChars := intArg(args, "snippet_chars", 180)
		if snippetChars <= 0 {
			snippetChars = 180
		}
		if snippetChars > 600 {
			snippetChars = 600
		}

		var (
			executions []*mcp.ToolExecution
			err        error
			scope      = "conversation"
		)
		if boolArg(args, "project_wide") {
			projectID, perr := db.GetConversationProjectID(convID)
			if perr != nil {
				return textResult("error: "+perr.Error(), true), nil
			}
			if strings.TrimSpace(projectID) == "" {
				return textResult("error: project_wide requires this conversation to be bound to a project", true), nil
			}
			scope = "project"
			executions, err = db.GetToolExecutionsForProject(projectID, 800)
		} else {
			executions, err = db.LoadRecentToolExecutionsForConversation(convID, 800)
		}
		if err != nil {
			if logger != nil {
				logger.Warn("search tool traces failed", zap.Error(err))
			}
			return textResult("error: "+err.Error(), true), nil
		}

		query := strings.ToLower(strings.TrimSpace(strArg(args, "query")))
		toolFilter := strings.ToLower(strings.TrimSpace(strArg(args, "tool_name")))
		statusFilter := strings.ToLower(strings.TrimSpace(strArg(args, "status")))

		type traceHit struct {
			ID             string   `json:"id"`
			ToolName       string   `json:"tool_name"`
			ConversationID string   `json:"conversation_id,omitempty"`
			Status         string   `json:"status"`
			StartTime      string   `json:"start_time"`
			Arguments      string   `json:"arguments,omitempty"`
			Snippets       []string `json:"snippets,omitempty"`
			MatchedIn      string   `json:"matched_in,omitempty"`
			OutputBytes    int      `json:"output_bytes,omitempty"`
		}

		hits := make([]traceHit, 0, limit)
		for _, exec := range executions {
			if exec == nil {
				continue
			}
			if toolFilter != "" && strings.ToLower(exec.ToolName) != toolFilter {
				continue
			}
			if statusFilter != "" && strings.ToLower(exec.Status) != statusFilter {
				continue
			}

			var resultText strings.Builder
			if exec.Result != nil {
				for _, c := range exec.Result.Content {
					resultText.WriteString(c.Text)
					resultText.WriteString("\n")
				}
			}
			output := resultText.String()
			if exec.Error != "" {
				output += exec.Error + "\n"
			}
			if exec.PartialOutput != "" && string(exec.PartialOutput) != strings.TrimSpace(output) {
				output += exec.PartialOutput + "\n"
			}
			argsJSON := ""
			if len(exec.Arguments) > 0 {
				if raw, merr := json.Marshal(exec.Arguments); merr == nil {
					argsJSON = string(raw)
				}
			}
			haystack := strings.ToLower(exec.ToolName + "\n" + argsJSON + "\n" + output)
			if query != "" && !strings.Contains(haystack, query) {
				continue
			}

			hit := traceHit{
				ID:             exec.ID,
				ToolName:       exec.ToolName,
				ConversationID: exec.ConversationID,
				Status:         exec.Status,
				StartTime:      exec.StartTime.UTC().Format("2006-01-02T15:04:05Z"),
				Arguments:      truncateChars(argsJSON, 420),
				OutputBytes:    len(output),
			}
			if query != "" {
				lowerOutput := strings.ToLower(output)
				hit.Snippets, hit.MatchedIn = traceSnippets(output, lowerOutput, query, snippetChars, 3)
				if len(hit.Snippets) == 0 {
					lowerArgs := strings.ToLower(argsJSON)
					if idx := strings.Index(lowerArgs, query); idx >= 0 {
						hit.Snippets = []string{snippetWindow(argsJSON, idx, len(query), snippetChars)}
						hit.MatchedIn = "arguments"
					}
				}
			} else if strings.TrimSpace(output) != "" {
				hit.Snippets = []string{truncateChars(strings.TrimSpace(output), 360)}
			}
			hits = append(hits, hit)
			if len(hits) >= limit {
				break
			}
		}

		if len(hits) == 0 {
			if query != "" {
				return textResult(fmt.Sprintf("No recorded tool trace matched %q (scope: %s).", strArg(args, "query"), scope), false), nil
			}
			return textResult("No recorded tool traces matched the filters.", false), nil
		}
		payload := map[string]interface{}{
			"scope":  scope,
			"count":  len(hits),
			"traces": hits,
			"tip":    "Pass an id to get_tool_execution for the complete output; quote only lines that appear in tool output when recording a finding.",
		}
		out, merr := json.MarshalIndent(payload, "", "  ")
		if merr != nil {
			return textResult("error: "+merr.Error(), true), nil
		}
		return textResult(string(out), false), nil
	})
}

// traceSnippets finds up to max occurrences of needle in text (with the
// already-lowercased counterpart for a case-insensitive search) and returns
// bounded context windows around each. Windows that would overlap are merged so
// one repeated token does not fill the whole result with copies.
func traceSnippets(text, lower, needle string, window, max int) ([]string, string) {
	if needle == "" || text == "" {
		return nil, ""
	}
	var out []string
	lastEnd := -1
	offset := 0
	for len(out) < max && offset < len(lower) {
		idx := strings.Index(lower[offset:], needle)
		if idx < 0 {
			break
		}
		start := offset + idx
		if start < lastEnd {
			offset = start + len(needle)
			continue
		}
		s := snippetWindow(text, start, len(needle), window)
		out = append(out, s)
		lastEnd = start + len(needle) + window
		offset = start + len(needle)
	}
	return out, "output"
}

func snippetWindow(text string, idx, needleLen, window int) string {
	start := idx - window
	if start < 0 {
		start = 0
	}
	end := idx + needleLen + window
	if end > len(text) {
		end = len(text)
	}
	// Do not cut a UTF-8 rune in half at either edge.
	for start > 0 && start < len(text) && (text[start]&0xc0) == 0x80 {
		start--
	}
	for end < len(text) && (text[end]&0xc0) == 0x80 {
		end++
	}
	snippet := strings.TrimSpace(text[start:end])
	if start > 0 {
		snippet = "…" + snippet
	}
	if end < len(text) {
		snippet += "…"
	}
	return snippet
}

func truncateChars(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	// Keep it simple and byte-safe for JSON: cut at a rune boundary.
	cut := max
	for cut > 0 && (s[cut]&0xc0) == 0x80 {
		cut--
	}
	return s[:cut] + "…"
}
