package mcp

import (
	"strings"

	"kestrel/internal/loopguard"
)

// loopGuardCheck answers a repeated read-only call locally. The guard is
// optional: when no tracker is installed the check costs one nil comparison and
// changes nothing.
func loopGuardCheck(entry *executionEntry) (*ToolResult, bool) {
	tracker := loopguard.Global()
	if tracker == nil || entry == nil || entry.exec == nil {
		return nil, false
	}
	block, repeats := tracker.Before(entry.exec.ConversationID, entry.exec.ToolName, entry.exec.Arguments)
	if !block {
		return nil, false
	}
	return &ToolResult{
		Content: []Content{{Type: "text", Text: loopguard.MessageFor(entry.exec.ToolName, repeats)}},
	}, true
}

// loopGuardRecord stores the answer a call produced so the next identical call
// can be recognized. Errors are recorded too: the same failing call with the
// same error is the same loop.
func loopGuardRecord(entry *executionEntry, result *ToolResult, err error) {
	tracker := loopguard.Global()
	if tracker == nil || entry == nil || entry.exec == nil {
		return
	}
	var text string
	switch {
	case err != nil:
		text = "error: " + err.Error()
	case result != nil:
		var sb strings.Builder
		for _, content := range result.Content {
			sb.WriteString(content.Text)
			sb.WriteByte('\n')
		}
		if result.IsError {
			sb.WriteString("[isError]")
		}
		text = sb.String()
	default:
		return
	}
	tracker.After(entry.exec.ConversationID, entry.exec.ToolName, entry.exec.Arguments, text)
}
