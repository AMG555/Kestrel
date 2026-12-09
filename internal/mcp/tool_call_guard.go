package mcp

import (
	"fmt"
	"strings"

	"kestrel/internal/toolguard"
)

const toolGuardBlockedPrefix = "tool call blocked by security rule"
const commandScopeBlockedPrefix = "tool call blocked by engagement scope"
const toolGuardBlockedMetaKey = "kestrel.ai/blocked"

// toolGuardBlockError carries structured policy results through pre-run hooks.
type toolGuardBlockError struct{ result *ToolResult }

func (e *toolGuardBlockError) Error() string { return ToolResultPlainText(e.result) }

func toolResultProtocolMeta(result *ToolResult) map[string]interface{} {
	if result != nil && result.Blocked {
		return map[string]interface{}{toolGuardBlockedMetaKey: true}
	}
	return nil
}

// toolGuardBlockedResult uses the standard MCP error result so the refusal is
// visible both to the model and in persisted execution monitoring records.
func toolGuardBlockedResult(guard *toolguard.Manager, toolName string, args map[string]interface{}) *ToolResult {
	if guard == nil {
		return nil
	}
	match := guard.Check(toolName, args)
	if match == nil {
		return nil
	}
	message := toolGuardBlockedPrefix
	if custom := strings.TrimSpace(match.Message); custom != "" {
		message += ": " + custom
	}
	message += fmt.Sprintf("\nRule: %s (%s)\nMatched: %q", match.RuleName, match.RuleID, match.MatchedText)
	return &ToolResult{Content: []Content{{Type: "text", Text: message}}, IsError: true, Blocked: true}
}

// commandScopeArgKeys are argument names whose values may carry a target host or
// a command line. Command-scope extraction runs only on these to avoid treating
// unrelated free text (descriptions, notes) as an embedded target.
var commandScopeArgKeys = []string{
	"command", "cmd", "target", "url", "uri", "host", "hostname", "address",
	"endpoint", "args", "arguments", "argv", "shell", "script", "domain", "ip",
}

func isCommandScopeArgKey(key string) bool {
	key = strings.ToLower(strings.TrimSpace(key))
	for _, k := range commandScopeArgKeys {
		if key == k || strings.HasSuffix(key, "_"+k) || strings.HasPrefix(key, k+"_") {
			return true
		}
	}
	return false
}

// commandScopeCandidates collects the argument values worth scanning for
// embedded network targets.
func commandScopeCandidates(args map[string]interface{}) []string {
	var out []string
	for k, v := range args {
		if !isCommandScopeArgKey(k) {
			continue
		}
		switch val := v.(type) {
		case string:
			out = append(out, val)
		case []string:
			out = append(out, val...)
		case []interface{}:
			for _, item := range val {
				if s, ok := item.(string); ok {
					out = append(out, s)
				}
			}
		}
	}
	return out
}

// commandScopeBlockedResult enforces engagement scope on targets embedded in a
// tool's command arguments. The host-native egress guard cannot see a target
// that a spawned subprocess dials, so this catches it before the tool runs.
func commandScopeBlockedResult(toolName string, args map[string]interface{}) *ToolResult {
	guard := toolguard.GetGlobalEgressGuard()
	if guard == nil {
		return nil
	}
	for _, candidate := range commandScopeCandidates(args) {
		if violation := guard.CheckCommand(candidate); violation != nil {
			message := fmt.Sprintf("%s: %s\nTool: %s\nHost: %s", commandScopeBlockedPrefix, violation.Reason, toolName, violation.Host)
			return &ToolResult{Content: []Content{{Type: "text", Text: message}}, IsError: true, Blocked: true}
		}
	}
	return nil
}
