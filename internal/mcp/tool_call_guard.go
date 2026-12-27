package mcp

import (
	"fmt"
	"strings"
	"time"

	"kestrel/internal/testingwindow"
	"kestrel/internal/toolguard"
)

const toolGuardBlockedPrefix = "tool call blocked by security rule"
const commandScopeBlockedPrefix = "tool call blocked by engagement scope"
const testingWindowBlockedPrefix = "tool call blocked by testing window"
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

// bookkeepingToolNames are tools that record or read findings, facts and agent
// status without touching the network or executing commands. Target and egress
// guards must not block them based on prose in descriptions or annotations on
// the target field: recording a finding is not an attack.
var bookkeepingToolNames = map[string]struct{}{
	"record_vulnerability":  {},
	"list_vulnerabilities":  {},
	"get_vulnerability":     {},
	"bind_finding_evidence": {},
	"get_finding_evidence":  {},
	"dedupe_findings":       {},
	"confirm_finding":       {},
	"upsert_project_fact":   {},
	"get_project_fact":      {},
	"list_project_facts":    {},
	"search_project_facts":  {},
	"record_decision":       {},
	"record_agent_status":   {},
	"view_agent_graph":      {},
	"exit":                  {},
	"transfer_to_agent":     {},
}

func isBookkeepingTool(toolName string) bool {
	_, ok := bookkeepingToolNames[strings.ToLower(strings.TrimSpace(toolName))]
	return ok
}

// localOnlyToolNames are tools that analyze caller-supplied text, tokens or
// files locally without opening a network connection or spawning a command.
// Their string arguments (for example JavaScript source passed to
// analyze_javascript_capture) can contain host-looking text such as script.src
// or documentation URLs; scanning those as command targets produces false
// engagement-scope blocks. Network-capable tools remain guarded.
var localOnlyToolNames = map[string]struct{}{
	"analyze_javascript_capture": {},
	"analyze_jwt_capture":        {},
	"analyze_reflection_capture": {},
	"analyze_http_headers":       {},
	"analyze_wordpress_capture":  {},
	"analyze_image":              {},
}

func isLocalOnlyTool(toolName string) bool {
	_, ok := localOnlyToolNames[strings.ToLower(strings.TrimSpace(toolName))]
	return ok
}

// toolGuardBlockedResult uses the standard MCP error result so the refusal is
// visible both to the model and in persisted execution monitoring records.
func toolGuardBlockedResult(guard *toolguard.Manager, toolName string, args map[string]interface{}) *ToolResult {
	if guard == nil || isBookkeepingTool(toolName) {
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

// testingWindowBlockedResult enforces the opt-in engagement testing schedule.
// Bookkeeping and local text-analysis tools stay available outside the window;
// target-interacting and command-executing tools are refused with the next
// authorized instant when known. A nil or disabled guard is inert.
func testingWindowBlockedResult(guard *testingwindow.Guard, toolName string) *ToolResult {
	if guard == nil || !guard.Enabled() || isBookkeepingTool(toolName) || isLocalOnlyTool(toolName) {
		return nil
	}
	d := guard.Check()
	if d.Allowed {
		return nil
	}
	message := testingWindowBlockedPrefix + ": " + strings.TrimSpace(d.Reason)
	if !d.NextOpen.IsZero() {
		message += fmt.Sprintf("\nNext authorized window opens at %s", d.NextOpen.Format(time.RFC3339))
	}
	message += fmt.Sprintf("\nTool: %s", toolName)
	return &ToolResult{Content: []Content{{Type: "text", Text: message}}, IsError: true, Blocked: true}
}

// commandScopeBlockedResult enforces engagement scope on targets embedded in a
// tool's command arguments. The host-native egress guard cannot see a target
// that a spawned subprocess dials, so this catches it before the tool runs.
func commandScopeBlockedResult(toolName string, args map[string]interface{}) *ToolResult {
	if isBookkeepingTool(toolName) || isLocalOnlyTool(toolName) {
		return nil
	}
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
