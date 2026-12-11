package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"kestrel/internal/config"
)

// Generic external MCP dispatch tool names. Instead of registering every
// federated tool as its own model tool (which makes the first request large when
// many servers are configured), Kestrel can expose a fixed, small set of
// dispatch tools that list, search, describe and call the federated tools on
// demand.
const (
	ExternalDispatchListTools     = "mcp_list_tools"
	ExternalDispatchSearchTools   = "mcp_search_tools"
	ExternalDispatchDescribeTool  = "mcp_describe_tool"
	ExternalDispatchCallTool      = "mcp_call_tool"
	maxExternalDispatchListLimit  = 100
	defaultExternalDispatchLimit  = 20
	externalDispatchNoTools       = "No external MCP tools are enabled."
	externalDispatchMissingFormat = "External tool %q is not available or not enabled. Use mcp_list_tools to see the enabled tools."
)

// ExternalDispatchToolNames returns the generic dispatch tool names in a stable
// order.
func ExternalDispatchToolNames() []string {
	return []string{
		ExternalDispatchListTools,
		ExternalDispatchSearchTools,
		ExternalDispatchDescribeTool,
		ExternalDispatchCallTool,
	}
}

// IsExternalDispatchTool reports whether a model tool name is a generic external
// dispatch tool.
func IsExternalDispatchTool(name string) bool {
	switch name {
	case ExternalDispatchListTools, ExternalDispatchSearchTools, ExternalDispatchDescribeTool, ExternalDispatchCallTool:
		return true
	default:
		return false
	}
}

// ExternalDispatchToolDefs returns the model-facing definitions of the generic
// dispatch tools.
func ExternalDispatchToolDefs() []Tool {
	serverProp := map[string]interface{}{
		"type":        "string",
		"description": "Only list tools from this external MCP server (the part before \"::\"). Omit to list all servers.",
	}
	queryProp := map[string]interface{}{
		"type":        "string",
		"description": "Case-insensitive substring matched against the tool name and description.",
	}
	limitProp := map[string]interface{}{
		"type":        "integer",
		"description": fmt.Sprintf("Maximum number of matches to return (default %d, max %d).", defaultExternalDispatchLimit, maxExternalDispatchListLimit),
	}
	toolProp := map[string]interface{}{
		"type":        "string",
		"description": "The external tool key \"server::tool\" as shown by mcp_list_tools.",
	}
	argsProp := map[string]interface{}{
		"type":                 "object",
		"description":          "Arguments object for the external tool, matching its input schema (see mcp_describe_tool).",
		"additionalProperties": true,
	}
	return []Tool{
		{
			Name:             ExternalDispatchListTools,
			Description:      "List the enabled external MCP (federated) tools with a short description. Use this to discover which external tools are available before calling them.",
			ShortDescription: "List enabled external MCP tools",
			InputSchema: map[string]interface{}{
				"type":       "object",
				"properties": map[string]interface{}{"server": serverProp},
			},
		},
		{
			Name:             ExternalDispatchSearchTools,
			Description:      "Search the enabled external MCP tools by keyword. Matches the tool name and description case-insensitively.",
			ShortDescription: "Search enabled external MCP tools",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"query": queryProp,
					"limit": limitProp,
				},
				"required": []string{"query"},
			},
		},
		{
			Name:             ExternalDispatchDescribeTool,
			Description:      "Show the full description and input schema of one enabled external MCP tool. Use it to learn the arguments before calling mcp_call_tool.",
			ShortDescription: "Describe an external MCP tool's input schema",
			InputSchema: map[string]interface{}{
				"type":       "object",
				"properties": map[string]interface{}{"tool": toolProp},
				"required":   []string{"tool"},
			},
		},
		{
			Name:             ExternalDispatchCallTool,
			Description:      "Call an enabled external MCP tool by its \"server::tool\" key. Pass the tool arguments as a JSON object in \"arguments\".",
			ShortDescription: "Call an enabled external MCP tool",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"tool":      toolProp,
					"arguments": argsProp,
				},
				"required": []string{"tool"},
			},
		},
	}
}

// ExternalToolInfo is a compact, model-facing view of one federated (external)
// MCP tool. Key is the canonical "server::tool" identifier used by the config
// and by CallTool; Server and Name are its two halves.
type ExternalToolInfo struct {
	Key         string `json:"tool"`
	Server      string `json:"server"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

// ExternalDispatchResult is the outcome of one generic dispatch tool call.
type ExternalDispatchResult struct {
	Text        string
	ExecutionID string
	IsError     bool
}

// ParseExternalToolKey splits a federated tool key "server::tool" into its parts.
func ParseExternalToolKey(key string) (server, name string, ok bool) {
	key = strings.TrimSpace(key)
	idx := strings.Index(key, "::")
	if idx <= 0 || idx+2 >= len(key) {
		return "", "", false
	}
	server = strings.TrimSpace(key[:idx])
	name = strings.TrimSpace(key[idx+2:])
	if server == "" || name == "" {
		return "", "", false
	}
	return server, name, true
}

// ExternalToolEnabled reports whether config enables a federated tool. It is the
// single source of truth for the per-server and per-tool enable rules: per-tool
// registration and generic dispatch both consult it, so a tool hidden one way
// can never be reached the other.
func ExternalToolEnabled(cfgs map[string]config.ExternalMCPServerConfig, key string) bool {
	server, name, ok := ParseExternalToolKey(key)
	if !ok {
		return false
	}
	cfg, exists := cfgs[server]
	if !exists || !cfg.ExternalMCPEnable {
		return false
	}
	if cfg.ToolEnabled == nil {
		return true
	}
	if enabled, ok := cfg.ToolEnabled[name]; ok {
		return enabled
	}
	return true
}

// FilterEnabledExternalTools keeps only the tools whose server and tool enable
// rules allow them, preserving order.
func FilterEnabledExternalTools(tools []Tool, cfgs map[string]config.ExternalMCPServerConfig) []Tool {
	out := make([]Tool, 0, len(tools))
	for _, t := range tools {
		if ExternalToolEnabled(cfgs, t.Name) {
			out = append(out, t)
		}
	}
	return out
}

// ListEnabledExternalTools returns every enabled federated tool as a compact
// info record, sorted by key. It is the read model behind the generic
// mcp_list_tools / mcp_search_tools tools.
func (m *ExternalMCPManager) ListEnabledExternalTools(ctx context.Context) ([]ExternalToolInfo, error) {
	if m == nil {
		return nil, fmt.Errorf("external MCP manager is not configured")
	}
	tools, err := m.GetAllTools(ctx)
	if err != nil {
		return nil, err
	}
	enabled := FilterEnabledExternalTools(tools, m.GetConfigs())
	infos := make([]ExternalToolInfo, 0, len(enabled))
	for _, t := range enabled {
		server, name, ok := ParseExternalToolKey(t.Name)
		if !ok {
			continue
		}
		desc := strings.TrimSpace(t.ShortDescription)
		if desc == "" {
			desc = strings.TrimSpace(t.Description)
		}
		infos = append(infos, ExternalToolInfo{Key: t.Name, Server: server, Name: name, Description: desc})
	}
	sort.Slice(infos, func(i, j int) bool { return infos[i].Key < infos[j].Key })
	return infos, nil
}

// FindEnabledExternalTool returns the full definition (description and input
// schema) of one enabled federated tool. The boolean is false when the tool does
// not exist or is disabled.
func (m *ExternalMCPManager) FindEnabledExternalTool(ctx context.Context, key string) (Tool, bool, error) {
	if m == nil {
		return Tool{}, false, fmt.Errorf("external MCP manager is not configured")
	}
	want := strings.TrimSpace(key)
	if !ExternalToolEnabled(m.GetConfigs(), want) {
		return Tool{}, false, nil
	}
	tools, err := m.GetAllTools(ctx)
	if err != nil {
		return Tool{}, false, err
	}
	for _, t := range tools {
		if t.Name == want {
			return t, true, nil
		}
	}
	return Tool{}, false, nil
}

// CallEnabledExternalTool dispatches one enabled federated tool. A disabled or
// unknown tool is refused before any remote call, so generic dispatch can never
// become a way around the operator's per-tool enable switches.
func (m *ExternalMCPManager) CallEnabledExternalTool(ctx context.Context, key string, args map[string]interface{}) (*ToolResult, string, error) {
	if m == nil {
		return nil, "", fmt.Errorf("external MCP manager is not configured")
	}
	want := strings.TrimSpace(key)
	if !ExternalToolEnabled(m.GetConfigs(), want) {
		return nil, "", fmt.Errorf("external tool %q is not enabled", want)
	}
	return m.CallTool(ctx, want, args)
}

// DispatchExternalTool handles one generic dispatch tool call. handled is false
// when toolName is not a generic dispatch tool, so the caller can fall through to
// its normal routing. Tool-level failures are reported in the result (IsError)
// rather than as a Go error so the model can self-correct.
func DispatchExternalTool(ctx context.Context, mgr *ExternalMCPManager, toolName string, args map[string]interface{}) (ExternalDispatchResult, bool, error) {
	if !IsExternalDispatchTool(toolName) {
		return ExternalDispatchResult{}, false, nil
	}
	if mgr == nil {
		return ExternalDispatchResult{Text: "External MCP dispatch is not configured.", IsError: true}, true, nil
	}
	switch toolName {
	case ExternalDispatchListTools:
		return dispatchListExternalTools(ctx, mgr, args), true, nil
	case ExternalDispatchSearchTools:
		return dispatchSearchExternalTools(ctx, mgr, args), true, nil
	case ExternalDispatchDescribeTool:
		return dispatchDescribeExternalTool(ctx, mgr, args), true, nil
	case ExternalDispatchCallTool:
		return dispatchCallExternalTool(ctx, mgr, args), true, nil
	default:
		return ExternalDispatchResult{Text: fmt.Sprintf("Unknown dispatch tool %q.", toolName), IsError: true}, true, nil
	}
}

func dispatchListExternalTools(ctx context.Context, mgr *ExternalMCPManager, args map[string]interface{}) ExternalDispatchResult {
	infos, err := mgr.ListEnabledExternalTools(ctx)
	if err != nil {
		return ExternalDispatchResult{Text: fmt.Sprintf("Failed to list external tools: %v", err), IsError: true}
	}
	if server := strings.TrimSpace(stringArg(args, "server")); server != "" {
		filtered := infos[:0]
		for _, info := range infos {
			if info.Server == server {
				filtered = append(filtered, info)
			}
		}
		infos = filtered
	}
	if len(infos) == 0 {
		return ExternalDispatchResult{Text: externalDispatchNoTools}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d enabled external MCP tool(s):\n", len(infos))
	for _, info := range infos {
		b.WriteString("- ")
		b.WriteString(info.Key)
		if info.Description != "" {
			b.WriteString(" — ")
			b.WriteString(info.Description)
		}
		b.WriteString("\n")
	}
	return ExternalDispatchResult{Text: strings.TrimRight(b.String(), "\n")}
}

func dispatchSearchExternalTools(ctx context.Context, mgr *ExternalMCPManager, args map[string]interface{}) ExternalDispatchResult {
	query := strings.TrimSpace(stringArg(args, "query"))
	if query == "" {
		return ExternalDispatchResult{Text: "mcp_search_tools requires a non-empty \"query\".", IsError: true}
	}
	infos, err := mgr.ListEnabledExternalTools(ctx)
	if err != nil {
		return ExternalDispatchResult{Text: fmt.Sprintf("Failed to search external tools: %v", err), IsError: true}
	}
	needle := strings.ToLower(query)
	matches := make([]ExternalToolInfo, 0, len(infos))
	for _, info := range infos {
		if strings.Contains(strings.ToLower(info.Key), needle) || strings.Contains(strings.ToLower(info.Description), needle) {
			matches = append(matches, info)
		}
	}
	if len(matches) == 0 {
		return ExternalDispatchResult{Text: fmt.Sprintf("No enabled external MCP tool matches %q.", query)}
	}
	limit := intArg(args, "limit", defaultExternalDispatchLimit, maxExternalDispatchListLimit)
	clamped := len(matches) > limit
	if clamped {
		matches = matches[:limit]
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d match(es) for %q:\n", len(matches), query)
	for _, info := range matches {
		b.WriteString("- ")
		b.WriteString(info.Key)
		if info.Description != "" {
			b.WriteString(" — ")
			b.WriteString(info.Description)
		}
		b.WriteString("\n")
	}
	out := strings.TrimRight(b.String(), "\n")
	if clamped {
		out += fmt.Sprintf("\n(limited to %d results)", limit)
	}
	return ExternalDispatchResult{Text: out}
}

func dispatchDescribeExternalTool(ctx context.Context, mgr *ExternalMCPManager, args map[string]interface{}) ExternalDispatchResult {
	key := strings.TrimSpace(stringArg(args, "tool"))
	if key == "" {
		return ExternalDispatchResult{Text: "mcp_describe_tool requires a \"tool\" key.", IsError: true}
	}
	tool, ok, err := mgr.FindEnabledExternalTool(ctx, key)
	if err != nil {
		return ExternalDispatchResult{Text: fmt.Sprintf("Failed to describe external tool: %v", err), IsError: true}
	}
	if !ok {
		return ExternalDispatchResult{Text: fmt.Sprintf(externalDispatchMissingFormat, key), IsError: true}
	}
	server, name, _ := ParseExternalToolKey(tool.Name)
	var b strings.Builder
	fmt.Fprintf(&b, "tool: %s\nserver: %s\nname: %s\n", tool.Name, server, name)
	desc := strings.TrimSpace(tool.Description)
	if desc == "" {
		desc = strings.TrimSpace(tool.ShortDescription)
	}
	fmt.Fprintf(&b, "description: %s\n", desc)
	schema := tool.InputSchema
	if schema == nil {
		schema = map[string]interface{}{"type": "object", "properties": map[string]interface{}{}}
	}
	schemaJSON, err := json.MarshalIndent(schema, "", "  ")
	if err != nil {
		schemaJSON = []byte("{}")
	}
	fmt.Fprintf(&b, "input_schema:\n%s", schemaJSON)
	return ExternalDispatchResult{Text: b.String()}
}

func dispatchCallExternalTool(ctx context.Context, mgr *ExternalMCPManager, args map[string]interface{}) ExternalDispatchResult {
	key := strings.TrimSpace(stringArg(args, "tool"))
	if key == "" {
		return ExternalDispatchResult{Text: "mcp_call_tool requires a \"tool\" key.", IsError: true}
	}
	callArgs := mapArg(args, "arguments")
	result, executionID, err := mgr.CallEnabledExternalTool(ctx, key, callArgs)
	if err != nil {
		return ExternalDispatchResult{
			Text:        fmt.Sprintf("External tool %q call failed: %v", key, err),
			ExecutionID: executionID,
			IsError:     true,
		}
	}
	text := ToolResultPlainText(result)
	if text == "" {
		text = fmt.Sprintf("External tool %q returned no textual output.", key)
	}
	return ExternalDispatchResult{
		Text:        text,
		ExecutionID: executionID,
		IsError:     result != nil && result.IsError,
	}
}

func mapArg(args map[string]interface{}, key string) map[string]interface{} {
	if args == nil {
		return map[string]interface{}{}
	}
	switch v := args[key].(type) {
	case map[string]interface{}:
		return v
	case string:
		var out map[string]interface{}
		if err := json.Unmarshal([]byte(v), &out); err == nil && out != nil {
			return out
		}
	}
	return map[string]interface{}{}
}
