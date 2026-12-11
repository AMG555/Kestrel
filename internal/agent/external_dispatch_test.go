package agent

import (
	"context"
	"strings"
	"testing"

	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"

	"go.uber.org/zap"
)

// withGenericDispatch builds a test agent with a real (empty) external MCP
// manager and generic external dispatch turned on.
func withGenericDispatch(t *testing.T) *Agent {
	t.Helper()
	a := setupTestAgent(t)
	a.agentConfig.GenericExternalDispatch = true
	a.externalMCPMgr = mcp.NewExternalMCPManager(zap.NewNop())
	t.Cleanup(a.externalMCPMgr.StopAll)
	return a
}

func toolNames(a *Agent, role []string) map[string]bool {
	names := make(map[string]bool)
	for _, tool := range a.ToolsForRole(role) {
		names[tool.Function.Name] = true
	}
	return names
}

func TestGenericDispatchAddsDispatchToolsForDefaultRole(t *testing.T) {
	a := withGenericDispatch(t)
	names := toolNames(a, nil)
	for _, want := range mcp.ExternalDispatchToolNames() {
		if !names[want] {
			t.Errorf("generic dispatch tool %q missing for default role", want)
		}
	}
	// The dispatch tools carry an input schema the model can act on.
	for _, tool := range a.ToolsForRole(nil) {
		if tool.Function.Name == mcp.ExternalDispatchCallTool {
			if tool.Function.Parameters == nil {
				t.Error("mcp_call_tool has no parameters schema")
			}
		}
	}
}

func TestGenericDispatchOffKeepsSmallToolList(t *testing.T) {
	a := setupTestAgent(t)
	a.externalMCPMgr = mcp.NewExternalMCPManager(zap.NewNop())
	t.Cleanup(a.externalMCPMgr.StopAll)
	names := toolNames(a, nil)
	for _, name := range mcp.ExternalDispatchToolNames() {
		if names[name] {
			t.Errorf("generic dispatch tool %q present while disabled", name)
		}
	}
}

func TestGenericDispatchRespectsExplicitRoleAllowlist(t *testing.T) {
	a := withGenericDispatch(t)

	// A role that hand-picks a normal tool does not silently gain the dispatch tools.
	allowlisted := toolNames(a, []string{builtin.ToolRecordVulnerability})
	for _, name := range mcp.ExternalDispatchToolNames() {
		if allowlisted[name] {
			t.Errorf("dispatch tool %q leaked into an unrelated allowlist", name)
		}
	}

	// A role that names a dispatch tool gets it.
	optedIn := toolNames(a, []string{mcp.ExternalDispatchCallTool})
	if !optedIn[mcp.ExternalDispatchCallTool] {
		t.Error("role that names mcp_call_tool did not receive it")
	}
	if optedIn[mcp.ExternalDispatchListTools] {
		t.Error("role that names only one dispatch tool received another")
	}
}

func TestGenericDispatchRoutesThroughExecuteTool(t *testing.T) {
	a := withGenericDispatch(t)
	ctx := context.Background()

	// With no external servers configured the list tool reports the empty set
	// rather than "tool not found", proving it was routed to generic dispatch.
	res, err := a.ExecuteMCPToolForConversation(ctx, "conv-1", mcp.ExternalDispatchListTools, map[string]interface{}{})
	if err != nil {
		t.Fatalf("ExecuteMCPToolForConversation: %v", err)
	}
	if res == nil || res.IsError {
		t.Fatalf("unexpected result: %+v", res)
	}
	if !strings.Contains(res.Result, "No external MCP tools are enabled") {
		t.Fatalf("result did not come from generic dispatch: %q", res.Result)
	}

	// Describing an unknown tool is a soft error the model can recover from.
	res, err = a.ExecuteMCPToolForConversation(ctx, "conv-1", mcp.ExternalDispatchDescribeTool, map[string]interface{}{"tool": "lab::missing"})
	if err != nil {
		t.Fatalf("ExecuteMCPToolForConversation: %v", err)
	}
	if res == nil || !res.IsError || !strings.Contains(res.Result, "not available") {
		t.Fatalf("expected a soft error for an unknown tool, got %+v", res)
	}
}

func TestGenericDispatchDisabledFallsThroughToMCPServer(t *testing.T) {
	a := setupTestAgent(t)
	a.externalMCPMgr = mcp.NewExternalMCPManager(zap.NewNop())
	t.Cleanup(a.externalMCPMgr.StopAll)

	res, err := a.ExecuteMCPToolForConversation(context.Background(), "conv-1", mcp.ExternalDispatchListTools, map[string]interface{}{})
	if err != nil {
		t.Fatalf("ExecuteMCPToolForConversation: %v", err)
	}
	if res == nil || !res.IsError {
		t.Fatalf("disabled dispatch should fall through to the MCP server, got %+v", res)
	}
	if strings.Contains(res.Result, "No external MCP tools are enabled") {
		t.Fatal("disabled dispatch was handled by the generic dispatch path")
	}
}
