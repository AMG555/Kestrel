package mcp

import (
	"context"
	"errors"
	"strings"
	"testing"

	"kestrel/internal/config"

	"go.uber.org/zap"
)

// dispatchTestClient is a controllable external MCP client used by the generic
// dispatch tests. It returns a fixed tool list and either a fixed result or an
// error for calls.
type dispatchTestClient struct {
	tools  []Tool
	result *ToolResult
	err    error
	calls  []string
}

func (c *dispatchTestClient) Initialize(context.Context) error { return nil }

func (c *dispatchTestClient) ListTools(context.Context) ([]Tool, error) { return c.tools, nil }

func (c *dispatchTestClient) CallTool(_ context.Context, name string, _ map[string]interface{}) (*ToolResult, error) {
	c.calls = append(c.calls, name)
	if c.err != nil {
		return nil, c.err
	}
	return c.result, nil
}

func (c *dispatchTestClient) Close() error      { return nil }
func (c *dispatchTestClient) IsConnected() bool { return true }
func (c *dispatchTestClient) GetStatus() string { return "connected" }

func newDispatchTestManager(t *testing.T, cfg config.ExternalMCPServerConfig, client ExternalMCPClient) *ExternalMCPManager {
	t.Helper()
	m := NewExternalMCPManager(zap.NewNop())
	t.Cleanup(m.StopAll)
	m.mu.Lock()
	m.clients["lab"] = client
	m.configs["lab"] = cfg
	m.mu.Unlock()
	return m
}

func enabledDispatchServer() config.ExternalMCPServerConfig {
	return config.ExternalMCPServerConfig{ExternalMCPEnable: true}
}

func TestParseExternalToolKey(t *testing.T) {
	server, name, ok := ParseExternalToolKey(" lab :: run_scan ")
	if !ok || server != "lab" || name != "run_scan" {
		t.Fatalf("unexpected parse: server=%q name=%q ok=%v", server, name, ok)
	}
	for _, bad := range []string{"", "nohash", "::missing-server", "missing-tool::", "::"} {
		if _, _, ok := ParseExternalToolKey(bad); ok {
			t.Errorf("expected %q to be rejected", bad)
		}
	}
}

func TestExternalToolEnabled(t *testing.T) {
	cfgs := map[string]config.ExternalMCPServerConfig{
		"lab":     {ExternalMCPEnable: true},
		"off":     {ExternalMCPEnable: false},
		"partial": {ExternalMCPEnable: true, ToolEnabled: map[string]bool{"blocked": false, "allowed": true}},
	}
	cases := []struct {
		key  string
		want bool
	}{
		{"lab::anything", true},     // no per-tool map -> default enabled
		{"off::anything", false},    // server disabled
		{"partial::allowed", true},  // explicit true
		{"partial::blocked", false}, // explicit false
		{"partial::unlisted", true}, // not in map -> default enabled
		{"ghost::anything", false},  // unknown server
		{"nokeyhere", false},        // malformed
	}
	for _, tc := range cases {
		if got := ExternalToolEnabled(cfgs, tc.key); got != tc.want {
			t.Errorf("ExternalToolEnabled(%q) = %v, want %v", tc.key, got, tc.want)
		}
	}
}

func TestFilterEnabledExternalToolsPreservesOrder(t *testing.T) {
	cfgs := map[string]config.ExternalMCPServerConfig{
		"lab": {ExternalMCPEnable: true, ToolEnabled: map[string]bool{"b": false}},
	}
	in := []Tool{{Name: "lab::a"}, {Name: "lab::b"}, {Name: "lab::c"}}
	out := FilterEnabledExternalTools(in, cfgs)
	if len(out) != 2 || out[0].Name != "lab::a" || out[1].Name != "lab::c" {
		t.Fatalf("unexpected filtered tools: %+v", out)
	}
}

func TestListEnabledExternalToolsFiltersAndSorts(t *testing.T) {
	client := &dispatchTestClient{tools: []Tool{
		{Name: "zeta", Description: "last"},
		{Name: "alpha", ShortDescription: "first"},
		{Name: "blocked", Description: "should be hidden"},
	}}
	cfg := enabledDispatchServer()
	cfg.ToolEnabled = map[string]bool{"blocked": false}
	m := newDispatchTestManager(t, cfg, client)

	infos, err := m.ListEnabledExternalTools(context.Background())
	if err != nil {
		t.Fatalf("ListEnabledExternalTools: %v", err)
	}
	if len(infos) != 2 {
		t.Fatalf("want 2 enabled tools, got %d: %+v", len(infos), infos)
	}
	if infos[0].Key != "lab::alpha" || infos[1].Key != "lab::zeta" {
		t.Fatalf("expected sorted keys, got %+v", infos)
	}
	if infos[0].Description != "first" {
		t.Errorf("description should fall back to short description, got %q", infos[0].Description)
	}
}

func TestFindEnabledExternalTool(t *testing.T) {
	client := &dispatchTestClient{tools: []Tool{
		{Name: "scan", Description: "run a scan", InputSchema: map[string]interface{}{"type": "object"}},
		{Name: "blocked", Description: "hidden"},
	}}
	cfg := enabledDispatchServer()
	cfg.ToolEnabled = map[string]bool{"blocked": false}
	m := newDispatchTestManager(t, cfg, client)

	tool, ok, err := m.FindEnabledExternalTool(context.Background(), "lab::scan")
	if err != nil || !ok {
		t.Fatalf("expected to find lab::scan: ok=%v err=%v", ok, err)
	}
	if tool.Description != "run a scan" {
		t.Errorf("unexpected description %q", tool.Description)
	}

	if _, ok, err := m.FindEnabledExternalTool(context.Background(), "lab::blocked"); err != nil || ok {
		t.Errorf("disabled tool should not be found: ok=%v err=%v", ok, err)
	}
	if _, ok, err := m.FindEnabledExternalTool(context.Background(), "lab::missing"); err != nil || ok {
		t.Errorf("missing tool should not be found: ok=%v err=%v", ok, err)
	}
}

func TestCallEnabledExternalToolRefusesDisabledTool(t *testing.T) {
	client := &dispatchTestClient{result: &ToolResult{Content: []Content{{Type: "text", Text: "ok"}}}}
	cfg := enabledDispatchServer()
	cfg.ToolEnabled = map[string]bool{"blocked": false}
	m := newDispatchTestManager(t, cfg, client)

	if _, _, err := m.CallEnabledExternalTool(context.Background(), "lab::blocked", nil); err == nil {
		t.Fatal("expected disabled tool call to be refused")
	}
	if len(client.calls) != 0 {
		t.Fatalf("disabled tool should never reach the client, got calls %v", client.calls)
	}

	result, _, err := m.CallEnabledExternalTool(context.Background(), "lab::scan", map[string]interface{}{"target": "x"})
	if err != nil {
		t.Fatalf("enabled tool call failed: %v", err)
	}
	if result == nil || ToolResultPlainText(result) != "ok" {
		t.Fatalf("unexpected result: %+v", result)
	}
	if len(client.calls) != 1 || client.calls[0] != "scan" {
		t.Fatalf("unexpected client calls: %v", client.calls)
	}
}

func TestDispatchExternalToolNotHandled(t *testing.T) {
	m := NewExternalMCPManager(zap.NewNop())
	if _, handled, _ := DispatchExternalTool(context.Background(), m, "record_vulnerability", nil); handled {
		t.Fatal("non-dispatch tool should not be handled")
	}
}

func TestDispatchExternalToolListAndSearch(t *testing.T) {
	client := &dispatchTestClient{tools: []Tool{
		{Name: "run_scan", Description: "run a web scan"},
		{Name: "list_assets", Description: "list known assets"},
	}}
	m := newDispatchTestManager(t, enabledDispatchServer(), client)

	res, handled, err := DispatchExternalTool(context.Background(), m, ExternalDispatchListTools, map[string]interface{}{})
	if !handled || err != nil {
		t.Fatalf("list: handled=%v err=%v", handled, err)
	}
	if !strings.Contains(res.Text, "lab::run_scan") || !strings.Contains(res.Text, "lab::list_assets") {
		t.Fatalf("list output missing tools: %q", res.Text)
	}

	// server filter that matches nothing
	res, _, _ = DispatchExternalTool(context.Background(), m, ExternalDispatchListTools, map[string]interface{}{"server": "other"})
	if !strings.Contains(res.Text, "No external MCP tools") {
		t.Fatalf("expected empty list message, got %q", res.Text)
	}

	res, _, _ = DispatchExternalTool(context.Background(), m, ExternalDispatchSearchTools, map[string]interface{}{"query": "scan"})
	if !strings.Contains(res.Text, "lab::run_scan") || strings.Contains(res.Text, "list_assets") {
		t.Fatalf("search output unexpected: %q", res.Text)
	}

	res, _, _ = DispatchExternalTool(context.Background(), m, ExternalDispatchSearchTools, map[string]interface{}{"query": ""})
	if !res.IsError {
		t.Fatalf("empty query should be an error, got %q", res.Text)
	}
}

func TestDispatchExternalToolDescribeAndCall(t *testing.T) {
	client := &dispatchTestClient{
		tools:  []Tool{{Name: "run_scan", Description: "run a web scan", InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{"target": map[string]interface{}{"type": "string"}}}}},
		result: &ToolResult{Content: []Content{{Type: "text", Text: "scan started"}}},
	}
	m := newDispatchTestManager(t, enabledDispatchServer(), client)

	res, _, _ := DispatchExternalTool(context.Background(), m, ExternalDispatchDescribeTool, map[string]interface{}{"tool": "lab::run_scan"})
	if !strings.Contains(res.Text, "tool: lab::run_scan") || !strings.Contains(res.Text, "\"target\"") {
		t.Fatalf("describe output unexpected: %q", res.Text)
	}
	if res.IsError {
		t.Fatalf("describe should not be an error: %q", res.Text)
	}

	res, _, _ = DispatchExternalTool(context.Background(), m, ExternalDispatchDescribeTool, map[string]interface{}{"tool": "lab::missing"})
	if !res.IsError || !strings.Contains(res.Text, "not available") {
		t.Fatalf("missing describe should be a soft error: %q", res.Text)
	}

	res, _, _ = DispatchExternalTool(context.Background(), m, ExternalDispatchCallTool, map[string]interface{}{"tool": "lab::run_scan", "arguments": map[string]interface{}{"target": "x"}})
	if res.IsError || !strings.Contains(res.Text, "scan started") {
		t.Fatalf("call output unexpected: %q", res.Text)
	}
	if len(client.calls) != 1 || client.calls[0] != "run_scan" {
		t.Fatalf("expected client to receive the bare tool name, got %v", client.calls)
	}

	res, _, _ = DispatchExternalTool(context.Background(), m, ExternalDispatchCallTool, map[string]interface{}{"tool": ""})
	if !res.IsError {
		t.Fatalf("empty tool key should be an error: %q", res.Text)
	}
}

func TestDispatchExternalToolDisabledCallIsRefused(t *testing.T) {
	client := &dispatchTestClient{result: &ToolResult{Content: []Content{{Type: "text", Text: "ok"}}}}
	cfg := enabledDispatchServer()
	cfg.ToolEnabled = map[string]bool{"blocked": false}
	m := newDispatchTestManager(t, cfg, client)

	res, handled, _ := DispatchExternalTool(context.Background(), m, ExternalDispatchCallTool, map[string]interface{}{"tool": "lab::blocked"})
	if !handled || !res.IsError {
		t.Fatalf("disabled call should be handled as an error: handled=%v text=%q", handled, res.Text)
	}
	if len(client.calls) != 0 {
		t.Fatalf("disabled tool should never reach the client, got calls %v", client.calls)
	}
}

func TestDispatchExternalToolCallFailureIsSoftError(t *testing.T) {
	client := &dispatchTestClient{err: errors.New("remote exploded")}
	m := newDispatchTestManager(t, enabledDispatchServer(), client)

	res, handled, _ := DispatchExternalTool(context.Background(), m, ExternalDispatchCallTool, map[string]interface{}{"tool": "lab::run_scan"})
	if !handled || !res.IsError || !strings.Contains(res.Text, "remote exploded") {
		t.Fatalf("call failure should surface as a soft error: handled=%v text=%q", handled, res.Text)
	}
}

func TestDispatchExternalToolWithNilManager(t *testing.T) {
	res, handled, err := DispatchExternalTool(context.Background(), nil, ExternalDispatchListTools, nil)
	if err != nil || !handled || !res.IsError {
		t.Fatalf("nil manager should produce a handled soft error: handled=%v err=%v text=%q", handled, err, res.Text)
	}
}
