package security

import (
	"context"
	"strings"
	"testing"

	"kestrel/internal/config"
	"kestrel/internal/mcp"

	"go.uber.org/zap"
)

func TestExpandAuthCookies(t *testing.T) {
	t.Parallel()
	executor, _ := setupTestExecutor(t)
	executor.SetAuthCookieProvider(func() string { return "sid=tok-123; csrf=abc" })

	if got, want := executor.expandAuthCookies("Cookie: "+AuthCookiesPlaceholder), "Cookie: sid=tok-123; csrf=abc"; got != want {
		t.Fatalf("expand = %q, want %q", got, want)
	}
	// A value without the placeholder is returned unchanged.
	if got := executor.expandAuthCookies("plain"); got != "plain" {
		t.Fatalf("expand without placeholder = %q", got)
	}
	// With no provider installed the placeholder resolves to empty, so a tool
	// that opts in still runs (unauthenticated) rather than sending a literal.
	executor.SetAuthCookieProvider(nil)
	if got := executor.expandAuthCookies("x=" + AuthCookiesPlaceholder); got != "x=" {
		t.Fatalf("expand with no provider = %q, want %q", got, "x=")
	}
}

func TestExpandAuthCookiesInArgsDoesNotMutateInput(t *testing.T) {
	t.Parallel()
	executor, _ := setupTestExecutor(t)
	executor.SetAuthCookieProvider(func() string { return "sid=tok-123" })

	// A shared tool-config slice must never be mutated by expansion.
	shared := []string{"--cookies", AuthCookiesPlaceholder}
	got := executor.expandAuthCookiesInArgs(shared)
	if got[1] != "sid=tok-123" {
		t.Fatalf("expanded arg = %q", got[1])
	}
	if shared[1] != AuthCookiesPlaceholder {
		t.Fatalf("input slice was mutated: %q", shared[1])
	}
}

func TestExecuteToolExpandsAuthCookiesInTemplate(t *testing.T) {
	skipIfNoSh(t)
	logger := zap.NewNop()
	mcpServer := mcp.NewServer(logger)
	cfg := &config.SecurityConfig{Tools: []config.ToolConfig{{
		Name:    "echo-cookies",
		Command: "echo",
		Enabled: true,
		Args:    []string{"fixed=" + AuthCookiesPlaceholder},
		Parameters: []config.ParameterConfig{{
			Name: "cookies", Type: "string", Flag: "--cookies", Default: AuthCookiesPlaceholder,
		}},
	}}}
	executor := NewExecutor(cfg, mcpServer, logger)
	executor.SetAuthCookieProvider(func() string { return "sid=tok-123" })

	res, err := executor.ExecuteTool(context.Background(), "echo-cookies", nil)
	if err != nil {
		t.Fatalf("ExecuteTool: %v", err)
	}
	if res == nil || res.IsError {
		t.Fatalf("expected success, got %+v", res)
	}
	out := res.Content[0].Text
	if !strings.Contains(out, "fixed=sid=tok-123") {
		t.Fatalf("fixed arg placeholder not resolved: %q", out)
	}
	if !strings.Contains(out, "--cookies sid=tok-123") {
		t.Fatalf("parameter-default placeholder not resolved: %q", out)
	}
}

func TestExecCommandExpandsAuthCookies(t *testing.T) {
	skipIfNoSh(t)
	executor, _ := setupTestExecutor(t)
	executor.SetAuthCookieProvider(func() string { return "sid=tok-123" })

	res, err := executor.executeSystemCommand(context.Background(), map[string]interface{}{
		"command": "echo " + AuthCookiesPlaceholder,
		"shell":   "sh",
	})
	if err != nil {
		t.Fatalf("executeSystemCommand: %v", err)
	}
	if res == nil || res.IsError {
		t.Fatalf("expected success, got %+v", res)
	}
	if out := res.Content[0].Text; !strings.Contains(out, "sid=tok-123") {
		t.Fatalf("exec command placeholder not resolved: %q", out)
	}
}

// TestShippedHTTPToolCarriesAuthPlaceholder pins the wiring on the shipped
// live-web tool: its `cookies` parameter must default to the auth placeholder,
// so configuring a saved session is enough to authenticate the agent's HTTP
// requests — no per-run argument is needed.
func TestShippedHTTPToolCarriesAuthPlaceholder(t *testing.T) {
	t.Parallel()
	tool, err := config.LoadToolFromFile("../../tools/http-framework-test.yaml")
	if err != nil {
		t.Fatalf("load shipped tool: %v", err)
	}
	var cookies *config.ParameterConfig
	for i := range tool.Parameters {
		if tool.Parameters[i].Name == "cookies" {
			cookies = &tool.Parameters[i]
			break
		}
	}
	if cookies == nil {
		t.Fatal("http-framework-test has no cookies parameter")
	}
	if got, _ := cookies.Default.(string); got != AuthCookiesPlaceholder {
		t.Fatalf("cookies default = %q, want %q", got, AuthCookiesPlaceholder)
	}
}
