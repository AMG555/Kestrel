package app

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"kestrel/internal/authctx"
	"kestrel/internal/config"
	"kestrel/internal/database"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"
	"kestrel/internal/reflectionanalyze"

	"go.uber.org/zap"
)

func TestReflectionAnalysisToolDisabledByDefault(t *testing.T) {
	if !builtin.IsBuiltinTool(builtin.ToolAnalyzeReflectionCapture) {
		t.Fatal("analyze_reflection_capture missing from builtin tool inventory")
	}
	server := mcp.NewServer(zap.NewNop())
	registerReflectionAnalysisTools(server, &config.Config{}, zap.NewNop())
	if server.ToolExists(builtin.ToolAnalyzeReflectionCapture) {
		t.Fatal("disabled reflection_analysis registered analyze_reflection_capture")
	}
	server2 := mcp.NewServer(zap.NewNop())
	registerReflectionAnalysisTools(server2, nil, zap.NewNop())
	if server2.ToolExists(builtin.ToolAnalyzeReflectionCapture) {
		t.Fatal("reflection analysis tool registered with nil config")
	}
}

func TestReflectionAnalysisToolReturnsContextAndBaseline(t *testing.T) {
	server := mcp.NewServer(zap.NewNop())
	cfg := &config.Config{}
	cfg.ReflectionAnalysis.Enabled = true
	registerReflectionAnalysisTools(server, cfg, zap.NewNop())
	if !server.ToolExists(builtin.ToolAnalyzeReflectionCapture) {
		t.Fatal("analyze_reflection_capture not registered when enabled")
	}

	probe := `x" onmouseover=alert(1) x="`
	response := `<html><body><input value="x" onmouseover=alert(1) x=""></body></html>`
	baseline := `<html><body><input value="baseline"></body></html>`
	result, _, err := server.CallTool(context.Background(), builtin.ToolAnalyzeReflectionCapture, map[string]interface{}{
		"probe":        probe,
		"response":     response,
		"baseline":     baseline,
		"content_type": "text/html; charset=utf-8",
	})
	if err != nil || result == nil || result.IsError {
		t.Fatalf("analyze result=%#v err=%v text=%s", result, err, toolResultText(result))
	}
	var out struct {
		Provenance         string `json:"provenance"`
		MachineObserved    bool   `json:"machine_observed"`
		NetworkRequestMade bool   `json:"network_request_made"`
		ResponseExecuted   bool   `json:"response_executed"`
		ProbeBytes         int    `json:"probe_bytes"`
		ResponseScanned    int    `json:"response_scanned_bytes"`
		BaselineProvided   bool   `json:"baseline_provided"`
		BaselineScanned    int    `json:"baseline_scanned_bytes"`
		ContentType        string `json:"content_type"`
		ContentTypeClass   string `json:"content_type_class"`
		ReflectionState    string `json:"reflection_state"`
		BaselineComparison string `json:"baseline_comparison"`
		AnalysisTruncated  bool   `json:"analysis_truncated"`
		Counts             struct {
			Reflections int                              `json:"reflections"`
			Leads       int                              `json:"leads"`
			ByForm      []reflectionanalyze.FormCount    `json:"by_form"`
			ByContext   []reflectionanalyze.ContextCount `json:"by_context"`
		} `json:"counts"`
		Reflections      []reflectionanalyze.Reflection      `json:"reflections"`
		Leads            []reflectionanalyze.Lead            `json:"leads"`
		ProbeSuggestions []reflectionanalyze.ProbeSuggestion `json:"probe_suggestions"`
		Notes            []string                            `json:"notes"`
	}
	if err := json.Unmarshal([]byte(toolResultText(result)), &out); err != nil {
		t.Fatal(err)
	}
	if out.Provenance != "caller_supplied_reflection_capture" || out.MachineObserved || out.NetworkRequestMade || out.ResponseExecuted {
		t.Fatalf("unexpected provenance flags: %+v", out)
	}
	if !out.BaselineProvided || out.ContentType != "text/html" || out.ContentTypeClass != "html" {
		t.Fatalf("unexpected metadata: %+v", out)
	}
	if out.ProbeBytes != len(probe) || out.ResponseScanned != len(response) || out.BaselineScanned != len(baseline) {
		t.Fatalf("unexpected byte counts: %+v", out)
	}
	if out.ReflectionState != "raw_present" || out.BaselineComparison != "all_reflections_new" || out.AnalysisTruncated {
		t.Fatalf("unexpected state: %+v", out)
	}
	if out.Counts.Reflections != 1 || len(out.Reflections) != 1 || out.Counts.Leads != len(out.Leads) || len(out.Notes) == 0 {
		t.Fatalf("unexpected counts/notes: %+v", out)
	}
	ref := out.Reflections[0]
	if ref.Form != "raw" || ref.Context != "attribute_value_double_quoted" || ref.Attribute != "value" || ref.Tag != "input" {
		t.Fatalf("reflection = %+v", ref)
	}
	foundBreakout := false
	for _, lead := range out.Leads {
		if lead.Code == "raw_attribute_breakout_syntax" {
			foundBreakout = true
		}
	}
	if !foundBreakout {
		t.Fatalf("missing breakout lead: %+v", out.Leads)
	}
	if len(out.ProbeSuggestions) == 0 || out.ProbeSuggestions[0].Strategy != reflectionanalyze.StrategyAttributeBreakoutDouble || out.ProbeSuggestions[0].Confidence != reflectionanalyze.ConfidenceHigh || !strings.Contains(out.ProbeSuggestions[0].Probe, `data-kestrel="`) {
		t.Fatalf("unexpected probe suggestions: %+v", out.ProbeSuggestions)
	}

	again, _, err := server.CallTool(context.Background(), builtin.ToolAnalyzeReflectionCapture, map[string]interface{}{
		"probe":        probe,
		"response":     response,
		"baseline":     baseline,
		"content_type": "text/html; charset=utf-8",
	})
	if err != nil || again == nil || again.IsError {
		t.Fatalf("second analyze result=%#v err=%v", again, err)
	}
	if toolResultText(result) != toolResultText(again) {
		t.Fatalf("tool output not deterministic:\n%s\n---\n%s", toolResultText(result), toolResultText(again))
	}
}

func TestReflectionAnalysisToolRejectsInvalidInput(t *testing.T) {
	server := mcp.NewServer(zap.NewNop())
	cfg := &config.Config{}
	cfg.ReflectionAnalysis.Enabled = true
	registerReflectionAnalysisTools(server, cfg, zap.NewNop())

	cases := []map[string]interface{}{
		{},
		{"response": "<p>x</p>"},
		{"probe": 42, "response": "<p>x</p>"},
		{"probe": "   ", "response": "<p>x</p>"},
		{"probe": strings.Repeat("a", reflectionanalyze.MaxProbeBytes+1), "response": "<p>x</p>"},
		{"probe": "x"},
		{"probe": "x", "response": 42},
		{"probe": "x", "response": ""},
		{"probe": "x", "response": strings.Repeat("a", reflectionanalyze.MaxBodyBytes+1)},
		{"probe": "x", "response": "<p>x</p>", "baseline": 42},
		{"probe": "x", "response": "<p>x</p>", "baseline": strings.Repeat("a", reflectionanalyze.MaxBodyBytes+1)},
		{"probe": "x", "response": "<p>x</p>", "content_type": 42},
		{"probe": "x", "response": "<p>x</p>", "content_type": strings.Repeat("a", reflectionanalyze.MaxContentTypeBytes+1)},
	}
	for _, args := range cases {
		res, _, err := server.CallTool(context.Background(), builtin.ToolAnalyzeReflectionCapture, args)
		if err != nil || res == nil || !res.IsError {
			t.Fatalf("invalid args accepted: %#v result=%#v err=%v", args, res, err)
		}
	}
}

func TestReflectionAnalysisToolAuthorizationRequiresAgentExecute(t *testing.T) {
	authorize := mcpToolAuthorizer(nil)
	denied := authctx.WithPrincipal(context.Background(), authctx.NewPrincipal("user", "user", database.RBACScopeAssigned, map[string]bool{"project:read": true}))
	if err := authorize(denied, builtin.ToolAnalyzeReflectionCapture, nil); err == nil {
		t.Fatal("analyze_reflection_capture allowed without agent:execute")
	}
	allowed := authctx.WithPrincipal(context.Background(), authctx.NewPrincipal("user", "user", database.RBACScopeAssigned, map[string]bool{"agent:execute": true}))
	if err := authorize(allowed, builtin.ToolAnalyzeReflectionCapture, nil); err != nil {
		t.Fatalf("analyze_reflection_capture denied with agent:execute: %v", err)
	}
}
