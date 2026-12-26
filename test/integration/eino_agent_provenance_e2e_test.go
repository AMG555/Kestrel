package integration_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"kestrel/internal/app"
	"kestrel/internal/config"
	"kestrel/internal/database"
	"kestrel/internal/logger"
	"kestrel/internal/mcp"
	"kestrel/internal/security"
)

// TestIntegration_EinoAgentProvenanceE2E drives the production
// /api/eino-agent handler end to end. A fake OpenAI-compatible streaming model
// asks the real MCP tool bridge to run a local HTTP probe carrying an
// X-Original-URL override header, then asks record_vulnerability to record what
// was observed. The positive run names the overridden path (/admin) and must
// persist one finding; the negative run names an unrelated path (/other) and
// must be refused by provenance with no second finding.
func TestIntegration_EinoAgentProvenanceE2E(t *testing.T) {
	probeToolName := "provenance_http_probe"
	overrideHeader := "X-Original-URL"
	overridePath := "/admin"
	observedBody := `<a href="/admin/delete?username=carlos">Delete</a>`

	// Local target the probe tool calls over real HTTP.
	var targetMu sync.Mutex
	type targetRequest struct {
		Path        string
		OriginalURL string
	}
	var targetRequests []targetRequest
	targetServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetMu.Lock()
		targetRequests = append(targetRequests, targetRequest{
			Path:        r.URL.Path,
			OriginalURL: r.Header.Get(overrideHeader),
		})
		targetMu.Unlock()

		switch {
		case r.URL.Path == "/" && r.Header.Get(overrideHeader) == overridePath:
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `<html><body><h1>User Administration</h1>`+observedBody+`</body></html>`)
		case r.URL.Path == overridePath:
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, "Access denied")
		default:
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, "not found")
		}
	}))
	defer targetServer.Close()

	targetBase := targetServer.URL

	// Fake OpenAI-compatible streaming model. It scripts one probe call, one
	// record_vulnerability call, and a final answer for each conversation.
	type modelCallRecord struct {
		Scenario  string
		ToolCount int
	}
	var modelMu sync.Mutex
	var modelCalls []modelCallRecord
	modelServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)
			return
		}
		if got := r.Header.Get("Authorization"); got != "Bearer test-model-key" {
			t.Errorf("fake model Authorization = %q, want bearer test key", got)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read model request body: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var body struct {
			Model    string `json:"model"`
			Stream   bool   `json:"stream"`
			Messages []struct {
				Role string `json:"role"`
			} `json:"messages"`
		}
		if err := json.Unmarshal(raw, &body); err != nil {
			t.Errorf("decode model request: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if body.Model != "fake-eino-model" {
			t.Errorf("model = %q, want fake-eino-model", body.Model)
		}
		if !body.Stream {
			t.Errorf("expected stream=true for eino agentic model request")
		}
		scenario := ""
		switch {
		case bytes.Contains(raw, []byte("scenario-positive")):
			scenario = "positive"
		case bytes.Contains(raw, []byte("scenario-negative")):
			scenario = "negative"
		default:
			t.Errorf("model request did not contain a scenario marker: %s", string(raw))
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		toolResults := 0
		for _, msg := range body.Messages {
			if strings.EqualFold(msg.Role, "tool") {
				toolResults++
			}
		}
		modelMu.Lock()
		modelCalls = append(modelCalls, modelCallRecord{Scenario: scenario, ToolCount: toolResults})
		modelMu.Unlock()

		writeSSE := func(chunks ...map[string]any) {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			for _, chunk := range chunks {
				b, err := json.Marshal(chunk)
				if err != nil {
					t.Errorf("marshal SSE chunk: %v", err)
					return
				}
				_, _ = fmt.Fprintf(w, "data: %s\n\n", b)
			}
			_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
		}
		sseChunk := func(delta map[string]any, finish any) map[string]any {
			return map[string]any{
				"id":      "chatcmpl-eino-provenance",
				"object":  "chat.completion.chunk",
				"created": 1,
				"model":   "fake-eino-model",
				"choices": []any{map[string]any{
					"index":         0,
					"delta":         delta,
					"finish_reason": finish,
				}},
			}
		}
		writeToolCall := func(callID, name string, args map[string]any) {
			rawArgs, err := json.Marshal(args)
			if err != nil {
				t.Errorf("marshal tool arguments: %v", err)
				return
			}
			writeSSE(
				sseChunk(map[string]any{
					"role": "assistant",
					"tool_calls": []any{map[string]any{
						"index": 0,
						"id":    callID,
						"type":  "function",
						"function": map[string]any{
							"name":      name,
							"arguments": string(rawArgs),
						},
					}},
				}, nil),
				sseChunk(map[string]any{}, "tool_calls"),
			)
		}
		writeText := func(text string) {
			writeSSE(
				sseChunk(map[string]any{"role": "assistant", "content": text}, nil),
				sseChunk(map[string]any{}, "stop"),
			)
		}

		switch toolResults {
		case 0:
			writeToolCall("call-probe-"+scenario, probeToolName, map[string]any{
				"url":     targetBase + "/",
				"headers": map[string]any{overrideHeader: overridePath},
			})
		case 1:
			recordTarget := targetBase + "/other"
			if scenario == "positive" {
				recordTarget = targetBase + overridePath
			}
			evidence := "HTTP/1.1 200 OK\nContent-Type: text/html; charset=utf-8\n\n" + observedBody
			writeToolCall("call-record-"+scenario, "record_vulnerability", map[string]any{
				"title":              "Admin path bypass via X-Original-URL",
				"description":        "Requesting / with the X-Original-URL override returned the admin user administration page.",
				"severity":           "high",
				"confidence":         "high",
				"vulnerability_type": "Access Control Bypass",
				"target":             recordTarget,
				"reproduction_steps": "1. Send GET / with X-Original-URL: /admin.\n2. Observe the admin user administration page.",
				"evidence":           evidence,
				"impact":             "The override exposes the administrative user management page without authorization.",
				"recommendation":     "Do not trust client-supplied rewrite headers.",
			})
		default:
			writeText("scenario " + scenario + " complete")
		}
	}))
	defer modelServer.Close()

	tempDir := t.TempDir()
	cfg := &config.Config{}
	cfg.Database.Path = filepath.Join(tempDir, "integration.db")
	cfg.Auth.JWTSecret = "test-integration-secret-32-bytes-long!"
	cfg.Server.Host = "127.0.0.1"
	cfg.Server.Port = 0
	auditEnabled := true
	cfg.Audit.Enabled = &auditEnabled
	cfg.Audit.RetentionDays = 30
	cfg.OpenAI = config.OpenAIConfig{
		Provider: "openai",
		APIKey:   "test-model-key",
		BaseURL:  modelServer.URL + "/v1",
		Model:    "fake-eino-model",
	}
	cfg.Agent.MaxIterations = 10
	cfg.MultiAgent.EinoSkills.Disable = true
	cfg.SkillsDir = filepath.Join(tempDir, "skills")
	cfg.Agent.WorkspaceRootDir = filepath.Join(tempDir, "workspace")
	cfg.MultiAgent.EinoMiddleware.ReductionRootDir = filepath.Join(tempDir, "reduction")
	cfg.Log.DiagnosticDir = filepath.Join(tempDir, "log")

	probeScript := `import json, sys, urllib.request
url = sys.argv[1]
headers = json.loads(sys.argv[2]) if len(sys.argv) > 2 and sys.argv[2] else {}
req = urllib.request.Request(url, headers=headers, method="GET")
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
with opener.open(req, timeout=10) as resp:
    print("HTTP/1.1 %d %s" % (resp.status, resp.reason))
    for key, value in resp.headers.items():
        print("%s: %s" % (key, value))
    print()
    sys.stdout.write(resp.read().decode("utf-8", "replace"))
`
	urlPosition := 0
	headersPosition := 1
	cfg.Security.Tools = []config.ToolConfig{{
		Name:        probeToolName,
		Command:     "python3",
		Args:        []string{"-c", probeScript},
		Description: "Fetch a URL with optional request headers and print the raw HTTP status, headers, and body.",
		Enabled:     true,
		Parameters: []config.ParameterConfig{
			{
				Name:        "url",
				Type:        "string",
				Description: "Absolute URL to request.",
				Required:    true,
				Position:    &urlPosition,
			},
			{
				Name:        "headers",
				Type:        "object",
				Description: "JSON object of request headers to send.",
				Required:    true,
				Position:    &headersPosition,
			},
		},
	}}

	log := logger.New("error", "", logger.DiagnosticOptions{Disabled: true})
	configFile := filepath.Join(tempDir, "config.yaml")
	if err := os.WriteFile(configFile, []byte(""), 0o644); err != nil {
		t.Fatalf("write config file: %v", err)
	}

	application, err := app.New(cfg, log, configFile)
	if err != nil {
		if strings.Contains(err.Error(), "CGO_ENABLED=0") {
			t.Skip("skipping in CGO_ENABLED=0 environment")
		}
		t.Fatalf("app.New failed: %v", err)
	}
	defer application.Shutdown()

	db := application.DB()
	testPassword := "IntegrationAdminP@ss123!"
	pHash, err := security.HashPassword(testPassword)
	if err != nil {
		t.Fatalf("HashPassword failed: %v", err)
	}
	if err := db.UpdateRBACAdminPassword(pHash); err != nil {
		t.Fatalf("UpdateRBACAdminPassword failed: %v", err)
	}

	apiServer := httptest.NewServer(application.Router())
	defer apiServer.Close()
	httpClient := &http.Client{Timeout: 60 * time.Second}

	loginPayload, _ := json.Marshal(map[string]string{
		"username": "admin",
		"password": testPassword,
	})
	loginCtx, loginCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer loginCancel()
	loginReq, err := http.NewRequestWithContext(loginCtx, http.MethodPost, apiServer.URL+"/api/auth/login", bytes.NewReader(loginPayload))
	if err != nil {
		t.Fatalf("create login request: %v", err)
	}
	loginReq.Header.Set("Content-Type", "application/json")
	loginResp, err := httpClient.Do(loginReq)
	if err != nil {
		t.Fatalf("login request failed: %v", err)
	}
	loginBody, _ := io.ReadAll(loginResp.Body)
	_ = loginResp.Body.Close()
	if loginResp.StatusCode != http.StatusOK {
		t.Fatalf("login failed: HTTP %d, body: %s", loginResp.StatusCode, loginBody)
	}
	var loginData struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(loginBody, &loginData); err != nil {
		t.Fatalf("parse login response: %v", err)
	}
	if loginData.Token == "" {
		t.Fatalf("login returned empty token: %s", loginBody)
	}

	type einoResponse struct {
		Response           string `json:"response"`
		ConversationID     string `json:"conversationId"`
		AssistantMessageID string `json:"assistantMessageId"`
		Finalized          bool   `json:"finalized"`
		Finalizable        bool   `json:"finalizable"`
		Error              string `json:"error"`
	}
	runScenario := func(message string) einoResponse {
		t.Helper()
		payload, _ := json.Marshal(map[string]any{"message": message})
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, apiServer.URL+"/api/eino-agent", bytes.NewReader(payload))
		if err != nil {
			t.Fatalf("create /api/eino-agent request: %v", err)
		}
		req.Header.Set("Authorization", "Bearer "+loginData.Token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := httpClient.Do(req)
		if err != nil {
			t.Fatalf("POST /api/eino-agent failed: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("POST /api/eino-agent: HTTP %d, body: %s", resp.StatusCode, body)
		}
		var out einoResponse
		if err := json.Unmarshal(body, &out); err != nil {
			t.Fatalf("parse /api/eino-agent response: %v, body: %s", err, body)
		}
		if out.Error != "" {
			t.Fatalf("/api/eino-agent returned error %q, body: %s", out.Error, body)
		}
		if out.ConversationID == "" {
			t.Fatalf("/api/eino-agent returned empty conversationId: %s", body)
		}
		if out.AssistantMessageID == "" {
			t.Fatalf("/api/eino-agent returned empty assistantMessageId: %s", body)
		}
		return out
	}

	positive := runScenario("scenario-positive: probe the target and record the observed admin override.")
	if !strings.Contains(positive.Response, "scenario positive complete") {
		t.Fatalf("positive response = %q, want final model text", positive.Response)
	}
	if !positive.Finalizable || !positive.Finalized {
		t.Fatalf("positive run was not finalized: %+v", positive)
	}
	positiveCount, err := db.CountVulnerabilities(database.VulnerabilityListFilter{ConversationID: positive.ConversationID})
	if err != nil {
		t.Fatalf("count positive findings: %v", err)
	}
	if positiveCount != 1 {
		findings, _ := db.ListVulnerabilities(20, 0, database.VulnerabilityListFilter{ConversationID: positive.ConversationID})
		t.Fatalf("positive run persisted %d findings, want 1 (findings=%+v, response=%+v)", positiveCount, findings, positive)
	}
	positiveFindings, err := db.ListVulnerabilities(20, 0, database.VulnerabilityListFilter{ConversationID: positive.ConversationID})
	if err != nil {
		t.Fatalf("list positive findings: %v", err)
	}
	if len(positiveFindings) != 1 || positiveFindings[0].Target != targetBase+overridePath {
		t.Fatalf("positive findings = %+v, want one finding for %s", positiveFindings, targetBase+overridePath)
	}
	if !strings.Contains(positiveFindings[0].Evidence, observedBody) {
		t.Fatalf("positive finding evidence = %q, want observed body line", positiveFindings[0].Evidence)
	}

	negative := runScenario("scenario-negative: probe the target and try to record an unrelated path.")
	if !strings.Contains(negative.Response, "scenario negative complete") {
		t.Fatalf("negative response = %q, want final model text", negative.Response)
	}
	if !negative.Finalizable || !negative.Finalized {
		t.Fatalf("negative run was not finalized: %+v", negative)
	}
	if negative.ConversationID == positive.ConversationID {
		t.Fatalf("negative run reused conversation %q", negative.ConversationID)
	}
	negativeCount, err := db.CountVulnerabilities(database.VulnerabilityListFilter{ConversationID: negative.ConversationID})
	if err != nil {
		t.Fatalf("count negative findings: %v", err)
	}
	if negativeCount != 0 {
		findings, _ := db.ListVulnerabilities(20, 0, database.VulnerabilityListFilter{ConversationID: negative.ConversationID})
		t.Fatalf("negative run persisted %d findings, want 0 (findings=%+v)", negativeCount, findings)
	}
	totalCount, err := db.CountVulnerabilities(database.VulnerabilityListFilter{})
	if err != nil {
		t.Fatalf("count all findings: %v", err)
	}
	if totalCount != 1 {
		t.Fatalf("total persisted findings = %d, want 1", totalCount)
	}

	// The real HTTP target must have received the override-header probe for
	// each conversation.
	targetMu.Lock()
	gotTargetRequests := append([]targetRequest(nil), targetRequests...)
	targetMu.Unlock()
	if len(gotTargetRequests) < 2 {
		t.Fatalf("target received %d requests, want at least 2: %+v", len(gotTargetRequests), gotTargetRequests)
	}
	for i, tr := range gotTargetRequests {
		if tr.Path != "/" || tr.OriginalURL != overridePath {
			t.Fatalf("target request %d = %+v, want path / with %s: %s", i, tr, overrideHeader, overridePath)
		}
	}

	// Verify conversation-linked persisted tool executions, including the
	// headers object argument and the provenance refusal on the negative run.
	checkExecutions := func(conversationID string, wantProvenanceRefusal bool) {
		t.Helper()
		execs, err := db.LoadRecentToolExecutionsForConversation(conversationID, 50)
		if err != nil {
			t.Fatalf("LoadRecentToolExecutionsForConversation(%s): %v", conversationID, err)
		}
		sawProbe := false
		sawRecord := false
		for _, exec := range execs {
			switch exec.ToolName {
			case probeToolName:
				sawProbe = true
				if exec.Arguments["url"] != targetBase+"/" {
					t.Fatalf("probe execution url = %v, want %s/", exec.Arguments["url"], targetBase)
				}
				headers, ok := exec.Arguments["headers"].(map[string]interface{})
				if !ok || headers[overrideHeader] != overridePath {
					t.Fatalf("probe execution headers = %#v, want %s=%s", exec.Arguments["headers"], overrideHeader, overridePath)
				}
				if exec.Result == nil || !strings.Contains(toolExecutionText(exec), observedBody) {
					t.Fatalf("probe execution missing observed body: %+v", exec.Result)
				}
			case "record_vulnerability":
				sawRecord = true
				text := toolExecutionText(exec)
				if wantProvenanceRefusal {
					if !strings.Contains(text, "provenance check failed") {
						t.Fatalf("negative record_vulnerability execution = %q, want provenance refusal", text)
					}
					if exec.Result == nil || !exec.Result.IsError {
						t.Fatalf("negative record_vulnerability execution was not marked IsError: %+v", exec.Result)
					}
				} else {
					if strings.Contains(text, "provenance check failed") {
						t.Fatalf("positive record_vulnerability execution unexpectedly refused: %q", text)
					}
					if exec.Result == nil || exec.Result.IsError {
						t.Fatalf("positive record_vulnerability execution failed: %+v", exec.Result)
					}
					if !strings.Contains(text, "CONFIRMED") {
						t.Fatalf("positive record_vulnerability result missing confirmation check: %q", text)
					}
				}
			}
		}
		if !sawProbe {
			t.Fatalf("conversation %s has no persisted %s execution: %+v", conversationID, probeToolName, execs)
		}
		if !sawRecord {
			t.Fatalf("conversation %s has no persisted record_vulnerability execution: %+v", conversationID, execs)
		}
	}
	checkExecutions(positive.ConversationID, false)
	checkExecutions(negative.ConversationID, true)

	// Each scripted conversation should have made exactly three model calls:
	// initial request, after probe result, and after record result.
	modelMu.Lock()
	calls := append([]modelCallRecord(nil), modelCalls...)
	modelMu.Unlock()
	perScenario := map[string]int{}
	toolCounts := map[string][]int{}
	for _, call := range calls {
		perScenario[call.Scenario]++
		toolCounts[call.Scenario] = append(toolCounts[call.Scenario], call.ToolCount)
	}
	if perScenario["positive"] != 3 || perScenario["negative"] != 3 {
		t.Fatalf("model call counts = %+v, want 3 positive and 3 negative (calls=%+v)", perScenario, calls)
	}
	for _, scenario := range []string{"positive", "negative"} {
		got := toolCounts[scenario]
		if len(got) != 3 || got[0] != 0 || got[1] != 1 || got[2] != 2 {
			t.Fatalf("%s model call tool-result counts = %v, want [0 1 2] (calls=%+v)", scenario, got, calls)
		}
	}
}

func toolExecutionText(exec *mcp.ToolExecution) string {
	if exec == nil {
		return ""
	}
	var b strings.Builder
	if exec.Result != nil {
		for _, content := range exec.Result.Content {
			b.WriteString(content.Text)
			b.WriteByte('\n')
		}
	}
	b.WriteString(exec.Error)
	b.WriteString(exec.PartialOutput)
	return b.String()
}
