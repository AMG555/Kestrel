package multiagent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"kestrel/internal/agent"
	"kestrel/internal/config"
	"kestrel/internal/mcp"
	"kestrel/internal/toolguard"

	"go.uber.org/zap"
)

func newWorkerRoutingTestAgent(t *testing.T, cfg *config.Config) *agent.Agent {
	t.Helper()
	logger := zap.NewNop()
	server := mcp.NewServer(logger)
	guard, err := toolguard.NewManager(toolguard.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	server.SetToolGuard(guard)
	return agent.NewAgent(&cfg.OpenAI, &cfg.Agent, server, nil, logger, 5)
}

func TestRunDeepAgentUnknownWorkerChannelFailsBeforeModelBuild(t *testing.T) {
	cfg := &config.Config{}
	cfg.OpenAI = config.OpenAIConfig{Provider: "openai", APIKey: "test-primary", BaseURL: "http://127.0.0.1:1/v1", Model: "primary-model"}
	cfg.AI = config.AIConfig{Channels: map[string]config.AIChannelConfig{
		"alpha": {Provider: "openai", APIKey: "test-alpha", BaseURL: "http://127.0.0.1:1/v1", Model: "alpha-model"},
	}}
	cfg.MultiAgent = config.MultiAgentConfig{
		Orchestration:          "deep",
		WithoutGeneralSubAgent: true,
		EinoSkills:             config.MultiAgentEinoSkillsConfig{Disable: true},
		SubAgents: []config.MultiAgentSubConfig{
			{ID: "recon", Name: "Recon", Instruction: "Enumerate."},
		},
	}
	ag := newWorkerRoutingTestAgent(t, cfg)

	t.Run("unknown rotation channel", func(t *testing.T) {
		ma := cfg.MultiAgent
		ma.WorkerModelRotationChannels = []string{"alpha", "missing-rotation"}
		_, err := RunDeepAgent(context.Background(), cfg, &ma, ag, nil, zap.NewNop(),
			"conv-missing-rotation", "", "hello", nil, nil, nil, "", "", nil, "")
		if err == nil || !strings.Contains(err.Error(), "missing-rotation") {
			t.Fatalf("err = %v, want unknown rotation channel failure", err)
		}
	})

	t.Run("unknown explicit channel", func(t *testing.T) {
		ma := cfg.MultiAgent
		ma.SubAgents = []config.MultiAgentSubConfig{
			{ID: "recon", Name: "Recon", Instruction: "Enumerate.", Channel: "missing-explicit"},
		}
		_, err := RunDeepAgent(context.Background(), cfg, &ma, ag, nil, zap.NewNop(),
			"conv-missing-explicit", "", "hello", nil, nil, nil, "", "", nil, "")
		if err == nil || !strings.Contains(err.Error(), "recon") || !strings.Contains(err.Error(), "missing-explicit") {
			t.Fatalf("err = %v, want unknown explicit channel failure naming worker", err)
		}
	})
}

type workerRouteRequest struct {
	Path  string
	Model string
	Auth  string
}

func TestRunDeepAgentRoutesWorkersToSelectedChannelEndpoints(t *testing.T) {
	type routeServer struct {
		mu         sync.Mutex
		requests   []workerRouteRequest
		primarySeq int
	}
	route := &routeServer{}

	writeSSE := func(w http.ResponseWriter, chunks ...map[string]any) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		for _, chunk := range chunks {
			raw, err := json.Marshal(chunk)
			if err != nil {
				t.Errorf("marshal SSE chunk: %v", err)
				return
			}
			fmt.Fprintf(w, "data: %s\n\n", raw)
		}
		fmt.Fprint(w, "data: [DONE]\n\n")
	}
	sseChunk := func(delta map[string]any, finish any) map[string]any {
		return map[string]any{
			"id":      "chatcmpl-worker-route",
			"object":  "chat.completion.chunk",
			"created": 1,
			"model":   "test",
			"choices": []any{map[string]any{
				"index":         0,
				"delta":         delta,
				"finish_reason": finish,
			}},
		}
	}
	writeText := func(w http.ResponseWriter, text string) {
		writeSSE(w,
			sseChunk(map[string]any{"role": "assistant", "content": text}, nil),
			sseChunk(map[string]any{}, "stop"),
		)
	}
	writeTaskCall := func(w http.ResponseWriter, callID, subagent string) {
		args, err := json.Marshal(map[string]string{
			"subagent_type": subagent,
			"description":   "delegated work for " + subagent,
		})
		if err != nil {
			t.Errorf("marshal task args: %v", err)
			return
		}
		writeSSE(w,
			sseChunk(map[string]any{
				"role": "assistant",
				"tool_calls": []any{map[string]any{
					"index": 0,
					"id":    callID,
					"type":  "function",
					"function": map[string]any{
						"name":      "task",
						"arguments": string(args),
					},
				}},
			}, nil),
			sseChunk(map[string]any{}, "tool_calls"),
		)
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, "/chat/completions") {
			http.NotFound(w, r)
			return
		}
		var body struct {
			Model  string `json:"model"`
			Stream bool   `json:"stream"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode request: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if !body.Stream {
			t.Errorf("expected streaming agent request for %s", r.URL.Path)
		}
		route.mu.Lock()
		route.requests = append(route.requests, workerRouteRequest{
			Path:  r.URL.Path,
			Model: body.Model,
			Auth:  r.Header.Get("Authorization"),
		})
		seq := 0
		if r.URL.Path == "/primary/v1/chat/completions" {
			route.primarySeq++
			seq = route.primarySeq
		}
		route.mu.Unlock()

		switch r.URL.Path {
		case "/primary/v1/chat/completions":
			switch seq {
			case 1:
				writeTaskCall(w, "call-recon", "recon")
			case 2:
				writeTaskCall(w, "call-scanner", "scanner")
			case 3:
				writeTaskCall(w, "call-special", "special")
			default:
				writeText(w, "all done")
			}
		case "/alpha/v1/chat/completions":
			writeText(w, "alpha worker done")
		case "/beta/v1/chat/completions":
			writeText(w, "beta worker done")
		case "/gamma/v1/chat/completions":
			writeText(w, "gamma worker done")
		default:
			t.Errorf("unexpected model endpoint %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	cfg := &config.Config{}
	cfg.OpenAI = config.OpenAIConfig{
		Provider: "openai",
		APIKey:   "test-primary",
		BaseURL:  server.URL + "/primary/v1",
		Model:    "primary-model",
	}
	channels := map[string]config.AIChannelConfig{
		"primary": {Name: "Primary", Provider: "openai", APIKey: "test-primary", BaseURL: server.URL + "/primary/v1", Model: "primary-model"},
		"alpha":   {Name: "Alpha", Provider: "openai", APIKey: "test-alpha", BaseURL: server.URL + "/alpha/v1", Model: "alpha-model"},
		"beta":    {Name: "Beta", Provider: "openai", APIKey: "test-beta", BaseURL: server.URL + "/beta/v1", Model: "beta-model"},
		"gamma":   {Name: "Gamma", Provider: "openai", APIKey: "test-gamma", BaseURL: server.URL + "/gamma/v1", Model: "gamma-model"},
	}
	cfg.AI = config.AIConfig{DefaultChannel: "primary", Channels: channels}
	cfg.MultiAgent = config.MultiAgentConfig{
		Orchestration:               "deep",
		WithoutGeneralSubAgent:      true,
		WorkerModelRotationChannels: []string{" Alpha ", "beta"},
		EinoSkills:                  config.MultiAgentEinoSkillsConfig{Disable: true},
		EinoMiddleware: config.MultiAgentEinoMiddlewareConfig{
			StrictLLM:             true,
			ModelFailoverChannels: []string{"primary"},
		},
		SubAgents: []config.MultiAgentSubConfig{
			{ID: "recon", Name: "Recon", Description: "Recon worker", Instruction: "Enumerate the target."},
			{ID: "scanner", Name: "Scanner", Description: "Scanner worker", Instruction: "Scan the target."},
			{ID: "special", Name: "Special", Description: "Special worker", Instruction: "Check the target.", Channel: "gamma", Model: "gamma-override-model"},
		},
	}
	ag := newWorkerRoutingTestAgent(t, cfg)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	result, err := RunDeepAgent(ctx, cfg, &cfg.MultiAgent, ag, nil, zap.NewNop(),
		"conv-worker-route", "", "run the delegated checks", nil, nil, nil, "", "", nil, "")
	if err != nil {
		t.Fatalf("RunDeepAgent: %v", err)
	}
	if result == nil {
		t.Fatal("RunDeepAgent returned nil result")
	}
	combined := result.Response + "\n" + result.LastAgentTraceOutput
	if !strings.Contains(combined, "all done") {
		t.Fatalf("result did not contain final orchestrator response: response=%q trace=%q", result.Response, result.LastAgentTraceOutput)
	}

	route.mu.Lock()
	requests := append([]workerRouteRequest(nil), route.requests...)
	route.mu.Unlock()

	want := map[string]struct {
		count int
		model string
		auth  string
	}{
		"/primary/v1/chat/completions": {count: 4, model: "primary-model", auth: "Bearer test-primary"},
		"/alpha/v1/chat/completions":   {count: 1, model: "alpha-model", auth: "Bearer test-alpha"},
		"/beta/v1/chat/completions":    {count: 1, model: "beta-model", auth: "Bearer test-beta"},
		"/gamma/v1/chat/completions":   {count: 1, model: "gamma-override-model", auth: "Bearer test-gamma"},
	}
	gotCounts := make(map[string]int)
	for _, req := range requests {
		spec, ok := want[req.Path]
		if !ok {
			t.Fatalf("unexpected request path %s", req.Path)
		}
		gotCounts[req.Path]++
		if req.Model != spec.model {
			t.Fatalf("request to %s used model %q, want %q", req.Path, req.Model, spec.model)
		}
		if req.Auth != spec.auth {
			t.Fatalf("request to %s used auth %q, want %q", req.Path, req.Auth, spec.auth)
		}
	}
	for path, spec := range want {
		if gotCounts[path] != spec.count {
			t.Fatalf("requests to %s = %d, want %d (all requests: %+v)", path, gotCounts[path], spec.count, requests)
		}
	}
	if !reflect.DeepEqual(gotCounts, map[string]int{
		"/primary/v1/chat/completions": 4,
		"/alpha/v1/chat/completions":   1,
		"/beta/v1/chat/completions":    1,
		"/gamma/v1/chat/completions":   1,
	}) {
		t.Fatalf("request counts = %#v", gotCounts)
	}
}
