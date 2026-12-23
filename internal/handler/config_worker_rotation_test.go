package handler

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
	"gopkg.in/yaml.v3"
	"kestrel/internal/config"
)

func workerRotationTestConfig() *config.Config {
	return &config.Config{
		OpenAI: config.OpenAIConfig{Provider: "openai", BaseURL: "http://127.0.0.1/v1", APIKey: "test-primary", Model: "primary-model"},
		AI: config.AIConfig{
			DefaultChannel: "primary",
			Channels: map[string]config.AIChannelConfig{
				"primary": {Provider: "openai", BaseURL: "http://127.0.0.1/v1", APIKey: "test-primary", Model: "primary-model"},
				"backup":  {Provider: "openai", BaseURL: "http://127.0.0.2/v1", APIKey: "test-backup", Model: "backup-model"},
			},
		},
		MultiAgent: config.MultiAgentConfig{
			WorkerModelRotationChannels: []string{"primary"},
		},
	}
}

func writeWorkerRotationTestConfig(t *testing.T, dir string) string {
	t.Helper()
	path := filepath.Join(dir, "config.yaml")
	raw, err := yaml.Marshal(map[string]any{
		"server": map[string]any{"host": "127.0.0.1", "port": 8080},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestGetConfigReturnsWorkerModelRotationChannels(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cfg := workerRotationTestConfig()
	cfg.MultiAgent.WorkerModelRotationChannels = []string{"primary", "backup"}
	h := &ConfigHandler{config: cfg, logger: zap.NewNop()}
	r := gin.New()
	r.GET("/config", h.GetConfig)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/config", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("get: %d %s", w.Code, w.Body.String())
	}
	var resp struct {
		MultiAgent struct {
			WorkerModelRotationChannels []string `json:"worker_model_rotation_channels"`
		} `json:"multi_agent"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	want := []string{"primary", "backup"}
	if !reflect.DeepEqual(resp.MultiAgent.WorkerModelRotationChannels, want) {
		t.Fatalf("worker_model_rotation_channels response = %#v, want %#v", resp.MultiAgent.WorkerModelRotationChannels, want)
	}
}

func TestUpdateConfigWorkerModelRotationChannelsNormalizesValidatesAndPersists(t *testing.T) {
	gin.SetMode(gin.TestMode)
	dir := t.TempDir()
	path := writeWorkerRotationTestConfig(t, dir)
	cfg := workerRotationTestConfig()
	h := &ConfigHandler{configPath: path, config: cfg, logger: zap.NewNop()}
	r := gin.New()
	r.PUT("/config", h.UpdateConfig)

	send := func(body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPut, "/config", bytes.NewBufferString(body))
		req.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(w, req)
		return w
	}

	// Successful update normalizes, trims, drops blanks and de-duplicates.
	w := send(`{"multi_agent":{"enabled":true,"worker_model_rotation_channels":[" Backup ","primary","backup",""]}}`)
	if w.Code != http.StatusOK {
		t.Fatalf("update: %d %s", w.Code, w.Body.String())
	}
	want := []string{"backup", "primary"}
	if !reflect.DeepEqual(cfg.MultiAgent.WorkerModelRotationChannels, want) {
		t.Fatalf("in-memory rotation = %#v, want %#v", cfg.MultiAgent.WorkerModelRotationChannels, want)
	}
	saved, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		MultiAgent struct {
			WorkerModelRotationChannels []string `yaml:"worker_model_rotation_channels"`
		} `yaml:"multi_agent"`
	}
	if err := yaml.Unmarshal(saved, &doc); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(doc.MultiAgent.WorkerModelRotationChannels, want) {
		t.Fatalf("persisted rotation = %#v, want %#v\n%s", doc.MultiAgent.WorkerModelRotationChannels, want, saved)
	}

	// Unknown rotation channel fails closed and leaves memory/file untouched.
	beforeFile, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	beforeCfg := append([]string(nil), cfg.MultiAgent.WorkerModelRotationChannels...)
	w = send(`{"multi_agent":{"enabled":true,"worker_model_rotation_channels":["primary","missing"]}}`)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("unknown channel update = %d %s, want 400", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "missing") || !strings.Contains(w.Body.String(), "worker_model_rotation_channels") {
		t.Fatalf("error body = %s", w.Body.String())
	}
	if !reflect.DeepEqual(cfg.MultiAgent.WorkerModelRotationChannels, beforeCfg) {
		t.Fatalf("rejected update mutated rotation: %#v", cfg.MultiAgent.WorkerModelRotationChannels)
	}
	afterFile, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(beforeFile, afterFile) {
		t.Fatal("rejected update changed config file")
	}

	// Empty array clears rotation (default off).
	w = send(`{"multi_agent":{"enabled":true,"worker_model_rotation_channels":[]}}`)
	if w.Code != http.StatusOK {
		t.Fatalf("clear: %d %s", w.Code, w.Body.String())
	}
	if len(cfg.MultiAgent.WorkerModelRotationChannels) != 0 {
		t.Fatalf("clear left rotation = %#v", cfg.MultiAgent.WorkerModelRotationChannels)
	}
}

func TestUpdateConfigWorkerRotationValidatesAgainstUpdatedAIConfig(t *testing.T) {
	gin.SetMode(gin.TestMode)
	dir := t.TempDir()
	path := writeWorkerRotationTestConfig(t, dir)
	cfg := workerRotationTestConfig()
	h := &ConfigHandler{configPath: path, config: cfg, logger: zap.NewNop()}
	r := gin.New()
	r.PUT("/config", h.UpdateConfig)

	body := `{
		"ai": {
			"default_channel": "primary",
			"channels": {
				"primary": {"provider":"openai","base_url":"http://127.0.0.1/v1","api_key":"test-primary","model":"primary-model"},
				"fresh": {"provider":"openai","base_url":"http://127.0.0.3/v1","api_key":"test-fresh","model":"fresh-model"}
			}
		},
		"multi_agent": {"enabled":true,"worker_model_rotation_channels":[" FRESH "]}
	}`
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPut, "/config", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("update: %d %s", w.Code, w.Body.String())
	}
	if got := cfg.MultiAgent.WorkerModelRotationChannels; !reflect.DeepEqual(got, []string{"fresh"}) {
		t.Fatalf("rotation = %#v, want [fresh]", got)
	}
}

func TestUpdateConfigRejectsAIConfigUpdateThatOrphansWorkerRotation(t *testing.T) {
	gin.SetMode(gin.TestMode)
	dir := t.TempDir()
	path := writeWorkerRotationTestConfig(t, dir)
	cfg := workerRotationTestConfig()
	cfg.MultiAgent.WorkerModelRotationChannels = []string{"primary", "backup"}
	h := &ConfigHandler{configPath: path, config: cfg, logger: zap.NewNop()}
	r := gin.New()
	r.PUT("/config", h.UpdateConfig)

	beforeFile, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	body := `{
		"ai": {
			"default_channel": "primary",
			"channels": {
				"primary": {"provider":"openai","base_url":"http://127.0.0.1/v1","api_key":"test-primary","model":"primary-model"}
			}
		}
	}`
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPut, "/config", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("orphaning AI update = %d %s, want 400", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "backup") || !strings.Contains(w.Body.String(), "worker_model_rotation_channels") {
		t.Fatalf("error body = %s", w.Body.String())
	}
	if len(cfg.AI.Channels) != 2 {
		t.Fatalf("rejected update mutated in-memory AI channels: %+v", cfg.AI.Channels)
	}
	if !reflect.DeepEqual(cfg.MultiAgent.WorkerModelRotationChannels, []string{"primary", "backup"}) {
		t.Fatalf("rejected update mutated rotation: %#v", cfg.MultiAgent.WorkerModelRotationChannels)
	}
	afterFile, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(beforeFile, afterFile) {
		t.Fatal("rejected update changed config file")
	}

	// Clearing rotation in the same request allows removing the channel.
	body = `{
		"ai": {
			"default_channel": "primary",
			"channels": {
				"primary": {"provider":"openai","base_url":"http://127.0.0.1/v1","api_key":"test-primary","model":"primary-model"}
			}
		},
		"multi_agent": {"enabled":true,"worker_model_rotation_channels":[]}
	}`
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPut, "/config", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("clear rotation with AI update = %d %s", w.Code, w.Body.String())
	}
	if len(cfg.AI.Channels) != 1 || len(cfg.MultiAgent.WorkerModelRotationChannels) != 0 {
		t.Fatalf("after combined update: channels=%d rotation=%#v", len(cfg.AI.Channels), cfg.MultiAgent.WorkerModelRotationChannels)
	}
}
