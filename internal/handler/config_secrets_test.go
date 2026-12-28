package handler

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
	"kestrel/internal/config"
)

func TestConfigResponseMasksSecretsAndSavePreservesThem(t *testing.T) {
	cfg := &config.Config{
		OpenAI: config.OpenAIConfig{APIKey: "test-only-main", BaseURL: "http://127.0.0.1", Model: "test"},
		AI: config.AIConfig{Channels: map[string]config.AIChannelConfig{
			"first":  {Name: "first", APIKey: "test-only-first", BaseURL: "http://127.0.0.1"},
			"second": {Name: "second", APIKey: "test-only-second", BaseURL: "http://127.0.0.1"},
		}},
		Robots: config.RobotsConfig{Wecom: config.RobotWecomConfig{Token: "test-only-token", Secret: "test-only-secret", EncodingAESKey: "test-only-aes"}},
	}
	h := &ConfigHandler{config: cfg, logger: zap.NewNop()}
	r := gin.New()
	r.GET("/config", h.GetConfig)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/config", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("get: %d %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "test-only-") {
		t.Fatal("response contains a saved secret")
	}
	if cfg.OpenAI.APIKey != "test-only-main" || cfg.AI.Channels["first"].APIKey != "test-only-first" {
		t.Fatal("GET mutated live secrets")
	}
	var req UpdateConfigRequest
	if err := json.Unmarshal(w.Body.Bytes(), &req); err != nil {
		t.Fatal(err)
	}
	if err := restoreConfigRequestSecrets(&req, cfg); err != nil {
		t.Fatal(err)
	}
	if req.OpenAI.APIKey != cfg.OpenAI.APIKey || req.AI.Channels["second"].APIKey != cfg.AI.Channels["second"].APIKey || req.Robots.Wecom.Secret != cfg.Robots.Wecom.Secret {
		t.Fatal("unchanged save lost secret")
	}
	req.OpenAI.APIKey = "test-only-replacement"
	if err := restoreConfigRequestSecrets(&req, cfg); err != nil {
		t.Fatal(err)
	}
	if req.OpenAI.APIKey != "test-only-replacement" {
		t.Fatal("explicit replacement was ignored")
	}
	req.OpenAI.APIKey = ""
	if err := restoreConfigRequestSecrets(&req, cfg); err != nil {
		t.Fatal(err)
	}
	if req.OpenAI.APIKey != "" {
		t.Fatal("explicit clearing was ignored")
	}
	// Changing the default channel must not copy the old default's secret into it.
	req.OpenAI.APIKey = maskedSecret
	req.AI.DefaultChannel = "second"
	if err := restoreConfigRequestSecrets(&req, cfg); err != nil {
		t.Fatal(err)
	}
	if req.OpenAI.APIKey != "test-only-second" {
		t.Fatal("default channel change selected the old main key")
	}
}

func TestConfigResponseMasksMCPAuthHeaderValueAndSavePreservesIt(t *testing.T) {
	cfg := &config.Config{MCP: config.MCPConfig{
		Enabled:           true,
		Host:              "127.0.0.1",
		Port:              8080,
		AuthHeader:        "X-MCP-Token",
		AuthHeaderValue:   "test-only-mcp-service-secret",
		AllowGlobalAccess: true,
	}}
	h := &ConfigHandler{config: cfg, logger: zap.NewNop()}
	r := gin.New()
	r.GET("/config", h.GetConfig)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/config", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("get: %d %s", w.Code, w.Body.String())
	}
	body := w.Body.String()
	if strings.Contains(body, "test-only-mcp-service-secret") {
		t.Fatal("GET /api/config leaked MCP auth_header_value")
	}
	if !strings.Contains(body, `"AuthHeaderValue":"`+maskedSecret+`"`) {
		t.Fatalf("MCP auth_header_value was not masked in response: %s", body)
	}
	if !strings.Contains(body, `"AuthHeader":"X-MCP-Token"`) {
		t.Fatal("non-secret MCP header name was altered")
	}
	if cfg.MCP.AuthHeaderValue != "test-only-mcp-service-secret" {
		t.Fatal("GET mutated live MCP secret")
	}

	var req UpdateConfigRequest
	if err := json.Unmarshal(w.Body.Bytes(), &req); err != nil {
		t.Fatal(err)
	}
	if req.MCP == nil {
		t.Fatal("masked config omitted MCP section")
	}
	if err := restoreConfigRequestSecrets(&req, cfg); err != nil {
		t.Fatal(err)
	}
	if req.MCP.AuthHeaderValue != cfg.MCP.AuthHeaderValue {
		t.Fatal("unchanged save lost MCP auth_header_value")
	}

	req.MCP.AuthHeaderValue = "test-only-mcp-replacement"
	if err := restoreConfigRequestSecrets(&req, cfg); err != nil {
		t.Fatal(err)
	}
	if req.MCP.AuthHeaderValue != "test-only-mcp-replacement" {
		t.Fatal("explicit MCP secret replacement was ignored")
	}
}

func TestRobotsConfigAPIHidesSecretsAndPreservesThemOnSave(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte("server:\n  host: 127.0.0.1\n  port: 8080\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		MCP: config.MCPConfig{AuthHeaderValue: "test-only-mcp-placeholder"},
		Robots: config.RobotsConfig{
			Wecom:    config.RobotWecomConfig{Enabled: true, Token: "test-only-wecom-token", EncodingAESKey: "test-only-wecom-aes", Secret: "test-only-wecom-secret"},
			Dingtalk: config.RobotDingtalkConfig{Enabled: true, ClientID: "client-id", ClientSecret: "test-only-dingtalk-secret"},
			Lark:     config.RobotLarkConfig{Enabled: true, AppID: "app-id", AppSecret: "test-only-lark-secret", VerifyToken: "test-only-lark-verify"},
			Telegram: config.RobotTelegramConfig{Enabled: true, BotToken: "test-only-telegram-token"},
			Slack:    config.RobotSlackConfig{Enabled: true, BotToken: "test-only-slack-bot", AppToken: "test-only-slack-app"},
			Discord:  config.RobotDiscordConfig{Enabled: true, BotToken: "test-only-discord-token"},
			QQ:       config.RobotQQConfig{Enabled: true, AppID: "qq-app", ClientSecret: "test-only-qq-secret"},
			Wechat:   config.RobotWechatConfig{Enabled: true, BotToken: "test-only-wechat-token"},
		},
	}
	allSecrets := []string{
		cfg.MCP.AuthHeaderValue,
		cfg.Robots.Wecom.Token, cfg.Robots.Wecom.EncodingAESKey, cfg.Robots.Wecom.Secret,
		cfg.Robots.Dingtalk.ClientSecret, cfg.Robots.Lark.AppSecret, cfg.Robots.Lark.VerifyToken,
		cfg.Robots.Telegram.BotToken, cfg.Robots.Slack.BotToken, cfg.Robots.Slack.AppToken,
		cfg.Robots.Discord.BotToken, cfg.Robots.QQ.ClientSecret, cfg.Robots.Wechat.BotToken,
	}
	h := &ConfigHandler{configPath: path, config: cfg, logger: zap.NewNop()}
	r := gin.New()
	r.GET("/robots/config", h.GetRobotsConfig)
	r.PUT("/robots/config", h.UpdateRobotsConfig)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/robots/config", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("get robots config: %d %s", w.Code, w.Body.String())
	}
	body := w.Body.String()
	for _, secret := range allSecrets {
		if strings.Contains(body, secret) {
			t.Fatalf("GET /api/robots/config leaked %q", secret)
		}
	}
	if !strings.Contains(body, `"secret":"`+maskedSecret+`"`) || !strings.Contains(body, `"bot_token":"`+maskedSecret+`"`) {
		t.Fatalf("robot credentials were not masked: %s", body)
	}

	put := func(payload config.RobotsConfig) *httptest.ResponseRecorder {
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPut, "/robots/config", bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(w, req)
		return w
	}

	// Round-trip the masked GET response; the stored secrets must be restored
	// in memory and on disk while the response stays masked.
	var roundTrip config.RobotsConfig
	if err := json.Unmarshal(w.Body.Bytes(), &roundTrip); err != nil {
		t.Fatal(err)
	}
	w = put(roundTrip)
	if w.Code != http.StatusOK {
		t.Fatalf("put masked robots config: %d %s", w.Code, w.Body.String())
	}
	for _, secret := range allSecrets {
		if strings.Contains(w.Body.String(), secret) {
			t.Fatalf("PUT /api/robots/config echoed %q", secret)
		}
	}
	if cfg.Robots.Wecom.Secret != "test-only-wecom-secret" || cfg.Robots.Telegram.BotToken != "test-only-telegram-token" || cfg.Robots.Slack.AppToken != "test-only-slack-app" {
		t.Fatal("masked round-trip lost a stored robot secret")
	}
	saved, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"test-only-wecom-secret", "test-only-telegram-token", "test-only-slack-app"} {
		if !strings.Contains(string(saved), secret) {
			t.Fatalf("saved robots config lost %q", secret)
		}
	}

	// An explicit replacement is accepted, and clearing a secret is allowed.
	roundTrip.Wecom.Secret = "test-only-replaced-wecom-secret"
	roundTrip.Slack.AppToken = ""
	w = put(roundTrip)
	if w.Code != http.StatusOK {
		t.Fatalf("put replaced robots config: %d %s", w.Code, w.Body.String())
	}
	if cfg.Robots.Wecom.Secret != "test-only-replaced-wecom-secret" || cfg.Robots.Slack.AppToken != "" {
		t.Fatal("explicit replacement/clear was not applied")
	}
	if strings.Contains(w.Body.String(), "test-only-replaced-wecom-secret") {
		t.Fatal("PUT /api/robots/config echoed replaced secret")
	}
}

func TestRobotsConfigAPIValidatesWecomAndServiceAccount(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte("server:\n  host: 127.0.0.1\n  port: 8080\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Robots: config.RobotsConfig{
		Wecom: config.RobotWecomConfig{Enabled: true, Token: "test-only-wecom-token"},
	}}
	h := &ConfigHandler{configPath: path, config: cfg, logger: zap.NewNop()}
	r := gin.New()
	r.PUT("/robots/config", h.UpdateRobotsConfig)
	put := func(body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPut, "/robots/config", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(w, req)
		return w
	}

	if w := put(`{"wecom":{"enabled":true,"token":""}}`); w.Code != http.StatusBadRequest {
		t.Fatalf("enabled WeCom without token: got %d %s", w.Code, w.Body.String())
	}
	if cfg.Robots.Wecom.Token != "test-only-wecom-token" {
		t.Fatal("rejected WeCom update mutated live config")
	}
	if w := put(`{"lark":{"enabled":true,"app_id":"id","app_secret":"secret","auth":{"mode":"service_account","service_user_id":"admin","allowed_external_users":[]}}}`); w.Code != http.StatusBadRequest {
		t.Fatalf("service_account without allowlist: got %d %s", w.Code, w.Body.String())
	}
	if w := put(`{"lark":{"enabled":true,"app_id":"id","app_secret":"secret","auth":{"mode":"service_account","service_user_id":"admin","allowed_external_users":["*"]}}}`); w.Code != http.StatusBadRequest {
		t.Fatalf("service_account wildcard allowlist: got %d %s", w.Code, w.Body.String())
	}
	if w := put(`{"lark":{"enabled":true,"app_id":"id","app_secret":"secret","auth":{"mode":"bogus"}}}`); w.Code != http.StatusBadRequest {
		t.Fatalf("unknown robot auth mode: got %d %s", w.Code, w.Body.String())
	}
}

func TestModelListUsesSavedChannelSecretWithoutEcho(t *testing.T) {
	var requests int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.Header.Get("Authorization") != "Bearer test-only-upstream" {
			t.Error("masked key reached upstream")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[{"id":"test-model"}]}`))
	}))
	defer srv.Close()
	h := &ConfigHandler{config: &config.Config{AI: config.AIConfig{Channels: map[string]config.AIChannelConfig{"saved": {APIKey: "test-only-upstream", BaseURL: srv.URL}}}}}
	r := gin.New()
	r.POST("/models", h.ListModels)
	w := httptest.NewRecorder()
	raw, _ := json.Marshal(ListModelsRequest{BaseURL: srv.URL, APIKey: maskedSecret, ChannelID: "saved"})
	req := httptest.NewRequest(http.MethodPost, "/models", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK || requests != 1 || strings.Contains(w.Body.String(), "test-only-upstream") {
		t.Fatalf("model request: %d requests=%d", w.Code, requests)
	}
}

func TestMaskedProbeUsesSelectedChannelAndRejectsAmbiguousKey(t *testing.T) {
	h := &ConfigHandler{config: &config.Config{AI: config.AIConfig{Channels: map[string]config.AIChannelConfig{
		"one": {APIKey: "test-one", BaseURL: "http://127.0.0.1"},
		"two": {APIKey: "test-two", BaseURL: "http://127.0.0.1"},
	}}}}
	if key, err := h.resolveProbeSecret(maskedSecret, "two", "http://127.0.0.1", ""); err != nil || key != "test-two" {
		t.Fatalf("selected resolution failed: %v", err)
	}
	if _, err := h.resolveProbeSecret(maskedSecret, "", "http://127.0.0.1", ""); err == nil {
		t.Fatal("ambiguous key was selected")
	}
	if _, err := h.resolveProbeSecret(maskedSecret, "missing", "http://127.0.0.1", ""); err == nil {
		t.Fatal("missing channel accepted")
	}
	if key, err := h.resolveProbeSecret("test-new", "missing", "http://127.0.0.1", ""); err != nil || key != "test-new" {
		t.Fatal("new credential rejected")
	}
}

func TestConfigMaskCannotBeSavedAsNewChannelCredential(t *testing.T) {
	cfg := &config.Config{}
	req := UpdateConfigRequest{AI: &config.AIConfig{Channels: map[string]config.AIChannelConfig{"new": {APIKey: maskedSecret}}}}
	if restoreConfigRequestSecrets(&req, cfg) == nil {
		t.Fatal("mask accepted for new channel")
	}
}
