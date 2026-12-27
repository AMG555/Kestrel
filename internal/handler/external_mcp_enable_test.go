package handler

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestExternalMCPHandlerHonorsExplicitEnableFalseInJSON(t *testing.T) {
	router, handler, configPath := setupTestRouter()
	defer cleanupTestConfig(configPath)

	body := []byte(`{"config":{"command":"python3","external_mcp_enable":false}}`)
	req := httptest.NewRequest(http.MethodPut, "/api/external-mcp/disabled-json", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", w.Code, w.Body.String())
	}

	cfg, ok := handler.manager.GetConfigs()["disabled-json"]
	if !ok {
		t.Fatal("server config was not stored")
	}
	if cfg.ExternalMCPEnable {
		t.Fatal("explicit external_mcp_enable: false in JSON was overwritten to true")
	}
}
