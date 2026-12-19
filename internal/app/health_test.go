package app

import (
	"encoding/json"
	"strings"
	"testing"

	"kestrel/internal/config"
)

func TestHealthResponseHidesModelInDemo(t *testing.T) {
	cfg := &config.Config{Version: "v9.9.9"}
	cfg.OpenAI.Model = "some-vendor-model-7b"

	raw, err := json.Marshal(healthResponse(cfg, []string{"http-request"}, true))
	if err != nil {
		t.Fatal(err)
	}
	body := string(raw)
	if strings.Contains(body, "some-vendor-model-7b") {
		t.Fatalf("demo health response names the model: %s", body)
	}
	if !strings.Contains(body, `"demo":true`) {
		t.Fatalf("demo health response does not identify itself: %s", body)
	}
	if !strings.Contains(body, "hosted demo model") {
		t.Fatalf("demo health response lacks a neutral provider label: %s", body)
	}
	if strings.Contains(body, `"tools"`) || strings.Contains(body, "http-request") {
		t.Fatalf("demo health response exposes the tool inventory: %s", body)
	}
	if !strings.Contains(body, `"tools_registered":1`) {
		t.Fatalf("demo health response lacks the registered tool count: %s", body)
	}

	// A normal deployment still reports what it runs on, which operators need.
	raw, err = json.Marshal(healthResponse(cfg, []string{"http-request"}, false))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "some-vendor-model-7b") {
		t.Fatalf("non-demo health response lost the provider: %s", raw)
	}
	if !strings.Contains(string(raw), "http-request") {
		t.Fatalf("non-demo health response lost the tool inventory: %s", raw)
	}
	if strings.Contains(string(raw), `"demo":true`) {
		t.Fatalf("non-demo health response claims demo mode: %s", raw)
	}
}
