package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"kestrel/internal/config"
	"kestrel/internal/demoguard"
	"kestrel/internal/mitm"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

func mitmRouter(h *MITMHandler) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.GET("/mitm/status", h.Status)
	r.GET("/mitm/ca.crt", h.CA)
	return r
}

func TestMITMHandlerDisabledAndDemoRefused(t *testing.T) {
	demoguard.SetGlobal(nil)
	h := NewMITMHandler(nil, &config.Config{}, zap.NewNop())
	router := mitmRouter(h)

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/mitm/status", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"enabled":false`) {
		t.Fatalf("disabled status = %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/mitm/ca.crt", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("disabled CA status = %d, want 403", rec.Code)
	}

	// Demo mode refuses both endpoints even if the handler is configured enabled.
	demoguard.SetGlobal(demoguard.New(demoguard.Config{Enabled: true}))
	defer demoguard.SetGlobal(nil)
	cfg := &config.Config{}
	cfg.MITM.Enabled = true
	h = NewMITMHandler(nil, cfg, zap.NewNop())
	router = mitmRouter(h)
	for _, path := range []string{"/mitm/status", "/mitm/ca.crt"} {
		rec = httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"demo":true`) {
			t.Fatalf("demo %s = %d %s", path, rec.Code, rec.Body.String())
		}
	}
}

func TestMITMHandlerStatusAndPublicCAOnly(t *testing.T) {
	demoguard.SetGlobal(nil)
	caDir := t.TempDir()
	server, err := mitm.New(mitm.Config{
		CADir:        caDir,
		ListenAddr:   "127.0.0.1:0",
		AllowedHosts: []string{"example.com"},
	}, mitm.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.Close)

	cfg := &config.Config{}
	cfg.MITM.Enabled = true
	router := mitmRouter(NewMITMHandler(server, cfg, zap.NewNop()))

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/mitm/status", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status code = %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, `"enabled":true`) || !strings.Contains(body, `"running":true`) ||
		!strings.Contains(body, `"allowed_hosts":["example.com"]`) {
		t.Fatalf("status response = %s", body)
	}
	if strings.Contains(body, "PRIVATE KEY") || strings.Contains(body, "kestrel-mitm-ca.key") {
		t.Fatalf("status response leaks private key info: %s", body)
	}
	var parsed struct {
		Enabled bool `json:"enabled"`
		CA      struct {
			CADir       string `json:"ca_dir"`
			CertPath    string `json:"cert_path"`
			Fingerprint string `json:"fingerprint_sha256"`
		} `json:"ca"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &parsed); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	if !parsed.Enabled || parsed.CA.Fingerprint == "" || !strings.HasSuffix(parsed.CA.CertPath, "kestrel-mitm-ca.crt") {
		t.Fatalf("status parsed = %+v", parsed)
	}

	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/mitm/ca.crt", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("CA endpoint code = %d: %s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "pem") {
		t.Fatalf("CA content type = %q", ct)
	}
	if !strings.Contains(rec.Body.String(), "BEGIN CERTIFICATE") || strings.Contains(rec.Body.String(), "PRIVATE KEY") {
		t.Fatalf("CA endpoint returned unexpected body: %s", rec.Body.String())
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("CA Cache-Control = %q, want no-store", cc)
	}

	// An enabled config with no server reports unavailable rather than 200.
	rec = httptest.NewRecorder()
	mitmRouter(NewMITMHandler(nil, cfg, zap.NewNop())).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/mitm/ca.crt", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("missing server CA status = %d, want 403", rec.Code)
	}
}
