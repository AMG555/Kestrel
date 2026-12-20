package app

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kestrel/internal/config"
	"kestrel/internal/demoguard"
	"kestrel/internal/logger"
	"kestrel/internal/mitm"
	"kestrel/internal/traffic"
)

func mitmTestConfig(t *testing.T) *config.Config {
	t.Helper()
	dir := t.TempDir()
	cfg := &config.Config{}
	cfg.Server.Host = "127.0.0.1"
	cfg.Server.Port = 18080
	cfg.Database.Path = filepath.Join(dir, "kestrel.db")
	cfg.Auth.JWTSecret = "test-secret-that-is-long-enough-for-jwt-signing-123456"
	cfg.MITM.Enabled = true
	cfg.MITM.CADir = filepath.Join(dir, "mitm-ca")
	cfg.MITM.ListenAddr = "127.0.0.1:0"
	cfg.MITM.AllowedHosts = []string{"example.com"}
	cfg.MITM.AllowPrivate = false
	return cfg
}

func TestAppRefusesMITMInHostedDemoBeforeInitialization(t *testing.T) {
	demoguard.SetGlobal(demoguard.New(demoguard.Config{Enabled: true}))
	defer demoguard.SetGlobal(nil)
	cfg := mitmTestConfig(t)
	log := logger.New("error", filepath.Join(t.TempDir(), "app.log"))
	defer log.Close()
	if app, err := New(cfg, log, ""); !errors.Is(err, mitm.ErrDemoDisabled) {
		if app != nil {
			app.Shutdown()
		}
		t.Fatalf("New with MITM in demo mode = %v, want ErrDemoDisabled", err)
	}
}

func TestAppStartsAndStopsEnabledMITMProxy(t *testing.T) {
	demoguard.SetGlobal(nil)
	cfg := mitmTestConfig(t)
	cfg.MITM.AllowedHosts = []string{"127.0.0.1"}
	cfg.MITM.AllowPrivate = true
	log := logger.New("error", filepath.Join(t.TempDir(), "app.log"))
	defer log.Close()
	app, err := New(cfg, log, "")
	if err != nil {
		t.Fatalf("New with enabled MITM: %v", err)
	}
	if app.mitmServer == nil || app.mitmHandler == nil {
		app.Shutdown()
		t.Fatal("enabled MITM did not wire server and handler")
	}
	status := app.mitmServer.Status()
	if !status.Running || !strings.HasPrefix(status.Addr, "127.0.0.1:") {
		app.Shutdown()
		t.Fatalf("MITM status after startup = %+v", status)
	}
	if !strings.Contains(string(app.mitmServer.CertPEM()), "BEGIN CERTIFICATE") {
		app.Shutdown()
		t.Fatal("MITM CA certificate was not generated")
	}

	// Exercise the proxy through the App's own traffic store: a plain proxied
	// request is recorded with source "mitm" and redacted URL.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "app-mitm-ok")
	}))
	defer upstream.Close()
	proxyURL, _ := url.Parse("http://" + app.mitmServer.Addr())
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, upstream.URL+"/app?token=app-secret", nil)
	if err != nil {
		app.Shutdown()
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		app.Shutdown()
		t.Fatalf("request through app MITM proxy: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "app-mitm-ok" {
		app.Shutdown()
		t.Fatalf("proxied response = %d %q", resp.StatusCode, body)
	}
	var stored []*traffic.Exchange
	deadline := time.Now().Add(3 * time.Second)
	for {
		stored, err = app.trafficStore.List(context.Background(), traffic.Filter{Source: "mitm"})
		if err != nil {
			app.Shutdown()
			t.Fatalf("list mitm traffic: %v", err)
		}
		if len(stored) == 1 || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(stored) != 1 {
		app.Shutdown()
		t.Fatalf("stored mitm traffic = %d, want 1", len(stored))
	}
	if stored[0].Source != "mitm" || strings.Contains(stored[0].URL, "app-secret") {
		app.Shutdown()
		t.Fatalf("stored mitm exchange = %+v", stored[0])
	}

	app.Shutdown()
	if app.mitmServer.Status().Running {
		t.Fatal("MITM proxy still running after Shutdown")
	}
}
