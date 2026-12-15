package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"kestrel/internal/clierr"
	"kestrel/internal/config"
	"kestrel/internal/webhook"
)

func TestRunNotifyShowDisabled(t *testing.T) {
	cfg := &config.Config{}
	var out bytes.Buffer
	if err := runNotifyCommand(&out, notifyCommandOptions{Action: "show"}, cfg); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "not configured") {
		t.Fatalf("show output = %s", out.String())
	}
}

func TestRunNotifyShowMaskedAndSigned(t *testing.T) {
	cfg := &config.Config{}
	cfg.Security.WebhookURL = "https://hooks.example.com/x?token=abc"
	cfg.Security.WebhookSecret = "s3cret"
	var out bytes.Buffer
	if err := runNotifyCommand(&out, notifyCommandOptions{Action: "show", JSON: true}, cfg); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "abc") {
		t.Fatalf("notify show leaked a query secret: %s", out.String())
	}
	if !strings.Contains(out.String(), "\"signed\": true") {
		t.Fatalf("notify show did not report the signing state: %s", out.String())
	}
}

func TestRunNotifyTestDeliversSigned(t *testing.T) {
	var sig string
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		sig = r.Header.Get(webhook.SignatureHeader)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cfg := &config.Config{}
	cfg.Security.WebhookURL = srv.URL
	cfg.Security.WebhookSecret = "s3cret"
	cfg.Security.WebhookAllowPrivate = true

	var out bytes.Buffer
	if err := runNotifyCommand(&out, notifyCommandOptions{Action: "test"}, cfg); err != nil {
		t.Fatalf("test: %v (%s)", err, out.String())
	}
	if hits != 1 {
		t.Fatalf("test delivered %d times, want 1", hits)
	}
	if !strings.HasPrefix(sig, "sha256=") {
		t.Fatalf("test delivery was not signed (header %q)", sig)
	}
	if !strings.Contains(out.String(), "delivered") {
		t.Fatalf("output = %s", out.String())
	}
}

func TestRunNotifyTestWithoutWebhookIsConfigError(t *testing.T) {
	cfg := &config.Config{}
	var out bytes.Buffer
	err := runNotifyCommand(&out, notifyCommandOptions{Action: "test"}, cfg)
	if err == nil || clierr.CodeOf(err) != clierr.CodeConfig {
		t.Fatalf("err = %v, want a config error", err)
	}
}

func TestRunNotifyUnknownActionIsUsage(t *testing.T) {
	cfg := &config.Config{}
	var out bytes.Buffer
	err := runNotifyCommand(&out, notifyCommandOptions{Action: "frobnicate"}, cfg)
	if err == nil || clierr.CodeOf(err) != clierr.CodeUsage {
		t.Fatalf("err = %v, want a usage error", err)
	}
}
