package preflight

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"kestrel/internal/authorization"
	"kestrel/internal/config"
)

func TestIsLinkLocal(t *testing.T) {
	if !isLinkLocal(net.ParseIP("169.254.10.20")) {
		t.Fatal("169.254.10.20 should be link-local")
	}
	if !isLinkLocal(net.ParseIP("fe80::1")) {
		t.Fatal("fe80::1 should be link-local")
	}
	if isLinkLocal(net.ParseIP("127.0.0.1")) {
		t.Fatal("loopback is not link-local")
	}
	if isLinkLocal(net.ParseIP("10.0.0.1")) {
		t.Fatal("private range is not link-local")
	}
}

func TestDefaultPort(t *testing.T) {
	cases := map[string]string{
		"https://example.com":        "443",
		"http://example.com":         "80",
		"example.com:8443":           "8443",
		"https://example.com:9443/x": "9443",
		"example.com":                "80",
	}
	for in, want := range cases {
		if got := defaultPort(in); got != want {
			t.Errorf("defaultPort(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRun_FailsWithoutConfig(t *testing.T) {
	rep := Run(context.Background(), Options{})
	if rep.OK {
		t.Fatal("expected preflight to fail without a configuration")
	}
}

func TestCheckTarget_BlocksMetadataAndLinkLocal(t *testing.T) {
	// Cloud metadata endpoint: rejected without any dial.
	c := checkTarget(context.Background(), "http://169.254.169.254/latest/meta-data", Options{})
	if c.Status != StatusFail {
		t.Fatalf("metadata target should FAIL, got %s (%s)", c.Status, c.Details)
	}

	// Link-local literal: rejected unless explicitly allowed.
	c = checkTarget(context.Background(), "http://169.254.10.20:8080", Options{})
	if c.Status != StatusFail {
		t.Fatalf("link-local target should FAIL, got %s", c.Status)
	}
}

func TestCheckTarget_ReachableLoopback(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()

	c := checkTarget(context.Background(), "http://"+ln.Addr().String()+"/", Options{Timeout: 2 * time.Second})
	if c.Status != StatusOK {
		t.Fatalf("reachable loopback target should be OK, got %s (%s)", c.Status, c.Details)
	}
}

func TestCheckTarget_Unreachable(t *testing.T) {
	// A loopback port with nothing listening should be a FAIL.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	c := checkTarget(context.Background(), "http://"+addr+"/", Options{Timeout: time.Second})
	if c.Status != StatusFail {
		t.Fatalf("unreachable target should FAIL, got %s", c.Status)
	}
}

func TestCheckCredential(t *testing.T) {
	empty := checkCredential(&config.Config{})
	if empty.Status != StatusWarn {
		t.Fatalf("no credential should warn, got %s", empty.Status)
	}

	cfg := &config.Config{}
	cfg.AI.Channels = map[string]config.AIChannelConfig{"default": {APIKey: "sk-xxx"}}
	if got := checkCredential(cfg); got.Status != StatusOK {
		t.Fatalf("configured channel should be OK, got %s (%s)", got.Status, got.Details)
	}
}

func TestCheckAuthorization(t *testing.T) {
	// No authorization evidence: a warning by default, a blocker when required.
	opts := Options{Targets: []string{"example.com"}}
	if c := checkAuthorization(opts); c.Status != StatusWarn {
		t.Fatalf("missing authorization should warn, got %s", c.Status)
	}
	opts.Authorization = &AuthorizationOptions{Required: true}
	if c := checkAuthorization(opts); c.Status != StatusFail {
		t.Fatalf("required authorization should FAIL when absent, got %s", c.Status)
	}

	now := time.Now().UTC().Truncate(time.Second)
	r, err := authorization.New(authorization.NewOptions{
		AuthorizedBy: "ciso@example.com",
		Targets:      []string{"example.com"},
		ValidFrom:    now.Add(-time.Hour),
		ExpiresAt:    now.Add(24 * time.Hour),
		Now:          now,
	})
	if err != nil {
		t.Fatal(err)
	}
	log := &authorization.Log{Receipts: []*authorization.Receipt{r}}

	c := checkAuthorization(Options{
		Targets:       []string{"example.com"},
		Authorization: &AuthorizationOptions{Log: log},
	})
	if c.Status != StatusOK {
		t.Fatalf("authorized target should be OK, got %s (%s)", c.Status, c.Details)
	}

	// A supplied log that does not cover the run is a failure, not a warning.
	c = checkAuthorization(Options{
		Targets:       []string{"other.example.net"},
		Authorization: &AuthorizationOptions{Log: log},
	})
	if c.Status != StatusFail {
		t.Fatalf("uncovered target should FAIL, got %s (%s)", c.Status, c.Details)
	}

	// Scope drift is a failure too: the authorization covered different bytes.
	c = checkAuthorization(Options{
		Targets:       []string{"example.com"},
		Authorization: &AuthorizationOptions{Log: log, ScopeDigest: strings.Repeat("00", 32)},
	})
	if c.Status != StatusOK {
		t.Fatalf("an unpinned receipt must not fail on a scope digest, got %s", c.Status)
	}
	r2, _ := authorization.New(authorization.NewOptions{
		AuthorizedBy: "ciso@example.com",
		Targets:      []string{"example.com"},
		ScopeDigest:  strings.Repeat("11", 32),
		ValidFrom:    now.Add(-time.Hour),
		ExpiresAt:    now.Add(24 * time.Hour),
		Now:          now,
	})
	log2 := &authorization.Log{Receipts: []*authorization.Receipt{r2}}
	c = checkAuthorization(Options{
		Targets:       []string{"example.com"},
		Authorization: &AuthorizationOptions{Log: log2, ScopeDigest: strings.Repeat("22", 32)},
	})
	if c.Status != StatusFail {
		t.Fatalf("scope drift should FAIL, got %s (%s)", c.Status, c.Details)
	}

	// With no target list, any active receipt makes the engagement authorized.
	c = checkAuthorization(Options{Authorization: &AuthorizationOptions{Log: log}})
	if c.Status != StatusOK {
		t.Fatalf("no-target check should pass with an active receipt, got %s (%s)", c.Status, c.Details)
	}
}
