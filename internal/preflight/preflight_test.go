package preflight

import (
	"context"
	"net"
	"os"
	"path/filepath"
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

func writeSpec(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "openapi.yaml")
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCheckAPISpecs_ResolvesAndCollectsTargets(t *testing.T) {
	path := writeSpec(t, "openapi: 3.0.3\ninfo:\n  title: Pay API\nservers:\n  - url: https://api.example.com/v1\n")

	declared, checks := checkAPISpecs([]string{path})
	if len(checks) != 1 || checks[0].Status != StatusOK {
		t.Fatalf("checks = %+v, want one OK", checks)
	}
	if len(declared) != 1 || declared[0] != "https://api.example.com/v1" {
		t.Fatalf("declared = %v, want the server URL", declared)
	}
}

func TestCheckAPISpecs_UnreadableIsFail(t *testing.T) {
	_, checks := checkAPISpecs([]string{filepath.Join(t.TempDir(), "missing.yaml")})
	if len(checks) != 1 || checks[0].Status != StatusFail {
		t.Fatalf("an unreadable spec must FAIL, got %+v", checks)
	}
}

func TestCheckAPISpecs_NoAbsoluteBaseURLIsFail(t *testing.T) {
	// A relative-only spec declares nothing usable; ingesting it and testing an
	// empty surface would be silent under-scoping, so it must FAIL.
	path := writeSpec(t, "openapi: 3.0.0\nservers:\n  - url: /api\n")
	declared, checks := checkAPISpecs([]string{path})
	if len(checks) != 1 || checks[0].Status != StatusFail {
		t.Fatalf("a spec with no absolute base URL must FAIL, got %+v", checks)
	}
	if len(declared) != 0 {
		t.Fatalf("nothing should be declared, got %v", declared)
	}
}

func TestCheckAPISpecs_PartialResolveWarns(t *testing.T) {
	path := writeSpec(t, "openapi: 3.0.0\nservers:\n  - url: https://api.example.com\n  - url: /relative\n")
	declared, checks := checkAPISpecs([]string{path})
	if len(checks) != 1 || checks[0].Status != StatusWarn {
		t.Fatalf("a partially resolvable spec should WARN, got %+v", checks)
	}
	if len(declared) != 1 || declared[0] != "https://api.example.com" {
		t.Fatalf("the resolvable base URL should still be declared, got %v", declared)
	}
	if !strings.Contains(checks[0].Details, "/relative") {
		t.Fatalf("the warning should name the unresolved URL, got %q", checks[0].Details)
	}
}

func TestCheckAPISpecs_PostmanCollection(t *testing.T) {
	dir := t.TempDir()
	resolved := filepath.Join(dir, "collection.postman_collection.json")
	body := `{"info":{"name":"Postman API","version":"2.1","schema":"https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},"variable":[{"key":"baseUrl","value":"https://postman-user:postman-pass@api.example.com/v1"}],"item":[{"name":"Pets","request":{"method":"GET","url":"{{baseUrl}}/pets"}}]}`
	if err := os.WriteFile(resolved, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	declared, checks := checkAPISpecs([]string{resolved})
	if len(checks) != 1 || checks[0].Status != StatusOK {
		t.Fatalf("checks = %+v, want one OK", checks)
	}
	if len(declared) != 1 || declared[0] != "https://api.example.com/v1" {
		t.Fatalf("declared = %v, want sanitized Postman base URL", declared)
	}
	if strings.Contains(checks[0].Details, "postman-user") || strings.Contains(checks[0].Details, "postman-pass") {
		t.Fatalf("Postman check leaked URL credentials: %q", checks[0].Details)
	}

	partial := filepath.Join(dir, "partial.postman_collection.json")
	body = `{"info":{"name":"Partial","schema":"https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},"item":[{"name":"A","request":{"method":"GET","url":"https://api.example.com/a"}},{"name":"B","request":{"method":"GET","url":"{{unknownBase}}/b"}}]}`
	if err := os.WriteFile(partial, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	declared, checks = checkAPISpecs([]string{partial})
	if len(checks) != 1 || checks[0].Status != StatusWarn || !strings.Contains(checks[0].Details, "{{unknownBase}}") {
		t.Fatalf("partial Postman checks = %+v, want warning naming unresolved variable", checks)
	}
	if len(declared) != 1 || declared[0] != "https://api.example.com" {
		t.Fatalf("partial Postman declared = %v, want resolvable base only", declared)
	}

	old := filepath.Join(dir, "old.postman_collection.json")
	if err := os.WriteFile(old, []byte(`{"info":{"name":"Old","schema":"https://schema.getpostman.com/json/collection/v2.0.0/collection.json"},"item":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	_, checks = checkAPISpecs([]string{old})
	if len(checks) != 1 || checks[0].Status != StatusFail || !strings.Contains(checks[0].Details, "unsupported Postman collection schema") {
		t.Fatalf("unsupported Postman checks = %+v, want explicit failure", checks)
	}
}

func TestCheckAPISpecs_DeduplicatesAcrossFiles(t *testing.T) {
	a := writeSpec(t, "openapi: 3.0.0\nservers:\n  - url: https://api.example.com\n")
	b := writeSpec(t, "openapi: 3.0.0\nservers:\n  - url: https://api.example.com\n")
	declared, _ := checkAPISpecs([]string{a, b})
	if len(declared) != 1 {
		t.Fatalf("declared = %v, want one deduplicated URL", declared)
	}
}

func TestMergeTargets(t *testing.T) {
	got := mergeTargets([]string{"a", " b ", "", "c"}, []string{"c", "d"})
	want := []string{"a", "b", "c", "d"}
	if len(got) != len(want) {
		t.Fatalf("mergeTargets = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("mergeTargets = %v, want %v", got, want)
		}
	}
}

// TestRun_IngestsSpecTargetsIntoAuthorization is the wiring invariant: the base
// URLs a specification declares are authorized exactly like hand-typed targets,
// so a receipt that does not cover a declared base URL fails the run.
func TestRun_IngestsSpecTargetsIntoAuthorization(t *testing.T) {
	path := writeSpec(t, "openapi: 3.0.0\nservers:\n  - url: https://declared.example.net/api\n")

	now := time.Now().UTC().Truncate(time.Second)
	r, err := authorization.New(authorization.NewOptions{
		AuthorizedBy: "ciso@example.com",
		Targets:      []string{"declared.example.net"},
		ValidFrom:    now.Add(-time.Hour),
		ExpiresAt:    now.Add(24 * time.Hour),
		Now:          now,
	})
	if err != nil {
		t.Fatal(err)
	}
	log := &authorization.Log{Receipts: []*authorization.Receipt{r}}

	rep := Run(context.Background(), Options{
		SpecFiles:     []string{path},
		Authorization: &AuthorizationOptions{Log: log},
	})
	for _, c := range rep.Checks {
		if c.Name != "Authorization" {
			continue
		}
		if c.Status != StatusOK {
			t.Fatalf("a receipt covering the declared base URL should authorize the run, got %s (%s)", c.Status, c.Details)
		}
		return
	}
	t.Fatal("no authorization check was produced")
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
