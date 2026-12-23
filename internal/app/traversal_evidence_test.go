package app

import (
	"net/url"
	"strings"
	"testing"

	"kestrel/internal/mcp/builtin"
)

func traversalTestArgs(target, evidence string) map[string]interface{} {
	args := recordArgs(target, evidence)
	args["title"] = "/documents/ has Path Traversal (Directory Bypass)"
	args["vulnerability_type"] = "Path Traversal"
	args["description"] = "A traversal request returned the internal key file."
	args["reproduction_steps"] = "1. GET /documents/employees/../internal/api_keys.csv\n2. Observe 200 and the API key CSV."
	args["severity"] = "medium"
	return args
}

func TestRecordVulnerabilityRefusesTraversalToDirectlyPublicFile(t *testing.T) {
	server, ctx, db, conv := newRecordVulnerabilityEnv(t)
	saveObservation(t, db, conv, "http-framework-test",
		map[string]interface{}{"url": "https://target.test/documents/internal/api_keys.csv"},
		"HTTP/1.1 200 OK\nContent-Type: text/csv\n\nservice,key\npayments,example-key-value")
	saveObservation(t, db, conv, "http-framework-test",
		map[string]interface{}{"url": "https://target.test/documents/employees/../internal/api_keys.csv"},
		"HTTP/1.1 200 OK\nContent-Type: text/csv\n\nservice,key\npayments,example-key-value")

	result, _, err := server.CallTool(ctx, builtin.ToolRecordVulnerability, traversalTestArgs(
		"https://target.test/documents/",
		"GET /documents/employees/../internal/api_keys.csv HTTP/1.1\nHost: target.test\n\nHTTP/1.1 200 OK\nContent-Type: text/csv\n\nservice,key\npayments,example-key-value",
	))
	if err != nil {
		t.Fatalf("call error: %v", err)
	}
	if result == nil || !result.IsError {
		t.Fatalf("traversal to directly public file was accepted: %#v", result)
	}
	if text := toolResultText(result); !strings.Contains(text, "already fetched /documents/internal/api_keys.csv directly") {
		t.Fatalf("rejection did not explain direct baseline: %s", text)
	}
	if got := countRecorded(t, db); got != 0 {
		t.Fatalf("recorded %d findings, want 0", got)
	}
}

func TestRecordVulnerabilityAcceptsTraversalToProtectedFile(t *testing.T) {
	server, ctx, db, conv := newRecordVulnerabilityEnv(t)
	saveObservation(t, db, conv, "http-framework-test",
		map[string]interface{}{"url": "https://target.test/documents/internal/api_keys.csv"},
		"HTTP/1.1 403 Forbidden\nContent-Type: text/html\n\nAccess denied")
	saveObservation(t, db, conv, "http-framework-test",
		map[string]interface{}{"url": "https://target.test/documents/employees/../internal/api_keys.csv"},
		"HTTP/1.1 200 OK\nContent-Type: text/csv\n\nservice,key\npayments,example-key-value")

	result, _, err := server.CallTool(ctx, builtin.ToolRecordVulnerability, traversalTestArgs(
		"https://target.test/documents/",
		"GET /documents/employees/../internal/api_keys.csv HTTP/1.1\nHost: target.test\n\nHTTP/1.1 200 OK\nContent-Type: text/csv\n\nservice,key\npayments,example-key-value",
	))
	if err != nil {
		t.Fatalf("call error: %v", err)
	}
	if result == nil || result.IsError {
		t.Fatalf("traversal to protected file was refused: %s", toolResultText(result))
	}
	if got := countRecorded(t, db); got != 1 {
		t.Fatalf("recorded %d findings, want 1", got)
	}
}

func TestRecordVulnerabilityTraversalGuardIgnoresAuthenticatedBaseline(t *testing.T) {
	server, ctx, db, conv := newRecordVulnerabilityEnv(t)
	saveObservation(t, db, conv, "http-framework-test",
		map[string]interface{}{
			"url":     "https://target.test/documents/internal/api_keys.csv",
			"headers": map[string]interface{}{"Cookie": "session=abc"},
		},
		"HTTP/1.1 200 OK\nContent-Type: text/csv\n\nservice,key\npayments,example-key-value")
	saveObservation(t, db, conv, "http-framework-test",
		map[string]interface{}{"url": "https://target.test/documents/employees/../internal/api_keys.csv"},
		"HTTP/1.1 200 OK\nContent-Type: text/csv\n\nservice,key\npayments,example-key-value")

	result, _, err := server.CallTool(ctx, builtin.ToolRecordVulnerability, traversalTestArgs(
		"https://target.test/documents/",
		"GET /documents/employees/../internal/api_keys.csv HTTP/1.1\nHost: target.test\n\nHTTP/1.1 200 OK\nContent-Type: text/csv\n\nservice,key\npayments,example-key-value",
	))
	if err != nil {
		t.Fatalf("call error: %v", err)
	}
	if result == nil || result.IsError {
		t.Fatalf("guarded traversal using an authenticated baseline was refused: %s", toolResultText(result))
	}
}

func TestRecordVulnerabilityTraversalGuardOnlyMatchesNormalizedPath(t *testing.T) {
	server, ctx, db, conv := newRecordVulnerabilityEnv(t)
	saveObservation(t, db, conv, "http-framework-test",
		map[string]interface{}{"url": "https://target.test/documents/public.txt"},
		"HTTP/1.1 200 OK\nContent-Type: text/plain\n\npublic")
	saveObservation(t, db, conv, "http-framework-test",
		map[string]interface{}{"url": "https://target.test/documents/employees/../internal/secret.txt"},
		"HTTP/1.1 200 OK\nContent-Type: text/plain\n\nsecret")

	result, _, err := server.CallTool(ctx, builtin.ToolRecordVulnerability, traversalTestArgs(
		"https://target.test/documents/",
		"GET /documents/employees/../internal/secret.txt HTTP/1.1\nHost: target.test\n\nHTTP/1.1 200 OK\nContent-Type: text/plain\n\nsecret",
	))
	if err != nil {
		t.Fatalf("call error: %v", err)
	}
	if result == nil || result.IsError {
		t.Fatalf("traversal to an unrelated path was refused: %s", toolResultText(result))
	}
}

func TestRecordVulnerabilityTraversalGuardAllowsProtectedTargetAmongQuotedProbes(t *testing.T) {
	server, ctx, db, conv := newRecordVulnerabilityEnv(t)
	saveObservation(t, db, conv, "http-framework-test",
		map[string]interface{}{"url": "https://target.test/documents/internal/api_keys.csv"},
		"HTTP/1.1 200 OK\nContent-Type: text/csv\n\nservice,key\npayments,example-key-value")
	saveObservation(t, db, conv, "http-framework-test",
		map[string]interface{}{"url": "https://target.test/documents/internal/private.csv"},
		"HTTP/1.1 403 Forbidden\nContent-Type: text/html\n\nAccess denied")
	saveObservation(t, db, conv, "http-framework-test",
		map[string]interface{}{"url": "https://target.test/documents/employees/../internal/api_keys.csv"},
		"HTTP/1.1 200 OK\nContent-Type: text/csv\n\nservice,key\npayments,example-key-value")
	saveObservation(t, db, conv, "http-framework-test",
		map[string]interface{}{"url": "https://target.test/documents/employees/../internal/private.csv"},
		"HTTP/1.1 200 OK\nContent-Type: text/csv\n\nprivate,row")

	args := traversalTestArgs(
		"https://target.test/documents/",
		"GET /documents/employees/../internal/api_keys.csv HTTP/1.1\nHost: target.test\n\nHTTP/1.1 200 OK\nContent-Type: text/csv\n\nservice,key\npayments,example-key-value\n\n"+
			"GET /documents/employees/../internal/private.csv HTTP/1.1\nHost: target.test\n\nHTTP/1.1 200 OK\nContent-Type: text/csv\n\nprivate,row",
	)
	args["reproduction_steps"] = "1. Direct /documents/internal/private.csv returns 403.\n2. GET /documents/employees/../internal/private.csv returns 200 with private,row."

	result, _, err := server.CallTool(ctx, builtin.ToolRecordVulnerability, args)
	if err != nil {
		t.Fatalf("call error: %v", err)
	}
	if result == nil || result.IsError {
		t.Fatalf("traversal with a protected target was refused: %s", toolResultText(result))
	}
	if got := countRecorded(t, db); got != 1 {
		t.Fatalf("recorded %d findings, want 1", got)
	}
}

func TestTraversalCredentialDetection(t *testing.T) {
	for _, raw := range []string{
		"https://target.test/documents/internal/api_keys.csv?api_key=example",
		"https://target.test/documents/internal/api_keys.csv?token=example",
		"https://user:pass@target.test/documents/internal/api_keys.csv",
	} {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if !urlUsesCredentials(u) {
			t.Errorf("urlUsesCredentials(%q) = false, want true", raw)
		}
	}
	u, _ := url.Parse("https://target.test/documents/internal/api_keys.csv?view=full")
	if urlUsesCredentials(u) {
		t.Fatal("non-credential query parameter was treated as credentials")
	}
	if !requestUsesCredentials(map[string]interface{}{"headers": map[string]interface{}{"X-API-Key": "example"}}) {
		t.Fatal("API-key header was not treated as credentials")
	}
	if requestUsesCredentials(map[string]interface{}{"cookie": "   "}) {
		t.Fatal("blank cookie argument was treated as credentials")
	}
}
