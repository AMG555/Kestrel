package mcp

import (
	"testing"

	"kestrel/internal/toolguard"
)

func TestCommandScopeBlockedResult(t *testing.T) {
	policy := &toolguard.ScopeFilePolicy{
		FailClosed:         true,
		BlockCloudMetadata: true,
		InScopeDomains:     []string{"in.example.com"},
	}
	toolguard.SetGlobalEgressGuard(toolguard.NewEgressGuard(policy))
	defer toolguard.SetGlobalEgressGuard(nil)

	blocked := commandScopeBlockedResult("nmap", map[string]interface{}{"target": "10.10.10.10"})
	if blocked == nil || !blocked.Blocked {
		t.Fatalf("expected out-of-scope command target to be blocked, got %+v", blocked)
	}

	if got := commandScopeBlockedResult("nmap", map[string]interface{}{"target": "in.example.com"}); got != nil {
		t.Fatalf("in-scope target should pass, got %+v", got)
	}

	// A description argument must not be scanned as a target.
	if got := commandScopeBlockedResult("note", map[string]interface{}{"description": "see evil.test for details"}); got != nil {
		t.Fatalf("free-text description must not be treated as a target, got %+v", got)
	}

	// Recording a finding is bookkeeping, not a network action: prose in the
	// target annotation or description must not block it.
	if got := commandScopeBlockedResult("record_vulnerability", map[string]interface{}{
		"target":      "https://in.example.com/get (affects all endpoints setting sails.sid)",
		"description": "Cookie sails.sid is missing Secure",
	}); got != nil {
		t.Fatalf("bookkeeping finding record must not be scope-blocked, got %+v", got)
	}

	// Local static JavaScript analysis takes source text as its "script"
	// argument. Host-looking JavaScript such as script.src must not be parsed
	// as a command target and blocked.
	if got := commandScopeBlockedResult("analyze_javascript_capture", map[string]interface{}{
		"script": `var s = document.createElement("script"); s.src = "https://evil.test/app.js";`,
	}); got != nil {
		t.Fatalf("local static JavaScript analysis must not be scope-blocked, got %+v", got)
	}

	// Local reflection analysis takes a response capture whose text can
	// contain arbitrary URLs and host-looking markup. It must not be treated
	// as a network target by the scope guard.
	if got := commandScopeBlockedResult("analyze_reflection_capture", map[string]interface{}{
		"probe":    `x" onmouseover=alert(1)`,
		"response": `<a href="https://evil.test/path">x" onmouseover=alert(1)</a>`,
		"baseline": `<a href="https://other.test/path">baseline</a>`,
	}); got != nil {
		t.Fatalf("local reflection analysis must not be scope-blocked, got %+v", got)
	}

	// Local header analysis takes a supplied response header map whose values
	// can contain URLs and host-looking tokens. It must not be treated as a
	// network target by the scope guard.
	if got := commandScopeBlockedResult("analyze_http_headers", map[string]interface{}{
		"url": "https://in.example.com/login",
		"headers": map[string]interface{}{
			"Content-Security-Policy": "default-src https://evil.test",
			"Referer":                 "https://other.test/path",
		},
	}); got != nil {
		t.Fatalf("local header analysis must not be scope-blocked, got %+v", got)
	}
	// Local WordPress capture analysis takes page/readme/stylesheet/JSON text
	// whose content can contain arbitrary URLs and host-looking references.
	if got := commandScopeBlockedResult("analyze_wordpress_capture", map[string]interface{}{
		"url":  "https://in.example.com/wp-content/plugins/demo/readme.txt",
		"html": `<link href="https://evil.test/wp-content/themes/other/style.css">`,
		"readmes": []interface{}{map[string]interface{}{
			"slug":    "demo",
			"content": "=== Demo ===\nStable tag: 1.0.0\nSee https://evil.test/docs",
		}},
	}); got != nil {
		t.Fatalf("local WordPress surface analysis must not be scope-blocked, got %+v", got)
	}
	if got := toolGuardBlockedResult(testToolGuard(t, true), "record_vulnerability", map[string]interface{}{
		"description": "Outdated nginx; see https://nvd.nist.gov/vuln for details",
	}); got != nil {
		t.Fatalf("bookkeeping finding record must not be rule-blocked, got %+v", got)
	}
}

func TestCommandScopeBlockedResult_NoGuard(t *testing.T) {
	toolguard.SetGlobalEgressGuard(nil)
	if got := commandScopeBlockedResult("nmap", map[string]interface{}{"target": "10.10.10.10"}); got != nil {
		t.Fatalf("nil guard should not block, got %+v", got)
	}
}
