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
}

func TestCommandScopeBlockedResult_NoGuard(t *testing.T) {
	toolguard.SetGlobalEgressGuard(nil)
	if got := commandScopeBlockedResult("nmap", map[string]interface{}{"target": "10.10.10.10"}); got != nil {
		t.Fatalf("nil guard should not block, got %+v", got)
	}
}
