package security

import (
	"testing"

	"go.uber.org/zap"

	"kestrel/internal/config"
)

func TestEnforceCommandGuard(t *testing.T) {
	// Disabled by default: everything passes.
	disabled := NewExecutor(&config.SecurityConfig{}, nil, zap.NewNop())
	if got := disabled.enforceCommandGuard("rm -rf / ; echo pwned"); got != nil {
		t.Fatalf("guard disabled should not block, got %+v", got)
	}

	// Enabled: shell operators are rejected.
	enabled := NewExecutor(&config.SecurityConfig{EnforceCommandGuard: true}, nil, zap.NewNop())
	if got := enabled.enforceCommandGuard("nmap -sV 10.0.0.5 | tee out.txt"); got == nil || !got.Blocked {
		t.Fatalf("expected pipeline to be blocked, got %+v", got)
	}
	if got := enabled.enforceCommandGuard("nmap -sV 10.0.0.5"); got != nil {
		t.Fatalf("simple command should pass, got %+v", got)
	}

	// Enabled with an allowlist: unlisted executables are rejected.
	allow := NewExecutor(&config.SecurityConfig{
		EnforceCommandGuard:         true,
		CommandGuardAllowedPrograms: []string{"nmap", "nuclei"},
	}, nil, zap.NewNop())
	if got := allow.enforceCommandGuard("curl http://example.com"); got == nil || !got.Blocked {
		t.Fatalf("expected unlisted executable to be blocked, got %+v", got)
	}
	if got := allow.enforceCommandGuard("/usr/bin/nmap -sV 10.0.0.5"); got != nil {
		t.Fatalf("allowlisted executable should pass, got %+v", got)
	}

	// Operators explicitly allowed.
	permissive := NewExecutor(&config.SecurityConfig{
		EnforceCommandGuard:             true,
		CommandGuardAllowShellOperators: true,
	}, nil, zap.NewNop())
	if got := permissive.enforceCommandGuard("nmap -sV 10.0.0.5 | tee out.txt"); got != nil {
		t.Fatalf("operators allowed should pass, got %+v", got)
	}
}
