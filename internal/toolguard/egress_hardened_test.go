package toolguard

import (
	"context"
	"net"
	"strings"
	"testing"
)

func hardenedTestScope(allowLocal bool) *ScopeFilePolicy {
	return &ScopeFilePolicy{
		TargetName:         "test",
		FailClosed:         true,
		BlockCloudMetadata: true,
		AllowLocalhost:     allowLocal,
		InScopeDomains:     []string{"example.com"},
	}
}

func TestHardenedEgressGuardDoesNotUnconditionallyExemptLoopback(t *testing.T) {
	hosts := []string{"localhost", "127.0.0.1", "::1", "[::1]"}
	standard := NewEgressGuard(hardenedTestScope(false))
	hardened := NewHardenedEgressGuard(hardenedTestScope(false))
	for _, h := range hosts {
		if !standard.IsExempt(h) {
			t.Fatalf("standard guard should keep loopback exemption for %q", h)
		}
		if hardened.IsExempt(h) {
			t.Fatalf("hardened guard unconditionally exempted loopback %q", h)
		}
		if err := standard.CheckDestination(context.Background(), h); err != nil {
			t.Fatalf("standard guard blocked exempt loopback %q: %v", h, err)
		}
	}
	// Model-provider plumbing stays exempt in hardened mode so inference works.
	for _, h := range []string{"api.openai.com", "api.anthropic.com", "api.telegram.org"} {
		if !hardened.IsExempt(h) {
			t.Fatalf("hardened guard lost plumbing exemption for %q", h)
		}
		if err := hardened.CheckDestination(context.Background(), h); err != nil {
			t.Fatalf("hardened guard blocked plumbing host %q: %v", h, err)
		}
	}
}

func TestHardenedEgressGuardLoopbackDecidedByScope(t *testing.T) {
	ctx := context.Background()

	// allow_localhost false and only example.com in scope: loopback is refused.
	g := NewHardenedEgressGuard(hardenedTestScope(false))
	for _, h := range []string{"localhost", "127.0.0.1", "::1"} {
		err := g.CheckDestination(ctx, h)
		if err == nil || !strings.Contains(err.Error(), "not in authorized scope") {
			t.Fatalf("hardened guard did not refuse loopback %q: %v", h, err)
		}
	}

	// allow_localhost false but loopback explicitly in an in_scope CIDR: allowed.
	sc := hardenedTestScope(false)
	_, cidr, err := net.ParseCIDR("127.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	sc.InScopeCIDRs = append(sc.InScopeCIDRs, cidr)
	g = NewHardenedEgressGuard(sc)
	if err := g.CheckDestination(ctx, "127.0.0.1"); err != nil {
		t.Fatalf("explicit in-scope loopback CIDR was blocked: %v", err)
	}
	if err := g.CheckDestination(ctx, "::1"); err == nil {
		t.Fatal("IPv6 loopback was allowed without an IPv6 scope rule")
	}

	// allow_localhost true lets the scope policy decide loopback is allowed,
	// while out_of_scope domains can still exclude it.
	g = NewHardenedEgressGuard(hardenedTestScope(true))
	if err := g.CheckDestination(ctx, "127.0.0.1"); err != nil {
		t.Fatalf("allow_localhost=true blocked loopback: %v", err)
	}
	sc = hardenedTestScope(true)
	sc.OutOfScopeDomains = []string{"localhost"}
	g = NewHardenedEgressGuard(sc)
	if err := g.CheckDestination(ctx, "localhost"); err == nil || !strings.Contains(err.Error(), "out-of-scope") {
		t.Fatalf("out_of_scope localhost was not blocked: %v", err)
	}

	// Cloud metadata remains blocked even though it is a link-local IP.
	if err := g.CheckDestination(ctx, "169.254.169.254"); err == nil || !strings.Contains(err.Error(), "metadata") {
		t.Fatalf("metadata endpoint was not blocked: %v", err)
	}
}

func TestHardenedEgressGuardKeepsScopedTargets(t *testing.T) {
	ctx := context.Background()
	g := NewHardenedEgressGuard(hardenedTestScope(false))
	if err := g.CheckDestination(ctx, "example.com"); err != nil {
		t.Fatalf("in-scope domain blocked: %v", err)
	}
	if err := g.CheckDestination(ctx, "other.example.net"); err == nil {
		t.Fatal("out-of-scope domain allowed")
	}
}
