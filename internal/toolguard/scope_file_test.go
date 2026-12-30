package toolguard

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

func TestLoadScopeFile_And_EvaluateDestination(t *testing.T) {
	yamlContent := `
version: 1
target_name: "Client Penetration Test"
in_scope:
  cidrs:
    - "10.0.0.0/8"
    - "192.168.1.50"
  domains:
    - "example.com"
    - "*.staging.internal"
  urls:
    - "http://api.local.test:8080/v1"
out_of_scope:
  cidrs:
    - "10.0.100.0/24"
  domains:
    - "production.example.com"
    - "*.gov"
options:
  fail_closed: true
  block_cloud_metadata: true
  allow_localhost: true
`
	tmpFile := filepath.Join(t.TempDir(), "scope.yaml")
	if err := os.WriteFile(tmpFile, []byte(yamlContent), 0644); err != nil {
		t.Fatalf("failed to write temp scope file: %v", err)
	}

	policy, err := LoadScopeFile(tmpFile)
	if err != nil {
		t.Fatalf("LoadScopeFile failed: %v", err)
	}

	if policy.TargetName != "Client Penetration Test" {
		t.Errorf("expected target name 'Client Penetration Test', got %s", policy.TargetName)
	}
	if !policy.FailClosed {
		t.Errorf("expected fail_closed to be true")
	}

	ctx := context.Background()

	tests := []struct {
		name      string
		dest      string
		wantAllow bool
		reasonSub string
	}{
		{
			name:      "In-scope domain direct match",
			dest:      "example.com",
			wantAllow: true,
			reasonSub: "matches authorized in-scope domain",
		},
		{
			name:      "In-scope subdomain match",
			dest:      "sub.example.com",
			wantAllow: true,
			reasonSub: "matches authorized in-scope domain",
		},
		{
			name:      "In-scope wildcard match",
			dest:      "app.staging.internal",
			wantAllow: true,
			reasonSub: "matches authorized in-scope domain",
		},
		{
			name:      "In-scope CIDR match",
			dest:      "10.0.5.21",
			wantAllow: true,
			reasonSub: "matches authorized in-scope CIDR",
		},
		{
			name:      "In-scope single IP notation",
			dest:      "192.168.1.50",
			wantAllow: true,
			reasonSub: "matches authorized in-scope CIDR",
		},
		{
			name:      "In-scope URL host match",
			dest:      "api.local.test:8080",
			wantAllow: true,
			reasonSub: "matches authorized in-scope target URL",
		},
		{
			name:      "Out-of-scope excluded CIDR takes precedence over in-scope",
			dest:      "10.0.100.5",
			wantAllow: false,
			reasonSub: "matches out-of-scope CIDR",
		},
		{
			name:      "Out-of-scope excluded domain takes precedence over in-scope",
			dest:      "production.example.com",
			wantAllow: false,
			reasonSub: "matches out-of-scope domain rule",
		},
		{
			name:      "Out-of-scope wildcard domain blocked",
			dest:      "defense.gov",
			wantAllow: false,
			reasonSub: "matches out-of-scope domain rule",
		},
		{
			name:      "Cloud metadata IP strictly blocked",
			dest:      "169.254.169.254",
			wantAllow: false,
			reasonSub: "cloud metadata endpoint",
		},
		{
			name:      "Unknown target dropped under fail_closed",
			dest:      "unauthorized-target.org",
			wantAllow: false,
			reasonSub: "fail-closed",
		},
		{
			name:      "Localhost allowed by option",
			dest:      "127.0.0.1:3000",
			wantAllow: true,
			reasonSub: "permitted localhost",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			allowed, reason := policy.EvaluateDestination(ctx, tc.dest, nil)
			if allowed != tc.wantAllow {
				t.Fatalf("destination %q: got allowed=%v, want %v (reason: %s)", tc.dest, allowed, tc.wantAllow, reason)
			}
			if tc.reasonSub != "" && !containsIgnoreCase(reason, tc.reasonSub) {
				t.Errorf("destination %q reason %q does not contain %q", tc.dest, reason, tc.reasonSub)
			}
		})
	}
}

func TestEgressGuard_WrapDialContext_DropsBlockedSockets(t *testing.T) {
	policy := &ScopeFilePolicy{
		FailClosed:         true,
		BlockCloudMetadata: true,
		AllowLocalhost:     false,
		InScopeDomains:     []string{"permitted.com"},
		OutOfScopeCIDRs:    []*net.IPNet{mustParseCIDR("10.10.10.0/24")},
	}

	guard := NewEgressGuard(policy)
	guard.resolver = nil
	guard.lookupIPAddr = func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}, nil
	}
	mockDialCalled := false
	mockDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		mockDialCalled = true
		return nil, nil
	}

	wrappedDial := guard.WrapDialContext(mockDial)

	// Blocked target should return error without calling mockDial
	_, err := wrappedDial(context.Background(), "tcp", "10.10.10.5:80")
	if err == nil {
		t.Fatal("expected dial to blocked CIDR to fail")
	}
	if mockDialCalled {
		t.Fatal("expected mockDial NOT to be called for blocked socket")
	}

	// Permitted target should call mockDial
	mockDialCalled = false
	_, _ = wrappedDial(context.Background(), "tcp", "permitted.com:443")
	if !mockDialCalled {
		t.Fatal("expected mockDial to be called for authorized destination")
	}
}

func TestEgressGuard_PlumbingExemptions(t *testing.T) {
	// Policy allows ONLY a single client host, strictly fail-closed
	policy := &ScopeFilePolicy{
		FailClosed:         true,
		BlockCloudMetadata: true,
		AllowLocalhost:     false,
		InScopeDomains:     []string{"target-client.com"},
	}

	guard := NewEgressGuard(policy)
	guard.AddExemptHosts("https://custom-webhook.internal:9000/alerts")

	// Standard LLM endpoints must pass through as exempt
	if err := guard.CheckDestination(context.Background(), "api.openai.com:443"); err != nil {
		t.Fatalf("expected api.openai.com to be exempt, got error: %v", err)
	}
	if err := guard.CheckDestination(context.Background(), "api.anthropic.com:443"); err != nil {
		t.Fatalf("expected api.anthropic.com to be exempt, got error: %v", err)
	}
	if err := guard.CheckDestination(context.Background(), "api.telegram.org:443"); err != nil {
		t.Fatalf("expected api.telegram.org to be exempt, got error: %v", err)
	}
	if err := guard.CheckDestination(context.Background(), "custom-webhook.internal:9000"); err != nil {
		t.Fatalf("expected custom-webhook.internal to be exempt, got error: %v", err)
	}

	// Unauthorized external target must be blocked
	if err := guard.CheckDestination(context.Background(), "unauthorized-external.com:443"); err == nil {
		t.Fatal("expected unauthorized-external.com to be blocked")
	}
}

func TestEgressGuard_WrapHTTPTransport_ProxyValidation(t *testing.T) {
	policy := &ScopeFilePolicy{
		FailClosed:         true,
		BlockCloudMetadata: true,
		AllowLocalhost:     false,
		InScopeDomains:     []string{"in-scope.test"},
	}

	guard := NewEgressGuard(policy)
	transport := guard.WrapHTTPTransport(nil)
	if transport == nil || transport.Proxy == nil {
		t.Fatal("expected wrapped transport with non-nil proxy hook")
	}

	// Request to out-of-scope host via transport proxy must be rejected before reaching proxy
	reqOut, _ := http.NewRequestWithContext(context.Background(), "GET", "https://out-of-scope.test/api", nil)
	_, err := transport.Proxy(reqOut)
	if err == nil {
		t.Fatal("expected proxy check to reject out-of-scope request")
	}

	// Request to in-scope host passes proxy evaluation
	reqIn, _ := http.NewRequestWithContext(context.Background(), "GET", "https://in-scope.test/api", nil)
	_, err = transport.Proxy(reqIn)
	if err != nil {
		t.Fatalf("expected proxy check to allow in-scope request, got: %v", err)
	}
}

func TestScopeFilePolicy_EvaluateResolvedIP(t *testing.T) {
	domainPolicy := &ScopeFilePolicy{
		FailClosed:         true,
		BlockCloudMetadata: true,
		InScopeDomains:     []string{"example.com"},
		OutOfScopeCIDRs:    []*net.IPNet{mustParseCIDR("203.0.113.0/24")},
	}
	if ok, reason := domainPolicy.evaluateResolvedIP("app.example.com", net.ParseIP("93.184.216.34")); !ok {
		t.Fatalf("authorized domain public answer refused: %s", reason)
	}
	if ok, reason := domainPolicy.evaluateResolvedIP("app.example.com", net.ParseIP("203.0.113.9")); ok || !containsIgnoreCase(reason, "out-of-scope CIDR") {
		t.Fatalf("out-of-scope CIDR answer = (%v, %q), want refusal", ok, reason)
	}
	if ok, reason := domainPolicy.evaluateResolvedIP("app.example.com", net.ParseIP("169.254.169.254")); ok || !containsIgnoreCase(reason, "metadata") {
		t.Fatalf("metadata answer = (%v, %q), want refusal", ok, reason)
	}

	cidrPolicy := &ScopeFilePolicy{
		FailClosed:         true,
		BlockCloudMetadata: true,
		InScopeCIDRs:       []*net.IPNet{mustParseCIDR("192.0.2.0/24")},
	}
	if ok, reason := cidrPolicy.evaluateResolvedIP("target.test", net.ParseIP("192.0.2.10")); !ok {
		t.Fatalf("in-CIDR answer refused: %s", reason)
	}
	if ok, reason := cidrPolicy.evaluateResolvedIP("target.test", net.ParseIP("198.51.100.7")); ok || !containsIgnoreCase(reason, "not in authorized scope") {
		t.Fatalf("out-of-CIDR answer = (%v, %q), want refusal", ok, reason)
	}

	fallbackPolicy := &ScopeFilePolicy{
		FailClosed:         false,
		BlockCloudMetadata: true,
		InScopeCIDRs:       []*net.IPNet{mustParseCIDR("192.0.2.0/24")},
	}
	if ok, reason := fallbackPolicy.evaluateResolvedIP("target.test", net.ParseIP("198.51.100.7")); !ok {
		t.Fatalf("non-fail-closed fallback refused: %s", reason)
	}
}

func containsIgnoreCase(s, sub string) bool {
	return len(s) >= len(sub) && (sub == "" || stringContains(s, sub))
}

func stringContains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func mustParseCIDR(cidr string) *net.IPNet {
	_, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		panic(err)
	}
	return ipNet
}
