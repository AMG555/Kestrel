package toolguard

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"kestrel/internal/netpace"
)

func TestEgressGuard_ExemptionSubdomainAndSpoofingProtection(t *testing.T) {
	guard := NewEgressGuard(nil)

	// Valid exemptions: exact match and genuine subdomains
	validCases := []string{
		"discord.com",
		"cdn.discord.com",
		"sub.api.anthropic.com",
		"api.openai.com",
		"localhost",
		"127.0.0.1",
	}
	for _, host := range validCases {
		if !guard.IsExempt(host) {
			t.Errorf("expected host %q to be exempt, but got false", host)
		}
	}

	// Host spoofing attempts that must NOT be exempt
	invalidCases := []string{
		"evil-discord.com",
		"discord.com.evil.com",
		"notapi.anthropic.com",
		"api.openai.com.attacker.com",
		"127.0.0.1.nip.io",
		"fake-localhost",
	}
	for _, host := range invalidCases {
		if guard.IsExempt(host) {
			t.Errorf("expected host %q to NOT be exempt, but got true", host)
		}
	}
}

func TestEgressGuard_BlocksIMDSEvenWithoutPolicy(t *testing.T) {
	// Guard without a scope policy configured
	guard := NewEgressGuard(nil)

	imdsEndpoints := []string{
		"169.254.169.254",
		"169.254.169.254:80",
		"http://169.254.169.254/latest/meta-data/",
		"metadata.google.internal",
		"instance-data",
		"metadata.azure.com",
	}

	for _, endpoint := range imdsEndpoints {
		err := guard.CheckDestination(context.Background(), endpoint)
		if err == nil {
			t.Errorf("expected IMDS endpoint %q to be blocked with nil policy, got nil", endpoint)
		} else if !strings.Contains(err.Error(), "cloud metadata endpoint IMDS access forbidden") {
			t.Errorf("unexpected error for IMDS endpoint %q: %v", endpoint, err)
		}
	}
}

func TestEgressGuard_BlocksLinkLocalEvenWithoutPolicy(t *testing.T) {
	guard := NewEgressGuard(nil)
	for _, endpoint := range []string{
		"fe80::1",
		"http://[fe80::1]/",
		"[fe80::1]:8080",
		"fe80::1%eth0",
		"ff02::1",
	} {
		err := guard.CheckDestination(context.Background(), endpoint)
		if err == nil {
			t.Errorf("expected link-local endpoint %q to be blocked with nil policy, got nil", endpoint)
		} else if !strings.Contains(err.Error(), "link-local destination forbidden") {
			t.Errorf("unexpected error for link-local endpoint %q: %v", endpoint, err)
		}
	}
	// The explicit IMDS opt-in keeps its existing semantics.
	guard.SetAllowIMDS(true)
	if err := guard.CheckDestination(context.Background(), "fe80::1"); err != nil {
		t.Errorf("expected link-local check to follow allow_imds opt-in, got: %v", err)
	}
}

func TestEgressGuard_AllowIMDSOptIn(t *testing.T) {
	guard := NewEgressGuard(nil)
	if guard.AllowIMDS() {
		t.Fatalf("expected AllowIMDS to default to false")
	}

	guard.SetAllowIMDS(true)
	if !guard.AllowIMDS() {
		t.Fatalf("expected AllowIMDS to be true after SetAllowIMDS(true)")
	}

	// With nil policy and allowIMDS=true, IMDS endpoints should pass without error
	err := guard.CheckDestination(context.Background(), "169.254.169.254:80")
	if err != nil {
		t.Errorf("expected 169.254.169.254 to be allowed when allowIMDS=true and policy=nil, got: %v", err)
	}

	// Disable again
	guard.SetAllowIMDS(false)
	err = guard.CheckDestination(context.Background(), "169.254.169.254:80")
	if err == nil || !strings.Contains(err.Error(), "cloud metadata endpoint IMDS access forbidden") {
		t.Errorf("expected 169.254.169.254 to be blocked when allowIMDS=false, got: %v", err)
	}
}

func TestWrapDialContextWithGlobal_PacesTargetButNotExemptHost(t *testing.T) {
	prevGuard := GetGlobalEgressGuard()
	prevPace := netpace.Global()
	t.Cleanup(func() {
		SetGlobalEgressGuard(prevGuard)
		netpace.SetGlobal(prevPace)
	})

	guard := NewEgressGuard(nil)
	guard.lookupIPAddr = func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}, nil
	}
	SetGlobalEgressGuard(guard)

	var slept []time.Duration
	gov := netpace.NewWithClock(
		netpace.Profile{Name: "test", RPS: 1, Burst: 1, MaxPerHost: 1},
		time.Now,
		func(ctx context.Context, d time.Duration) error {
			slept = append(slept, d)
			return ctx.Err()
		},
	)
	gov.SetSkip(func(host string) bool { return guard.IsExempt(host) })
	netpace.SetGlobal(gov)

	sentinel := errors.New("dial-stop")
	dial := WrapDialContextWithGlobal(func(context.Context, string, string) (net.Conn, error) {
		return nil, sentinel
	})

	// A target IP is paced; the second connection to the same host waits for a
	// token (RPS=1).
	for i := 0; i < 2; i++ {
		if _, err := dial(context.Background(), "tcp", "10.0.0.9:80"); !errors.Is(err, sentinel) {
			t.Fatalf("dial err = %v, want the sentinel base error", err)
		}
	}
	if len(slept) != 2 {
		t.Fatalf("target dials paced %d times, want 2 (%v)", len(slept), slept)
	}
	if slept[1] < 900*time.Millisecond || slept[1] > time.Second {
		t.Fatalf("second target dial wait = %v, want ~1s", slept[1])
	}

	// An exempt infrastructure host is never paced, whatever the budget.
	before := len(slept)
	for i := 0; i < 3; i++ {
		if _, err := dial(context.Background(), "tcp", "api.openai.com:443"); !errors.Is(err, sentinel) {
			t.Fatalf("dial err = %v, want the sentinel base error", err)
		}
	}
	if len(slept) != before {
		t.Fatalf("exempt host was paced: %v", slept[before:])
	}
}

func TestEgressGuard_ExemptHostDNSAnswerStillChecked(t *testing.T) {
	ctx := context.Background()
	blocked := []struct {
		name string
		ip   string
		want string
	}{
		{name: "metadata", ip: "169.254.169.254", want: "cloud metadata endpoint"},
		{name: "link-local v4", ip: "169.254.42.7", want: "cloud metadata endpoint"},
		{name: "link-local v6", ip: "fe80::1", want: "link-local address"},
		{name: "link-local multicast", ip: "ff02::1", want: "link-local address"},
	}
	for _, tc := range blocked {
		t.Run(tc.name, func(t *testing.T) {
			guard := NewEgressGuard(nil)
			guard.lookupIPAddr = func(context.Context, string) ([]net.IPAddr, error) {
				return []net.IPAddr{{IP: net.ParseIP(tc.ip)}}, nil
			}
			dialed := false
			wrapped := guard.WrapDialContext(func(context.Context, string, string) (net.Conn, error) {
				dialed = true
				return nil, nil
			})
			_, err := wrapped(ctx, "tcp", "api.openai.com:443")
			if err == nil || !errors.Is(err, ErrScopeEgressBlocked) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("dial error = %v, want %v refusal", err, tc.want)
			}
			if dialed {
				t.Fatal("blocked exempt-host answer reached the base dialer")
			}
		})
	}

	t.Run("public answer keeps plumbing exemption", func(t *testing.T) {
		policy := &ScopeFilePolicy{
			FailClosed:         true,
			BlockCloudMetadata: true,
			InScopeDomains:     []string{"target.example"},
		}
		guard := NewEgressGuard(policy)
		guard.resolver = nil
		guard.lookupIPAddr = func(context.Context, string) ([]net.IPAddr, error) {
			return []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}, nil
		}
		var dialedAddr string
		wrapped := guard.WrapDialContext(func(_ context.Context, _ string, addr string) (net.Conn, error) {
			dialedAddr = addr
			return nil, nil
		})
		if _, err := wrapped(ctx, "tcp", "api.openai.com:443"); err != nil {
			t.Fatalf("exempt host refused: %v", err)
		}
		if dialedAddr != "api.openai.com:443" {
			t.Fatalf("exempt host dialed %q, want original hostname", dialedAddr)
		}
	})
}

func TestEgressGuard_DialValidatesEveryDNSAnswer(t *testing.T) {
	ctx := context.Background()
	policy := &ScopeFilePolicy{
		TargetName:         "test",
		FailClosed:         true,
		BlockCloudMetadata: true,
		InScopeDomains:     []string{"target.example"},
		OutOfScopeCIDRs:    []*net.IPNet{mustParseCIDR("203.0.113.0/24")},
	}
	guard := NewEgressGuard(policy)
	guard.resolver = nil

	var (
		answers   []net.IPAddr
		lookupErr error
		dialed    []string
	)
	guard.lookupIPAddr = func(context.Context, string) ([]net.IPAddr, error) {
		if lookupErr != nil {
			return nil, lookupErr
		}
		return append([]net.IPAddr(nil), answers...), nil
	}
	dial := guard.WrapDialContext(func(_ context.Context, _ string, addr string) (net.Conn, error) {
		dialed = append(dialed, addr)
		return nil, nil
	})
	setAnswers := func(ips ...string) {
		answers = nil
		for _, raw := range ips {
			answers = append(answers, net.IPAddr{IP: net.ParseIP(raw)})
		}
		lookupErr = nil
	}

	setAnswers("93.184.216.34")
	if _, err := dial(ctx, "tcp", "target.example:443"); err != nil {
		t.Fatalf("public answer dial: %v", err)
	}
	if len(dialed) != 1 || dialed[0] != "93.184.216.34:443" {
		t.Fatalf("pinned dials = %v, want [93.184.216.34:443]", dialed)
	}

	// A later lookup answer is checked again (no cached decision).
	setAnswers("fe80::1")
	if _, err := dial(ctx, "tcp", "target.example:443"); err == nil || !strings.Contains(err.Error(), "link-local address") {
		t.Fatalf("rebinding link-local answer error = %v", err)
	}
	setAnswers("93.184.216.34")
	if _, err := dial(ctx, "tcp", "target.example:443"); err != nil {
		t.Fatalf("dial after later public answer: %v", err)
	}
	if len(dialed) != 2 {
		t.Fatalf("dial count after rebinding tests = %d, want 2", len(dialed))
	}

	// Mixed answers reject when any answer is forbidden.
	setAnswers("93.184.216.34", "169.254.169.254")
	if _, err := dial(ctx, "tcp", "target.example:443"); err == nil || !strings.Contains(err.Error(), "cloud metadata endpoint") {
		t.Fatalf("mixed metadata answer error = %v", err)
	}
	setAnswers("93.184.216.34", "203.0.113.9")
	if _, err := dial(ctx, "tcp", "target.example:443"); err == nil || !strings.Contains(err.Error(), "out-of-scope CIDR") {
		t.Fatalf("out-of-scope CIDR answer error = %v", err)
	}
	if len(dialed) != 2 {
		t.Fatalf("blocked DNS answers reached the dialer: %v", dialed)
	}

	setAnswers()
	lookupErr = errors.New("dns down")
	if _, err := dial(ctx, "tcp", "target.example:443"); err == nil || !errors.Is(err, ErrScopeEgressBlocked) || !strings.Contains(err.Error(), "resolve target.example") {
		t.Fatalf("DNS failure error = %v, want fail-closed resolve error", err)
	}
	setAnswers()
	if _, err := dial(ctx, "tcp", "target.example:443"); err == nil || !strings.Contains(err.Error(), "resolved to no addresses") {
		t.Fatalf("empty DNS answer error = %v", err)
	}
	if len(dialed) != 2 {
		t.Fatalf("DNS failure reached the dialer: %v", dialed)
	}
}
