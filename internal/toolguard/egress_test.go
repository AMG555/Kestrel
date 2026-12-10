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
