// Package autoverify runs a bounded, fail-closed non-LLM verification attempt
// for a finding at record time. It reuses the class-aware recipes and oracle
// ladder from internal/verify, adds target safety checks (cloud metadata,
// link-local/private targets, optional scope file), and never follows
// redirects or proxies.
package autoverify

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"kestrel/internal/testingwindow"
	"kestrel/internal/toolguard"
	"kestrel/internal/verify"
)

// Outcome statuses. Verified/Inconclusive/Refuted mirror the oracle verdicts;
// Skipped and Refused mean no probe was sent.
const (
	StatusVerified     = "verified"
	StatusInconclusive = "inconclusive"
	StatusRefuted      = "refuted"
	StatusSkipped      = "skipped"
	StatusRefused      = "refused"
)

// DefaultTimeout and MaxTimeout bound automatic verification.
const (
	DefaultTimeout = 8 * time.Second
	MaxTimeout     = 30 * time.Second
)

// Options configures one automatic verification attempt.
type Options struct {
	// Timeout bounds the whole attempt (default 8s, capped at 30s).
	Timeout time.Duration
	// AllowPrivate permits loopback and RFC1918 targets (local labs). Cloud
	// metadata and link-local targets are always refused.
	AllowPrivate bool
	// ScopeFile is an optional engagement scope file. When set, it must load
	// and allow the target; an unreadable scope file fails closed.
	ScopeFile string
	// TestingWindow, when enabled and closed, skips verification without
	// sending a probe. Nil means no schedule is enforced.
	TestingWindow *testingwindow.Guard
	// Prober, Sink and OOBDomain are optional seams. With a nil Prober the
	// default guarded HTTP prober is used.
	Prober    verify.Prober
	Sink      verify.CallbackSink
	OOBDomain string
}

// Outcome is the result of an automatic verification attempt. A finding is
// never mutated or dropped by this package.
type Outcome struct {
	Status     string         `json:"status"`
	Verdict    string         `json:"verdict,omitempty"`
	Reason     string         `json:"reason,omitempty"`
	Family     string         `json:"family,omitempty"`
	Method     string         `json:"method,omitempty"`
	Evidence   string         `json:"evidence,omitempty"`
	Recipe     verify.Recipe  `json:"recipe"`
	Result     *verify.Result `json:"result,omitempty"`
	ObservedAt time.Time      `json:"observed_at,omitempty"`
}

// Attempted reports whether the oracle actually ran (and produced a result
// that can be persisted).
func (o Outcome) Attempted() bool { return o.Result != nil }

// Run derives a class-aware recipe and runs the bounded oracle ladder. Classes
// without a safe derived probe are skipped with an explicit reason. A target
// that fails the safety/scope check is refused without sending a request.
func Run(ctx context.Context, f verify.Finding, opts Options) Outcome {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	if timeout > MaxTimeout {
		timeout = MaxTimeout
	}

	family := verify.ClassifyFinding(f)
	recipe := verify.RecipeForFinding(f, opts.OOBDomain)
	out := Outcome{Family: string(family), Recipe: recipe}

	if opts.TestingWindow != nil && opts.TestingWindow.Enabled() {
		d := opts.TestingWindow.Check()
		if !d.Allowed {
			out.Status = StatusSkipped
			out.Reason = "testing window: " + d.Reason
			if !d.NextOpen.IsZero() {
				out.Reason += fmt.Sprintf(" (next authorized window opens at %s)", d.NextOpen.Format(time.RFC3339))
			}
			return out
		}
	}

	if recipe.IsZero() {
		out.Status = StatusSkipped
		out.Reason = "no usable verification recipe: target must be an absolute http(s) URL"
		return out
	}
	if reason := unusableReason(recipe, opts.Sink); reason != "" {
		out.Status = StatusSkipped
		out.Reason = reason
		return out
	}

	var policy *toolguard.ScopeFilePolicy
	if strings.TrimSpace(opts.ScopeFile) != "" {
		loaded, err := toolguard.LoadScopeFile(opts.ScopeFile)
		if err != nil {
			out.Status = StatusRefused
			out.Reason = "configured scope file could not be loaded: " + err.Error()
			return out
		}
		policy = loaded
	}
	probeURL := strings.ReplaceAll(recipe.URL, "{PAYLOAD}", "kestrelprobe")
	if err := ValidateTargetURL(ctx, probeURL, opts.AllowPrivate, policy); err != nil {
		out.Status = StatusRefused
		out.Reason = err.Error()
		return out
	}

	prober := opts.Prober
	if prober == nil {
		prober = NewGuardedHTTPProber(timeout, opts.AllowPrivate)
	}
	var checks []verify.Check
	hasDifferential := (strings.TrimSpace(recipe.ExploitPayload) != "" || len(recipe.ExploitPayloads) > 0) &&
		(strings.TrimSpace(recipe.SuccessSignature) != "" || len(recipe.SuccessSignatures) > 0)
	if hasDifferential {
		checks = append(checks, &verify.DifferentialCheck{Prober: prober})
	}
	if strings.TrimSpace(recipe.DelayPayload) != "" && recipe.MinDelayMS > 0 {
		checks = append(checks, &verify.TimingCheck{Prober: prober})
	}
	if opts.Sink != nil && strings.TrimSpace(recipe.OOBPayload) != "" && strings.TrimSpace(recipe.OOBToken) != "" {
		oobWait := timeout
		if oobWait > 5*time.Second {
			oobWait = 5 * time.Second
		}
		checks = append(checks, &verify.OOBCheck{
			Prober:  prober,
			Sink:    opts.Sink,
			Timeout: oobWait,
		})
	}
	oracle := &verify.Oracle{Checks: checks}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	res := oracle.Verify(runCtx, recipe.Candidate(f.ID, f.Target))
	out.Status = string(res.Verdict)
	out.Verdict = string(res.Verdict)
	out.Method = res.Method
	out.Evidence = res.Evidence
	out.ObservedAt = res.ObservedAt
	out.Result = &res
	return out
}

// unusableReason rejects classes whose derived recipe does not carry a probe
// that proves the claimed class without a false-positive-prone shortcut.
func unusableReason(r verify.Recipe, sink verify.CallbackSink) string {
	switch r.Family {
	case verify.FamilyReflection:
		return "generic reflection recipe is not sufficient for automatic verification; record a class-specific finding or run `kestrel verify` explicitly"
	case verify.FamilyXXE:
		return "XXE requires an explicit XML-body recipe; automatic verification skipped"
	case verify.FamilySSRF:
		if strings.TrimSpace(r.OOBPayload) == "" || strings.TrimSpace(r.OOBToken) == "" || sink == nil {
			return "SSRF automatic verification requires a configured out-of-band callback session"
		}
		return ""
	}
	hasDifferential := (strings.TrimSpace(r.ExploitPayload) != "" || len(r.ExploitPayloads) > 0) &&
		(strings.TrimSpace(r.SuccessSignature) != "" || len(r.SuccessSignatures) > 0)
	hasTiming := strings.TrimSpace(r.DelayPayload) != "" && r.MinDelayMS > 0
	if !hasDifferential && !hasTiming {
		return "no safe oracle probe could be derived for this finding class"
	}
	if strings.TrimSpace(r.URL) == "" {
		return "verification recipe has no target URL"
	}
	return ""
}

// ValidateTargetURL performs fail-closed checks on the verification target:
// absolute http(s) URL, no userinfo, no cloud metadata, and no link-local,
// multicast or unspecified addresses. Loopback/private targets require
// AllowPrivate. An optional scope policy must allow the destination.
func ValidateTargetURL(ctx context.Context, rawURL string, allowPrivate bool, policy *toolguard.ScopeFilePolicy) error {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return fmt.Errorf("verification target URL is empty")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid verification target URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("verification target must use http or https (got %q)", u.Scheme)
	}
	if u.User != nil {
		return fmt.Errorf("verification target must not contain URL userinfo")
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" {
		return fmt.Errorf("verification target URL has no host")
	}
	if toolguard.IsCloudMetadataEndpoint(host) {
		return fmt.Errorf("verification target %s is a cloud metadata endpoint and is always refused", host)
	}
	ips, err := resolveHost(ctx, host)
	if err != nil {
		return fmt.Errorf("verification target %s could not be resolved: %w", host, err)
	}
	for _, ip := range ips {
		if err := ipAllowed(ip, allowPrivate); err != nil {
			return fmt.Errorf("verification target %s (%s) refused: %w", host, ip.String(), err)
		}
	}
	if policy != nil {
		allowed, reason := policy.EvaluateDestination(ctx, host, &net.Resolver{PreferGo: true})
		if !allowed {
			return fmt.Errorf("verification target %s is out of scope: %s", host, reason)
		}
	}
	return nil
}

func resolveHost(ctx context.Context, host string) ([]net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}
	dnsCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(dnsCtx, host)
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("no addresses returned")
	}
	ips := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		ips = append(ips, a.IP)
	}
	return ips, nil
}

func ipAllowed(ip net.IP, allowPrivate bool) error {
	if ip == nil {
		return fmt.Errorf("invalid IP address")
	}
	if toolguard.IsCloudMetadataEndpoint(ip.String()) {
		return fmt.Errorf("cloud metadata endpoint is always blocked")
	}
	if ip.IsUnspecified() {
		return fmt.Errorf("unspecified address is blocked")
	}
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsInterfaceLocalMulticast() {
		return fmt.Errorf("link-local/multicast address is blocked")
	}
	if !allowPrivate && (ip.IsLoopback() || ip.IsPrivate()) {
		return fmt.Errorf("loopback/private address is blocked unless verification.allow_private is enabled")
	}
	return nil
}

// NewGuardedHTTPProber returns an HTTP prober that refuses proxies and
// redirects, re-validates resolved addresses at dial time (DNS rebinding
// guard), and bounds response bodies.
func NewGuardedHTTPProber(timeout time.Duration, allowPrivate bool) *verify.HTTPProber {
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	dialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		Proxy: nil, // never use environment proxies
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := resolveHost(ctx, host)
			if err != nil {
				return nil, err
			}
			for _, ip := range ips {
				if err := ipAllowed(ip, allowPrivate); err != nil {
					return nil, fmt.Errorf("verification dial refused: %w", err)
				}
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].String(), port))
		},
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: timeout,
		DisableKeepAlives:     true,
	}
	client := &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return &verify.HTTPProber{Client: client, MaxBody: 1 << 20}
}
