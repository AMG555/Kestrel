package toolguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"kestrel/internal/netpace"
)

var (
	// ErrScopeEgressBlocked is returned when an outbound socket is blocked by network egress policy.
	ErrScopeEgressBlocked = errors.New("connection dropped by network egress scope guard")

	globalGuardMu   sync.RWMutex
	globalGuard     *EgressGuard
	defaultHookOnce sync.Once
)

// EgressGuard enforces network-layer outbound connection filtering against a ScopeFilePolicy.
type EgressGuard struct {
	policy   *ScopeFilePolicy
	resolver *net.Resolver
	// lookupIPAddr is an optional test seam for DNS answer validation. When nil,
	// the guard resolves through resolver (or net.DefaultResolver).
	lookupIPAddr func(ctx context.Context, host string) ([]net.IPAddr, error)
	exemptMu     sync.RWMutex
	exemptHosts  map[string]bool
	allowIMDS    atomic.Bool
}

// NewEgressGuard creates an EgressGuard with the given policy and default
// plumbing exemptions.
func NewEgressGuard(policy *ScopeFilePolicy) *EgressGuard {
	return newEgressGuard(policy, true)
}

// NewHardenedEgressGuard creates an EgressGuard for the hardened profile. It
// keeps model-provider and alert-bot plumbing exemptions (documented
// infrastructure traffic), but does not unconditionally exempt loopback:
// localhost destinations are governed by the scope policy's AllowLocalhost
// setting and in_scope/out_of_scope rules like any other destination.
func NewHardenedEgressGuard(policy *ScopeFilePolicy) *EgressGuard {
	return newEgressGuard(policy, false)
}

func newEgressGuard(policy *ScopeFilePolicy, exemptLoopback bool) *EgressGuard {
	g := &EgressGuard{
		policy: policy,
		resolver: &net.Resolver{
			PreferGo: true,
		},
		exemptHosts: make(map[string]bool),
	}

	// Default infrastructure plumbing exemptions:
	// LLM providers, alert bots, and (in standard mode) loopback.
	defaults := []string{
		"api.openai.com",
		"api.anthropic.com",
		"generativelanguage.googleapis.com",
		"api.groq.com",
		"api.deepseek.com",
		"api.telegram.org",
		"hooks.slack.com",
		"discord.com",
		"open.feishu.cn",
		"oapi.dingtalk.com",
		"qyapi.weixin.qq.com",
	}
	if exemptLoopback {
		defaults = append(defaults, "localhost", "127.0.0.1", "::1")
	}
	g.AddExemptHosts(defaults...)

	return g
}

// AddExemptHosts registers hostnames or URLs that represent infrastructure plumbing.
func (g *EgressGuard) AddExemptHosts(hosts ...string) {
	if g == nil {
		return
	}
	g.exemptMu.Lock()
	defer g.exemptMu.Unlock()
	for _, h := range hosts {
		trimmed := strings.ToLower(strings.TrimSpace(h))
		if trimmed == "" {
			continue
		}
		canonical := ExtractHost(trimmed)
		if canonical != "" {
			g.exemptHosts[canonical] = true
		} else {
			g.exemptHosts[trimmed] = true
		}
	}
}

// IsExempt checks if a host is an exempt plumbing service.
func (g *EgressGuard) IsExempt(host string) bool {
	if g == nil {
		return false
	}
	g.exemptMu.RLock()
	defer g.exemptMu.RUnlock()

	canonical := ExtractHost(host)
	if canonical == "" {
		canonical = strings.ToLower(strings.TrimSpace(host))
	}

	if g.exemptHosts[canonical] {
		return true
	}

	for ex := range g.exemptHosts {
		if MatchDomainPattern(canonical, ex) {
			return true
		}
	}
	return false
}

// SetAllowIMDS controls whether cloud instance metadata (IMDS) destinations are permitted.
func (g *EgressGuard) SetAllowIMDS(allow bool) {
	if g == nil {
		return
	}
	g.allowIMDS.Store(allow)
}

// AllowIMDS returns whether cloud instance metadata (IMDS) destinations are permitted.
func (g *EgressGuard) AllowIMDS() bool {
	if g == nil {
		return false
	}
	return g.allowIMDS.Load()
}

// Policy returns the underlying scope policy.
func (g *EgressGuard) Policy() *ScopeFilePolicy {
	return g.policy
}

// isLinkLocalIP reports whether ip is IPv4 169.254.0.0/16, IPv6 fe80::/10 or
// a link-local multicast address.
func isLinkLocalIP(ip net.IP) bool {
	return ip != nil && (ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast())
}

// linkLocalHostIP parses host (with an optional IPv6 zone) and returns the IP
// when it is link-local.
func linkLocalHostIP(host string) net.IP {
	h := strings.TrimSpace(host)
	if i := strings.LastIndexByte(h, '%'); i > 0 {
		h = h[:i]
	}
	ip := net.ParseIP(h)
	if isLinkLocalIP(ip) {
		return ip
	}
	return nil
}

// CheckDestination checks if destination host/port is permitted.
func (g *EgressGuard) CheckDestination(ctx context.Context, hostOrAddr string) error {
	if g == nil {
		return nil
	}

	host := ExtractHost(hostOrAddr)
	if host == "" {
		host = hostOrAddr
		if h, _, err := net.SplitHostPort(hostOrAddr); err == nil {
			host = h
		}
	}

	// 0. Cloud instance metadata (IMDS) and general link-local checks
	if !g.AllowIMDS() {
		if IsCloudMetadataEndpoint(host) {
			return fmt.Errorf("%w: %s (cloud metadata endpoint IMDS access forbidden)", ErrScopeEgressBlocked, hostOrAddr)
		}
		if linkLocalHostIP(host) != nil {
			return fmt.Errorf("%w: %s (link-local destination forbidden)", ErrScopeEgressBlocked, hostOrAddr)
		}
	}

	if g.policy == nil {
		return nil
	}

	// 1. Plumbing exemption check
	if g.IsExempt(host) {
		return nil
	}

	allowed, reason := g.policy.EvaluateDestination(ctx, host, g.resolver)
	if !allowed {
		return fmt.Errorf("%w: %s (%s)", ErrScopeEgressBlocked, hostOrAddr, reason)
	}
	return nil
}

func (g *EgressGuard) lookupHostIPs(ctx context.Context, host string) ([]net.IPAddr, error) {
	dnsCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if g.lookupIPAddr != nil {
		return g.lookupIPAddr(dnsCtx, host)
	}
	resolver := g.resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	return resolver.LookupIPAddr(dnsCtx, host)
}

func (g *EgressGuard) checkAndPinDestination(ctx context.Context, addr string) (string, error) {
	if g == nil {
		return addr, nil
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
		port = ""
	}

	// 1. Validate the destination through CheckDestination. It enforces the
	// metadata/link-local blocks before exemptions, then applies the scope
	// policy to non-exempt hosts.
	if err := g.CheckDestination(ctx, addr); err != nil {
		return "", err
	}

	// If host is an IP, no DNS rebinding possible.
	if ip := net.ParseIP(host); ip != nil {
		return addr, nil
	}

	// 2. DNS rebinding prevention: resolve now and verify every answer. Exempt
	// plumbing hosts still reject metadata/link-local answers even though they
	// bypass the target scope policy.
	ips, err := g.lookupHostIPs(ctx, host)
	if err != nil {
		return "", fmt.Errorf("%w: resolve %s: %v", ErrScopeEgressBlocked, host, err)
	}
	if len(ips) == 0 {
		return "", fmt.Errorf("%w: %s resolved to no addresses", ErrScopeEgressBlocked, host)
	}
	exempt := g.IsExempt(host)
	for _, ipAddr := range ips {
		ipStr := ipAddr.IP.String()
		if !g.AllowIMDS() {
			if IsCloudMetadataEndpoint(ipStr) {
				return "", fmt.Errorf("%w: %s resolves to cloud metadata endpoint %s", ErrScopeEgressBlocked, host, ipStr)
			}
			if isLinkLocalIP(ipAddr.IP) {
				return "", fmt.Errorf("%w: %s resolves to link-local address %s", ErrScopeEgressBlocked, host, ipStr)
			}
		}
		if !exempt && g.policy != nil {
			if allowed, reason := g.policy.evaluateResolvedIP(host, ipAddr.IP); !allowed {
				return "", fmt.Errorf("%w: %s resolves to forbidden IP %s (%s)", ErrScopeEgressBlocked, host, ipStr, reason)
			}
		}
	}

	// Exempt plumbing hosts keep their original hostname for dialing (so Go's
	// dialer can handle loopback dual-stack/provider address selection), while
	// non-exempt destinations are pinned to the first validated address.
	if exempt {
		return addr, nil
	}
	if port != "" {
		return net.JoinHostPort(ips[0].IP.String(), port), nil
	}
	return ips[0].IP.String(), nil
}

// WrapDialContext wraps a dial function with network egress evaluation.
func (g *EgressGuard) WrapDialContext(baseDial func(ctx context.Context, network, addr string) (net.Conn, error)) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if baseDial == nil {
		dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
		baseDial = dialer.DialContext
	}

	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if g == nil {
			return baseDial(ctx, network, addr)
		}
		targetAddr, err := g.checkAndPinDestination(ctx, addr)
		if err != nil {
			return nil, err
		}
		return baseDial(ctx, network, targetAddr)
	}
}

// WrapHTTPTransport wraps an http.Transport to enforce egress scope checking on every request.
func (g *EgressGuard) WrapHTTPTransport(base *http.Transport) *http.Transport {
	if base == nil {
		base = http.DefaultTransport.(*http.Transport).Clone()
	} else {
		base = base.Clone()
	}

	// Protect against proxy bypass: validate request URL host before proxying
	proxyFn := base.Proxy
	if proxyFn == nil {
		proxyFn = http.ProxyFromEnvironment
	}
	base.Proxy = func(req *http.Request) (*url.URL, error) {
		if g != nil && req != nil && req.URL != nil {
			if err := g.CheckDestination(req.Context(), req.URL.Host); err != nil {
				return nil, err
			}
		}
		if proxyFn != nil {
			return proxyFn(req)
		}
		return nil, nil
	}

	base.DialContext = g.WrapDialContext(base.DialContext)
	return base
}

// WrapHTTPTransportWithGlobal wraps a transport so its proxy selection and
// dialing consult the current process-wide egress guard on every request. The
// lookup is dynamic: a client built before SetGlobalEgressGuard (for example a
// CLI login helper) still enforces a guard installed later, and a client keeps
// working when no guard is installed.
func WrapHTTPTransportWithGlobal(base *http.Transport) *http.Transport {
	if base == nil {
		base = http.DefaultTransport.(*http.Transport).Clone()
	} else {
		base = base.Clone()
	}

	proxyFn := base.Proxy
	if proxyFn == nil {
		proxyFn = http.ProxyFromEnvironment
	}
	base.Proxy = func(req *http.Request) (*url.URL, error) {
		if g := GetGlobalEgressGuard(); g != nil && req != nil && req.URL != nil {
			if err := g.CheckDestination(req.Context(), req.URL.Host); err != nil {
				return nil, err
			}
		}
		if proxyFn != nil {
			return proxyFn(req)
		}
		return nil, nil
	}
	base.DialContext = WrapDialContextWithGlobal(base.DialContext)
	return base
}

// SetGlobalEgressGuard sets the process-wide network egress guard.
func SetGlobalEgressGuard(guard *EgressGuard) {
	globalGuardMu.Lock()
	globalGuard = guard
	globalGuardMu.Unlock()

	if guard != nil {
		// Hook into http.DefaultTransport once, looking the guard up on each
		// request/dial so later guard swaps or clearing take effect too.
		defaultHookOnce.Do(func() {
			defaultTransport, ok := http.DefaultTransport.(*http.Transport)
			if !ok {
				return
			}
			base := defaultTransport.Clone()
			proxyFn := base.Proxy
			if proxyFn == nil {
				proxyFn = http.ProxyFromEnvironment
			}
			defaultTransport.Proxy = func(req *http.Request) (*url.URL, error) {
				if g := GetGlobalEgressGuard(); g != nil && req != nil && req.URL != nil {
					if err := g.CheckDestination(req.Context(), req.URL.Host); err != nil {
						return nil, err
					}
				}
				if proxyFn != nil {
					return proxyFn(req)
				}
				return nil, nil
			}
			defaultTransport.DialContext = WrapDialContextWithGlobal(base.DialContext)
		})
	}
}

// GetGlobalEgressGuard returns the active process-wide egress guard.
func GetGlobalEgressGuard() *EgressGuard {
	globalGuardMu.RLock()
	defer globalGuardMu.RUnlock()
	return globalGuard
}

// WrapDialContextWithGlobal wraps a dial function to check outbound addresses against the global egress guard.
func WrapDialContextWithGlobal(baseDial func(ctx context.Context, network, addr string) (net.Conn, error)) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if baseDial == nil {
		dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
		baseDial = dialer.DialContext
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		// Pace by the original host (before the guard pins an IP) so the
		// exemption list can recognize infrastructure hosts by name.
		paceHost := netpace.CanonicalHost(addr)
		if g := GetGlobalEgressGuard(); g != nil {
			targetAddr, err := g.checkAndPinDestination(ctx, addr)
			if err != nil {
				return nil, err
			}
			addr = targetAddr
		}
		// Politeness governor: pace connections to a target so a run is not a
		// burst. It is inert (zero profile) unless an operator opts in, and it
		// skips exempt infrastructure hosts (model providers, alert bots), so
		// it never slows the traffic that is not the target.
		if pace := netpace.Global(); pace != nil {
			if err := pace.Pace(ctx, paceHost); err != nil {
				return nil, err
			}
		}
		return baseDial(ctx, network, addr)
	}
}
