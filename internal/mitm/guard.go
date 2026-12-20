package mitm

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"kestrel/internal/toolguard"
)

// Guard is the proxy's fail-closed destination policy. A destination must:
//  1. be a valid, canonical host without scheme/path/credentials/ambiguity;
//  2. never be a cloud metadata endpoint (unless nothing: metadata is always
//     refused);
//  3. match the configured explicit allowlist when one is present;
//  4. satisfy the configured toolguard scope file when one is present; and
//  5. resolve only to destinations permitted by allow_private (loopback,
//     private, link-local and other non-public addresses require it).
type Guard struct {
	domains      []string
	nets         []*net.IPNet
	scope        *toolguard.ScopeFilePolicy
	allowPrivate bool
	resolver     *net.Resolver
}

// NewGuard compiles a guard from cfg. It loads and parses ScopeFile when set;
// an invalid or unreadable scope file is an error (fail closed).
func NewGuard(cfg Config, resolver *net.Resolver) (*Guard, error) {
	c := cfg.Normalize()
	if len(c.AllowedHosts) == 0 && c.ScopeFile == "" {
		return nil, fmt.Errorf("mitm requires allowed_hosts or scope_file (fail-closed guard)")
	}
	if err := ValidateAllowedHosts(c.AllowedHosts); err != nil {
		return nil, err
	}
	g := &Guard{allowPrivate: c.AllowPrivate, resolver: resolver}
	if g.resolver == nil {
		g.resolver = &net.Resolver{PreferGo: true}
	}
	for _, raw := range c.AllowedHosts {
		if strings.Contains(raw, "/") {
			_, ipNet, err := net.ParseCIDR(raw)
			if err != nil {
				return nil, fmt.Errorf("invalid allowed_hosts CIDR %q: %w", raw, err)
			}
			g.nets = append(g.nets, ipNet)
			continue
		}
		if ip := net.ParseIP(raw); ip != nil {
			if v4 := ip.To4(); v4 != nil {
				g.nets = append(g.nets, &net.IPNet{IP: v4, Mask: net.CIDRMask(32, 32)})
			} else {
				g.nets = append(g.nets, &net.IPNet{IP: ip, Mask: net.CIDRMask(128, 128)})
			}
			continue
		}
		g.domains = append(g.domains, strings.ToLower(raw))
	}
	if c.ScopeFile != "" {
		policy, err := toolguard.LoadScopeFile(c.ScopeFile)
		if err != nil {
			return nil, fmt.Errorf("load mitm scope_file: %w", err)
		}
		g.scope = policy
	}
	return g, nil
}

// AllowedHostPattern reports whether raw matches one of the configured entries
// without resolving DNS. It is used for status/tests, not for enforcement.
func (g *Guard) AllowedHostPattern(raw string) bool {
	if g == nil {
		return false
	}
	host, err := CanonicalHost(raw)
	if err != nil {
		return false
	}
	if g.matchesDomain(host) {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	for _, network := range g.nets {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

func (g *Guard) matchesDomain(host string) bool {
	for _, pattern := range g.domains {
		if matchDomainHost(host, pattern) {
			return true
		}
	}
	return false
}

// matchDomainHost implements the proxy's own domain allowlist semantics:
// an exact pattern matches only that host, while a leading "*." pattern matches
// proper subdomains (not the apex and not a lookalike suffix). Being stricter
// than a suffix match is deliberate for a fail-closed guard.
func matchDomainHost(host, pattern string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	pattern = strings.ToLower(strings.TrimSpace(pattern))
	if host == "" || pattern == "" {
		return false
	}
	if strings.HasPrefix(pattern, "*.") {
		base := pattern[2:]
		if base == "" || host == base {
			return false
		}
		return strings.HasSuffix(host, "."+base)
	}
	return host == pattern
}

func (g *Guard) matchesAllIPs(ips []net.IP) bool {
	if len(g.nets) == 0 || len(ips) == 0 {
		return false
	}
	for _, ip := range ips {
		matched := false
		for _, network := range g.nets {
			if network.Contains(ip) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

// ResolveAllowed validates host against the guard and returns its canonical
// form plus the resolved addresses that are safe to dial. Every resolved
// address must pass the metadata and private-address checks; a single
// forbidden address rejects the destination. Resolution failure is an error,
// never an allow.
func (g *Guard) ResolveAllowed(ctx context.Context, raw string) (string, []net.IP, error) {
	if g == nil {
		return "", nil, fmt.Errorf("%w: proxy guard is not configured", ErrDestinationDenied)
	}
	host, err := CanonicalHost(raw)
	if err != nil {
		return "", nil, fmt.Errorf("%w: %v", ErrDestinationDenied, err)
	}
	if isAlwaysBlockedMetadataHost(host) {
		return "", nil, fmt.Errorf("%w: %s is a cloud metadata endpoint", ErrDestinationDenied, host)
	}
	if len(g.domains) == 0 && len(g.nets) == 0 && g.scope == nil {
		return "", nil, fmt.Errorf("%w: no destination allowlist configured", ErrDestinationDenied)
	}
	domainMatched := g.matchesDomain(host)
	if g.scope != nil {
		allowed, reason := g.scope.EvaluateDestination(ctx, host, g.resolver)
		if !allowed {
			return "", nil, fmt.Errorf("%w: %s (%s)", ErrDestinationDenied, host, reason)
		}
	}

	var ips []net.IP
	if ip := net.ParseIP(host); ip != nil {
		ips = []net.IP{ip}
	} else {
		dnsCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		addrs, lookupErr := g.resolver.LookupIPAddr(dnsCtx, host)
		if lookupErr != nil {
			return "", nil, fmt.Errorf("%w: resolve %s: %v", ErrDestinationDenied, host, lookupErr)
		}
		if len(addrs) == 0 {
			return "", nil, fmt.Errorf("%w: %s did not resolve to any address", ErrDestinationDenied, host)
		}
		seen := make(map[string]bool, len(addrs))
		for _, a := range addrs {
			key := a.IP.String()
			if seen[key] {
				continue
			}
			seen[key] = true
			ips = append(ips, a.IP)
		}
	}

	// Explicit allowlist: a domain pattern match or every resolved IP covered
	// by configured IP/CIDR patterns. When no allowlist is configured (only a
	// scope_file), the scope policy is the allowlist.
	if len(g.domains) > 0 || len(g.nets) > 0 {
		if !domainMatched && !g.matchesAllIPs(ips) {
			return "", nil, fmt.Errorf("%w: %s is not in allowed_hosts", ErrDestinationDenied, host)
		}
	}

	for _, ip := range ips {
		if isAlwaysBlockedMetadataIP(ip) {
			return "", nil, fmt.Errorf("%w: %s resolves to cloud metadata endpoint %s", ErrDestinationDenied, host, ip)
		}
		if !g.allowPrivate && isPrivateOrLocalIP(ip) {
			return "", nil, fmt.Errorf("%w: %s resolves to private/local address %s (set mitm.allow_private for a local lab)", ErrDestinationDenied, host, ip)
		}
	}
	return host, ips, nil
}
