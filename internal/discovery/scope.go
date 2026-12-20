package discovery

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"

	"kestrel/internal/livebrowser"
	"kestrel/internal/toolguard"
)

var (
	// ErrOutOfScope marks a target rejected by the project scope allowlist or
	// an explicit exclude rule.
	ErrOutOfScope = errors.New("target is outside the project scope")
	// ErrUnsafeTarget marks a target rejected by URL safety checks: unsupported
	// scheme, cloud metadata endpoint, or a private/loopback address when
	// allow_private is off.
	ErrUnsafeTarget = errors.New("target is not a safe crawl destination")
)

type projectScopePayload struct {
	Targets []string `json:"targets"`
	Domains []string `json:"domains"`
	Exclude []string `json:"exclude"`
	Notes   string   `json:"notes"`
}

// Scope is the effective crawl scope compiled from a project's scope_json.
// It is fail-closed: an empty or malformed scope document is refused, only
// explicitly listed targets (domains, wildcards, URLs or CIDRs/IPs) are
// allowed, and excludes always win.
type Scope struct {
	policy          *toolguard.ScopeFilePolicy
	excludeURLHosts map[string]bool
	targetURLHosts  map[string]bool
	targetDomains   []string
}

// ParseScope compiles a project scope_json document into a crawl Scope. It
// requires at least one target (scope_json.targets or scope_json.domains).
func ParseScope(raw string) (*Scope, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, fmt.Errorf("%w: project scope_json is empty; add explicit targets before running discovery", ErrOutOfScope)
	}
	var payload projectScopePayload
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		return nil, fmt.Errorf("%w: project scope_json is not valid JSON: %v", ErrOutOfScope, err)
	}
	targets := append(append([]string(nil), payload.Targets...), payload.Domains...)
	if len(cleanNonEmpty(targets)) == 0 {
		return nil, fmt.Errorf("%w: project scope_json has no targets; discovery refuses to crawl without an explicit allowlist", ErrOutOfScope)
	}

	inCIDRs, inDomains, inURLs, err := parseScopeRules(targets, "target")
	if err != nil {
		return nil, err
	}
	outCIDRs, outDomains, outURLs, err := parseScopeRules(payload.Exclude, "exclude")
	if err != nil {
		return nil, err
	}
	excludeURLHosts := make(map[string]bool)
	for _, rawURL := range outURLs {
		if host := toolguard.ExtractHost(rawURL); host != "" {
			excludeURLHosts[host] = true
		}
	}
	targetURLHosts := make(map[string]bool)
	for _, rawURL := range inURLs {
		if host := toolguard.ExtractHost(rawURL); host != "" {
			targetURLHosts[host] = true
		}
	}
	if len(inCIDRs) == 0 && len(inDomains) == 0 && len(inURLs) == 0 {
		return nil, fmt.Errorf("%w: project scope_json has no usable targets", ErrOutOfScope)
	}
	return &Scope{
		policy: &toolguard.ScopeFilePolicy{
			TargetName:         "project",
			FailClosed:         true,
			BlockCloudMetadata: true,
			// Localhost is handled as an explicit target/exclude match, never as
			// an unconditional allow; otherwise loopback would bypass the scope.
			AllowLocalhost:    false,
			InScopeCIDRs:      inCIDRs,
			InScopeDomains:    inDomains,
			InScopeURLs:       inURLs,
			OutOfScopeCIDRs:   outCIDRs,
			OutOfScopeDomains: outDomains,
			OutOfScopeURLs:    outURLs,
		},
		excludeURLHosts: excludeURLHosts,
		targetURLHosts:  targetURLHosts,
		targetDomains:   append([]string(nil), inDomains...),
	}, nil
}

func cleanNonEmpty(values []string) []string {
	out := make([]string, 0, len(values))
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			out = append(out, v)
		}
	}
	return out
}

func parseScopeRules(raws []string, label string) (cidrs []*net.IPNet, domains, urls []string, err error) {
	for _, raw := range raws {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if strings.Contains(raw, "://") {
			u, parseErr := url.Parse(raw)
			if parseErr != nil || u.Hostname() == "" {
				return nil, nil, nil, fmt.Errorf("%w: invalid %s URL %q", ErrOutOfScope, label, raw)
			}
			scheme := strings.ToLower(u.Scheme)
			if scheme != "http" && scheme != "https" {
				return nil, nil, nil, fmt.Errorf("%w: %s URL %q must use http or https", ErrOutOfScope, label, raw)
			}
			urls = append(urls, raw)
			continue
		}
		if strings.Contains(raw, "/") {
			_, ipNet, parseErr := net.ParseCIDR(raw)
			if parseErr != nil || ipNet == nil {
				return nil, nil, nil, fmt.Errorf("%w: invalid %s CIDR %q", ErrOutOfScope, label, raw)
			}
			cidrs = append(cidrs, ipNet)
			continue
		}
		if host, _, splitErr := net.SplitHostPort(raw); splitErr == nil && host != "" {
			raw = host
		}
		raw = strings.Trim(raw, "[]")
		if ip := net.ParseIP(raw); ip != nil {
			cidrs = append(cidrs, singleIPNet(ip))
			continue
		}
		if strings.ContainsAny(raw, " \t\r\n/?") {
			return nil, nil, nil, fmt.Errorf("%w: invalid %s domain %q", ErrOutOfScope, label, raw)
		}
		if strings.Contains(raw, "*") && !strings.HasPrefix(raw, "*.") {
			return nil, nil, nil, fmt.Errorf("%w: invalid %s wildcard %q", ErrOutOfScope, label, raw)
		}
		domains = append(domains, strings.ToLower(raw))
	}
	return cidrs, domains, urls, nil
}

func singleIPNet(ip net.IP) *net.IPNet {
	if v4 := ip.To4(); v4 != nil {
		return &net.IPNet{IP: v4, Mask: net.CIDRMask(32, 32)}
	}
	return &net.IPNet{IP: ip, Mask: net.CIDRMask(128, 128)}
}

// CheckTarget statically evaluates one target (URL, hostname, IP or CIDR)
// against the compiled scope without DNS or network I/O. It applies the same
// fail-closed allowlist/exclude semantics as CheckURL: metadata endpoints are
// refused, excludes always win, and only explicitly listed targets match. It is
// used by the approval scope gate, which must work deterministically offline.
func (s *Scope) CheckTarget(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return fmt.Errorf("%w: target is empty", ErrOutOfScope)
	}
	host := raw
	var targetNet *net.IPNet
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" {
			return fmt.Errorf("%w: invalid target URL %q", ErrOutOfScope, raw)
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme != "http" && scheme != "https" {
			return fmt.Errorf("%w: target URL %q must use http or https", ErrOutOfScope, raw)
		}
		host = u.Hostname()
	} else if _, cidr, err := net.ParseCIDR(raw); err == nil {
		targetNet = cidr
		host = cidr.IP.String()
	} else {
		if h, _, splitErr := net.SplitHostPort(raw); splitErr == nil && h != "" {
			host = h
		}
		host = strings.Trim(host, "[]")
	}
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return fmt.Errorf("%w: target has no host", ErrOutOfScope)
	}
	if toolguard.IsCloudMetadataEndpoint(host) {
		return fmt.Errorf("%w: refusing cloud metadata endpoint %q", ErrOutOfScope, host)
	}
	if s.excludeURLHosts[host] {
		return fmt.Errorf("%w: host %s matches an excluded scope URL", ErrOutOfScope, host)
	}
	for _, pat := range s.policy.OutOfScopeDomains {
		if toolguard.MatchDomainPattern(host, pat) {
			return fmt.Errorf("%w: host %s matches excluded scope pattern %s", ErrOutOfScope, host, pat)
		}
	}
	if targetNet != nil {
		for _, out := range s.policy.OutOfScopeCIDRs {
			if cidrsOverlap(out, targetNet) {
				return fmt.Errorf("%w: network %s overlaps excluded scope CIDR %s", ErrOutOfScope, raw, out.String())
			}
		}
		for _, in := range s.policy.InScopeCIDRs {
			if cidrContainsCIDR(in, targetNet) {
				return nil
			}
		}
		return fmt.Errorf("%w: network %s is not in the project scope allowlist", ErrOutOfScope, raw)
	}
	if ip := net.ParseIP(host); ip != nil {
		for _, out := range s.policy.OutOfScopeCIDRs {
			if out.Contains(ip) {
				return fmt.Errorf("%w: address %s is in excluded scope CIDR %s", ErrOutOfScope, host, out.String())
			}
		}
		for _, in := range s.policy.InScopeCIDRs {
			if in.Contains(ip) {
				return nil
			}
		}
		if s.targetURLHosts[host] {
			return nil
		}
		return fmt.Errorf("%w: address %s is not in the project scope allowlist", ErrOutOfScope, host)
	}
	if s.targetURLHosts[host] {
		return nil
	}
	for _, pat := range s.targetDomains {
		if toolguard.MatchDomainPattern(host, pat) {
			return nil
		}
	}
	return fmt.Errorf("%w: host %s is not in the project scope allowlist", ErrOutOfScope, host)
}

func cidrContainsCIDR(outer, inner *net.IPNet) bool {
	if outer == nil || inner == nil {
		return false
	}
	outerOnes, outerBits := outer.Mask.Size()
	innerOnes, innerBits := inner.Mask.Size()
	if outerBits != innerBits || outerOnes > innerOnes {
		return false
	}
	return outer.Contains(inner.IP)
}

func cidrsOverlap(a, b *net.IPNet) bool {
	if a == nil || b == nil {
		return false
	}
	aOnes, aBits := a.Mask.Size()
	bOnes, bBits := b.Mask.Size()
	if aBits != bBits {
		return false
	}
	if aOnes <= bOnes {
		return a.Contains(b.IP)
	}
	return b.Contains(a.IP)
}

// MayMatchHost is a cheap pre-check used to reject obviously out-of-scope
// hosts before any DNS lookup. It is deliberately permissive: it only returns
// false when no domain/URL rule can match and no CIDR rule could match a
// resolved address.
func (s *Scope) MayMatchHost(host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return false
	}
	if s.excludeURLHosts[host] {
		return false
	}
	for _, pat := range s.policy.OutOfScopeDomains {
		if toolguard.MatchDomainPattern(host, pat) {
			return false
		}
	}
	if s.targetURLHosts[host] {
		return true
	}
	for _, pat := range s.targetDomains {
		if toolguard.MatchDomainPattern(host, pat) {
			return true
		}
	}
	if len(s.policy.InScopeCIDRs) > 0 {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		for _, cidr := range s.policy.InScopeCIDRs {
			if cidr.Contains(ip) {
				return true
			}
		}
	}
	return false
}

// CheckURL validates raw as a crawl destination: http/https only, allowed by
// the compiled project scope and excludes, and safe against cloud metadata and
// private/loopback addresses (unless allowPrivate is set). It is called before
// every request and on every redirect target.
func (s *Scope) CheckURL(ctx context.Context, raw string, allowPrivate bool) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, fmt.Errorf("%w: url is empty", ErrUnsafeTarget)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: parse url: %v", ErrUnsafeTarget, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("%w: url scheme %q is not http or https", ErrUnsafeTarget, u.Scheme)
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return nil, fmt.Errorf("%w: url has no host", ErrUnsafeTarget)
	}
	if toolguard.IsCloudMetadataEndpoint(host) {
		return nil, fmt.Errorf("%w: refusing cloud metadata endpoint %q", ErrUnsafeTarget, host)
	}
	if !s.MayMatchHost(host) {
		return nil, fmt.Errorf("%w: host %s is not in the project scope allowlist", ErrOutOfScope, host)
	}
	if _, err := livebrowser.CheckNavigation(ctx, raw, allowPrivate); err != nil {
		msg := strings.ReplaceAll(err.Error(), "browser.allow_private", "discovery.allow_private")
		return nil, fmt.Errorf("%w: %s", ErrUnsafeTarget, msg)
	}
	// The URL-safety check above resolves the host and blocks metadata/private
	// addresses. EvaluateDestination then applies the scope allowlist/excludes
	// (including CIDR checks on resolved IPs) and fail-closed behavior.
	allowed, reason := s.policy.EvaluateDestination(ctx, u.Host, net.DefaultResolver)
	if !allowed {
		return nil, fmt.Errorf("%w: %s", ErrOutOfScope, reason)
	}
	if s.excludeURLHosts[host] {
		return nil, fmt.Errorf("%w: host %s matches an excluded scope URL", ErrOutOfScope, host)
	}
	return u, nil
}

// CheckResolvedHost re-validates a host and its resolved addresses at dial time
// so a DNS rebinding between the pre-request check and the socket connect
// cannot steer the crawler at an out-of-scope, private or metadata address.
func (s *Scope) CheckResolvedHost(host string, ips []net.IP, allowPrivate bool) error {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return fmt.Errorf("%w: empty host", ErrUnsafeTarget)
	}
	if s.excludeURLHosts[host] {
		return fmt.Errorf("%w: host %s matches an excluded scope URL", ErrOutOfScope, host)
	}
	for _, pat := range s.policy.OutOfScopeDomains {
		if toolguard.MatchDomainPattern(host, pat) {
			return fmt.Errorf("%w: host %s matches out-of-scope rule %s", ErrOutOfScope, host, pat)
		}
	}
	if len(ips) == 0 {
		return fmt.Errorf("%w: host %s did not resolve", ErrUnsafeTarget, host)
	}
	for _, ip := range ips {
		if toolguard.IsCloudMetadataEndpoint(ip.String()) {
			return fmt.Errorf("%w: host %s resolves to cloud metadata endpoint %s", ErrUnsafeTarget, host, ip)
		}
		if !allowPrivate && isPrivateAddress(ip) {
			return fmt.Errorf("%w: host %s resolves to private address %s (set discovery.allow_private to crawl a local lab)", ErrUnsafeTarget, host, ip)
		}
		for _, cidr := range s.policy.OutOfScopeCIDRs {
			if cidr.Contains(ip) {
				return fmt.Errorf("%w: host %s resolves to excluded CIDR %s", ErrOutOfScope, host, cidr.String())
			}
		}
	}

	inScopeHost := s.targetURLHosts[host]
	if !inScopeHost {
		for _, pat := range s.policy.InScopeDomains {
			if toolguard.MatchDomainPattern(host, pat) {
				inScopeHost = true
				break
			}
		}
	}
	if inScopeHost {
		return nil
	}
	// With CIDR-only authorization every resolved address must belong to an
	// authorized CIDR. The transport dials a single resolved address, so
	// accepting when only one of several addresses matched would let another
	// (out-of-scope) answer be the one actually dialed.
	for _, ip := range ips {
		matched := false
		for _, cidr := range s.policy.InScopeCIDRs {
			if cidr.Contains(ip) {
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("%w: host %s resolves to %s which is not in the project scope allowlist", ErrOutOfScope, host, ip)
		}
	}
	return nil
}

// isPrivateAddress reports whether ip is loopback, private, link-local,
// unspecified or multicast. It mirrors the live browser's private-target rule.
func isPrivateAddress(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsUnspecified() || ip.IsMulticast()
}
