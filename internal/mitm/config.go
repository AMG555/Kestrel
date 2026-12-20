// Package mitm implements a local, opt-in, scope-guarded HTTP interception
// proxy. It is intended for a self-hosted operator who wants to inspect traffic
// from a client configured to use Kestrel as its HTTP proxy. It is off unless
// enabled in configuration, binds to loopback only, and refuses any destination
// that is not explicitly allowlisted (and, when configured, in scope). Cloud
// metadata endpoints are always refused. Private, loopback and link-local
// destinations are refused unless allow_private is explicitly set for a local
// lab.
//
// The proxy can generate a local root CA on disk (private key mode 0600) and
// issue short-lived leaf certificates per host in memory. The CA private key is
// never returned by an API, never logged, and never serialized into captured
// traffic. Captured exchanges are written through the existing traffic store
// API with redacted headers and bounded bodies so they appear alongside the
// platform's other recorded traffic.
package mitm

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"kestrel/internal/toolguard"
)

const (
	// DefaultListenAddr binds the proxy to loopback. It is deliberately not
	// 0.0.0.0: an interception proxy is a local operator tool, not a public
	// service.
	DefaultListenAddr = "127.0.0.1:8888"
	// DefaultMaxBodyBytes bounds each stored request/response body. The true
	// byte count is still recorded alongside the clipped body.
	DefaultMaxBodyBytes = 64 * 1024
	// MaxMaxBodyBytes is the hard cap allowed for a captured body.
	MaxMaxBodyBytes = 1024 * 1024
	// DefaultConnectTimeout bounds TCP connect, TLS handshake and header reads.
	DefaultConnectTimeout = 10 * time.Second
	// MaxConnectTimeout is the hard cap for the selected timeout settings.
	MaxConnectTimeout = 5 * time.Minute
	// DefaultIdleTimeout closes idle client connections.
	DefaultIdleTimeout = 2 * time.Minute
	// MaxIdleTimeout is the hard cap for the idle timeout.
	MaxIdleTimeout = time.Hour
	// DefaultMaxConnections bounds concurrent proxy connections.
	DefaultMaxConnections = 128
	// MaxMaxConnections is the hard cap for concurrent connections.
	MaxMaxConnections = 4096
	// DefaultCAValidFor is the root CA lifetime when not configured.
	DefaultCAValidFor = 10 * 365 * 24 * time.Hour
	// MaxCAValidFor caps the configured root CA lifetime.
	MaxCAValidFor = 10 * 365 * 24 * time.Hour
	// DefaultCARotateBefore rotates the root CA before it expires.
	DefaultCARotateBefore = 30 * 24 * time.Hour
	// MaxCARotateBefore caps the rotation window.
	MaxCARotateBefore = 365 * 24 * time.Hour
	// LeafCertLifetime bounds an issued leaf certificate.
	LeafCertLifetime = 30 * 24 * time.Hour
)

// ErrDestinationDenied marks a request refused by the proxy's scope guard. It
// is wrapped with a human-readable reason by the guard.
var ErrDestinationDenied = errors.New("mitm destination denied")

// ErrDemoDisabled marks an attempt to enable the local proxy in hosted demo
// mode, where arbitrary proxy execution must remain unavailable.
var ErrDemoDisabled = errors.New("mitm proxy is not available in the hosted demo")

// Config is the package-level proxy configuration. It is independent of the
// YAML shape so tests and embedders can construct it directly.
type Config struct {
	// ListenAddr is the loopback host:port to bind. Empty defaults to
	// 127.0.0.1:8888.
	ListenAddr string
	// CADir stores the generated root CA certificate and private key.
	CADir string
	// AllowedHosts is the explicit host/CIDR allowlist. Entries are exact or
	// wildcard domains (example.com, *.example.com), IP addresses, or CIDRs.
	// Empty is only valid when ScopeFile supplies the guard policy.
	AllowedHosts []string
	// ScopeFile is an optional toolguard scope.yaml file. When set it must
	// load cleanly and every destination must also satisfy it.
	ScopeFile string
	// AllowPrivate permits loopback/private/link-local destinations for a local
	// lab. Cloud metadata endpoints remain blocked either way.
	AllowPrivate bool
	// MaxBodyBytes bounds each captured body; zero uses the default.
	MaxBodyBytes int
	// ConnectTimeout bounds connect and TLS handshake operations.
	ConnectTimeout time.Duration
	// IdleTimeout bounds idle client connections.
	IdleTimeout time.Duration
	// CAValidFor is the lifetime of a newly generated root CA.
	CAValidFor time.Duration
	// CARotateBefore rotates an existing root CA when less than this remains.
	CARotateBefore time.Duration
	// MaxConnections bounds concurrent proxy connections.
	MaxConnections int
}

// Normalize fills zero values with conservative defaults and trims string
// fields. It does not validate.
func (c Config) Normalize() Config {
	c.ListenAddr = strings.TrimSpace(c.ListenAddr)
	if c.ListenAddr == "" {
		c.ListenAddr = DefaultListenAddr
	}
	c.CADir = strings.TrimSpace(c.CADir)
	c.ScopeFile = strings.TrimSpace(c.ScopeFile)
	hosts := make([]string, 0, len(c.AllowedHosts))
	for _, h := range c.AllowedHosts {
		hosts = append(hosts, strings.TrimSpace(h))
	}
	c.AllowedHosts = hosts
	if c.MaxBodyBytes == 0 {
		c.MaxBodyBytes = DefaultMaxBodyBytes
	}
	if c.ConnectTimeout == 0 {
		c.ConnectTimeout = DefaultConnectTimeout
	}
	if c.IdleTimeout == 0 {
		c.IdleTimeout = DefaultIdleTimeout
	}
	if c.CAValidFor == 0 {
		c.CAValidFor = DefaultCAValidFor
	}
	if c.CARotateBefore == 0 {
		c.CARotateBefore = DefaultCARotateBefore
	}
	if c.MaxConnections == 0 {
		c.MaxConnections = DefaultMaxConnections
	}
	return c
}

// ValidateConfig validates both the listener/CA guard configuration and the
// bound settings. It expects an effective (Normalize-applied) config, but
// accepts zero values by normalizing internally so callers cannot forget.
func ValidateConfig(c Config) error {
	c = c.Normalize()
	if err := ValidateListenAddr(c.ListenAddr); err != nil {
		return err
	}
	if len(c.AllowedHosts) == 0 && c.ScopeFile == "" {
		return fmt.Errorf("mitm requires allowed_hosts or scope_file (fail-closed guard)")
	}
	if c.CADir == "" {
		return fmt.Errorf("mitm.ca_dir is required")
	}
	if err := ValidateAllowedHosts(c.AllowedHosts); err != nil {
		return err
	}
	if c.MaxBodyBytes < 0 || c.MaxBodyBytes > MaxMaxBodyBytes {
		return fmt.Errorf("mitm.max_body_bytes must be between 0 and %d", MaxMaxBodyBytes)
	}
	if c.ConnectTimeout < 0 || c.ConnectTimeout > MaxConnectTimeout {
		return fmt.Errorf("mitm connect timeout must be between 0 and %s", MaxConnectTimeout)
	}
	if c.IdleTimeout < 0 || c.IdleTimeout > MaxIdleTimeout {
		return fmt.Errorf("mitm idle timeout must be between 0 and %s", MaxIdleTimeout)
	}
	if c.MaxConnections < 0 || c.MaxConnections > MaxMaxConnections {
		return fmt.Errorf("mitm.max_connections must be between 0 and %d", MaxMaxConnections)
	}
	if c.CAValidFor < 0 || c.CAValidFor > MaxCAValidFor {
		return fmt.Errorf("mitm CA validity must be between 0 and %s", MaxCAValidFor)
	}
	if c.CARotateBefore < 0 || c.CARotateBefore > MaxCARotateBefore {
		return fmt.Errorf("mitm CA rotation window must be between 0 and %s", MaxCARotateBefore)
	}
	if c.CARotateBefore >= c.CAValidFor {
		return fmt.Errorf("mitm CA rotation window (%s) must be shorter than CA validity (%s)", c.CARotateBefore, c.CAValidFor)
	}
	return nil
}

// ValidateListenAddr enforces that the proxy listener binds to loopback. An
// interception proxy exposed to a network is a different, much larger security
// decision than a local operator tool, so it is refused rather than silently
// accepted.
func ValidateListenAddr(addr string) error {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return fmt.Errorf("mitm.listen_addr is required")
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("mitm.listen_addr %q is not host:port: %w", addr, err)
	}
	if host == "" {
		return fmt.Errorf("mitm.listen_addr must bind to a loopback address, not all interfaces")
	}
	if err := validatePort(port, true); err != nil {
		return fmt.Errorf("mitm.listen_addr: %w", err)
	}
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("mitm.listen_addr must bind to loopback (127.0.0.0/8, ::1 or localhost), got %q", host)
	}
	return nil
}

// ValidateAllowedHosts validates every configured host pattern.
func ValidateAllowedHosts(hosts []string) error {
	for _, h := range hosts {
		if err := ValidateAllowedHost(h); err != nil {
			return fmt.Errorf("mitm.allowed_hosts: %w", err)
		}
	}
	return nil
}

// ValidateAllowedHost validates one allowlist entry: a domain, wildcard domain
// (leading "*."), IP address or CIDR. Scheme, path, port, userinfo, whitespace
// and ambiguous numeric host forms are refused.
func ValidateAllowedHost(pattern string) error {
	if pattern == "" {
		return fmt.Errorf("empty host pattern")
	}
	if strings.TrimSpace(pattern) != pattern {
		return fmt.Errorf("host pattern %q contains surrounding whitespace", pattern)
	}
	if strings.Contains(pattern, "/") {
		if _, _, err := net.ParseCIDR(pattern); err != nil {
			return fmt.Errorf("invalid CIDR pattern %q: %w", pattern, err)
		}
		return nil
	}
	if ip := net.ParseIP(pattern); ip != nil {
		return nil
	}
	p := strings.ToLower(pattern)
	if strings.HasPrefix(p, "*.") {
		rest := p[2:]
		if strings.Contains(rest, "*") {
			return fmt.Errorf("invalid wildcard host pattern %q", pattern)
		}
		if _, err := canonicalDNSName(rest); err != nil {
			return fmt.Errorf("invalid wildcard host pattern %q: %w", pattern, err)
		}
		return nil
	}
	if strings.Contains(p, "*") {
		return fmt.Errorf("wildcard is only allowed as a leading *.: %q", pattern)
	}
	if _, err := canonicalDNSName(p); err != nil {
		return fmt.Errorf("invalid host pattern %q: %w", pattern, err)
	}
	return nil
}

// CanonicalHost validates and canonicalizes a destination host. It accepts an
// IP literal (IPv4/IPv6, without a zone) or a conventional DNS hostname. It
// rejects schemes, ports, paths, userinfo, whitespace, zone identifiers,
// control characters, non-ASCII names and ambiguous all-numeric forms.
func CanonicalHost(raw string) (string, error) {
	if raw == "" {
		return "", fmt.Errorf("host is empty")
	}
	if strings.TrimSpace(raw) != raw {
		return "", fmt.Errorf("host contains surrounding whitespace")
	}
	for _, r := range raw {
		if r < 0x21 || r > 0x7e {
			return "", fmt.Errorf("host contains a non-printable, space or non-ASCII character")
		}
		if strings.ContainsRune("/\\@?#,;'\"[]", r) {
			return "", fmt.Errorf("host contains an invalid character %q", r)
		}
	}
	if strings.Contains(raw, "%") {
		return "", fmt.Errorf("host contains a zone identifier")
	}
	if ip := net.ParseIP(raw); ip != nil {
		return ip.String(), nil
	}
	h := strings.TrimSuffix(strings.ToLower(raw), ".")
	if h == "" {
		return "", fmt.Errorf("host is empty")
	}
	return canonicalDNSName(h)
}

func canonicalDNSName(name string) (string, error) {
	if name == "" {
		return "", fmt.Errorf("hostname is empty")
	}
	if len(name) > 253 {
		return "", fmt.Errorf("hostname is longer than 253 characters")
	}
	labels := strings.Split(name, ".")
	allNumericish := true
	for _, label := range labels {
		if label == "" {
			return "", fmt.Errorf("hostname contains an empty label")
		}
		if len(label) > 63 {
			return "", fmt.Errorf("hostname label is longer than 63 characters")
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("hostname label starts or ends with a hyphen")
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
				continue
			}
			return "", fmt.Errorf("hostname contains an invalid character %q", c)
		}
		if !isNumericishLabel(label) {
			allNumericish = false
		}
	}
	if allNumericish {
		return "", fmt.Errorf("ambiguous all-numeric host form %q", name)
	}
	return strings.ToLower(name), nil
}

func isNumericishLabel(label string) bool {
	if label == "" {
		return false
	}
	if strings.HasPrefix(label, "0x") && len(label) > 2 {
		for i := 2; i < len(label); i++ {
			c := label[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
				return false
			}
		}
		return true
	}
	for i := 0; i < len(label); i++ {
		if label[i] < '0' || label[i] > '9' {
			return false
		}
	}
	return true
}

func validatePort(port string, allowZero bool) error {
	if port == "" {
		return fmt.Errorf("port is empty")
	}
	n, err := strconv.Atoi(port)
	if err != nil {
		return fmt.Errorf("port %q is not numeric", port)
	}
	if allowZero {
		if n < 0 || n > 65535 {
			return fmt.Errorf("port %d out of range", n)
		}
		return nil
	}
	if n < 1 || n > 65535 {
		return fmt.Errorf("port %d out of range (1-65535)", n)
	}
	return nil
}

// isAlwaysBlockedMetadataHost reports metadata hostnames and known metadata
// literals. These are refused even when allow_private is true.
func isAlwaysBlockedMetadataHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return false
	}
	if toolguard.IsCloudMetadataEndpoint(h) {
		return true
	}
	switch h {
	case "metadata.google.internal", "metadata.azure.com", "instance-data",
		"metadata", "metadata.goog":
		return true
	}
	return false
}

var awsIPv6Metadata = net.ParseIP("fd00:ec2::254")

// isAlwaysBlockedMetadataIP reports cloud metadata IPs. link-local IPv4 is
// already treated as metadata by toolguard; the AWS IPv6 endpoint is included
// explicitly so allow_private cannot reach it.
func isAlwaysBlockedMetadataIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if toolguard.IsCloudMetadataEndpoint(ip.String()) {
		return true
	}
	if ip.Equal(awsIPv6Metadata) {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		if v4[0] == 169 && v4[1] == 254 {
			return true
		}
	}
	return false
}

var cgnatPrefix = &net.IPNet{IP: net.IPv4(100, 64, 0, 0), Mask: net.CIDRMask(10, 32)}

// isPrivateOrLocalIP reports whether an address is loopback, private,
// link-local, CGNAT, unspecified, multicast, broadcast or otherwise not a
// public unicast destination.
func isPrivateOrLocalIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		if v4[0] == 0 || v4[0] >= 240 {
			return true
		}
		if cgnatPrefix.Contains(v4) {
			return true
		}
		ip = v4
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() ||
		!ip.IsGlobalUnicast()
}
