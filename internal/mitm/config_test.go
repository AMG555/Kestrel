package mitm

import (
	"net"
	"strings"
	"testing"
	"time"
)

func TestConfigNormalizeDefaultsAndNegativePreserved(t *testing.T) {
	c := Config{}.Normalize()
	if c.ListenAddr != DefaultListenAddr || c.MaxBodyBytes != DefaultMaxBodyBytes ||
		c.ConnectTimeout != DefaultConnectTimeout || c.IdleTimeout != DefaultIdleTimeout ||
		c.CAValidFor != DefaultCAValidFor || c.CARotateBefore != DefaultCARotateBefore ||
		c.MaxConnections != DefaultMaxConnections {
		t.Fatalf("unexpected normalized defaults: %+v", c)
	}
	if err := ValidateConfig(c); err == nil || !strings.Contains(err.Error(), "allowed_hosts or scope_file") {
		t.Fatalf("ValidateConfig without guard = %v, want fail-closed error", err)
	}

	neg := Config{
		AllowedHosts:   []string{"example.com"},
		CADir:          "/tmp/ca",
		MaxBodyBytes:   -1,
		ConnectTimeout: -time.Second,
		IdleTimeout:    -time.Second,
		MaxConnections: -1,
		CAValidFor:     -time.Hour,
		CARotateBefore: -time.Hour,
	}.Normalize()
	if err := ValidateConfig(neg); err == nil {
		t.Fatal("negative values were silently normalized instead of rejected")
	}
}

func TestValidateConfigBoundsAndGuard(t *testing.T) {
	base := Config{
		ListenAddr:   "127.0.0.1:0",
		CADir:        "/tmp/ca",
		AllowedHosts: []string{"example.com"},
	}
	if err := ValidateConfig(base); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}

	// A scope file alone satisfies the guard requirement, though the file is
	// loaded by NewGuard rather than ValidateConfig.
	scopeOnly := base
	scopeOnly.AllowedHosts = nil
	scopeOnly.ScopeFile = "/tmp/scope.yaml"
	if err := ValidateConfig(scopeOnly); err != nil {
		t.Fatalf("scope-file-only config rejected: %v", err)
	}

	cases := []struct {
		name string
		mod  func(*Config)
		want string
	}{
		{"non-loopback bind", func(c *Config) { c.ListenAddr = "0.0.0.0:8888" }, "loopback"},
		{"all-interfaces wildcard", func(c *Config) { c.ListenAddr = ":8888" }, "loopback"},
		{"LAN bind", func(c *Config) { c.ListenAddr = "192.168.1.10:8888" }, "loopback"},
		{"missing ca dir", func(c *Config) { c.CADir = "" }, "ca_dir"},
		{"body cap", func(c *Config) { c.MaxBodyBytes = MaxMaxBodyBytes + 1 }, "max_body_bytes"},
		{"connect timeout cap", func(c *Config) { c.ConnectTimeout = MaxConnectTimeout + time.Second }, "connect timeout"},
		{"idle timeout cap", func(c *Config) { c.IdleTimeout = MaxIdleTimeout + time.Second }, "idle timeout"},
		{"connection cap", func(c *Config) { c.MaxConnections = MaxMaxConnections + 1 }, "max_connections"},
		{"CA validity cap", func(c *Config) { c.CAValidFor = MaxCAValidFor + time.Hour }, "CA validity"},
		{"rotation window cap", func(c *Config) { c.CARotateBefore = MaxCARotateBefore + time.Hour }, "CA rotation"},
		{"rotation not shorter than validity", func(c *Config) { c.CAValidFor = 24 * time.Hour; c.CARotateBefore = 24 * time.Hour }, "shorter than CA validity"},
		{"bad allowed host", func(c *Config) { c.AllowedHosts = []string{"https://example.com/path"} }, "allowed_hosts"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base
			cfg.AllowedHosts = append([]string(nil), base.AllowedHosts...)
			tc.mod(&cfg)
			err := ValidateConfig(cfg)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("ValidateConfig = %v, want error containing %q", err, tc.want)
			}
		})
	}
}

func TestValidateListenAddr(t *testing.T) {
	for _, good := range []string{"127.0.0.1:8888", "127.0.0.2:0", "[::1]:8888", "localhost:8888"} {
		if err := ValidateListenAddr(good); err != nil {
			t.Errorf("ValidateListenAddr(%q) = %v", good, err)
		}
	}
	for _, bad := range []string{"", "localhost", "0.0.0.0:8888", ":8888", "[::]:8888", "10.0.0.1:8888", "127.0.0.1", "127.0.0.1:99999", "127.0.0.1:-1", "example.com:8888"} {
		if err := ValidateListenAddr(bad); err == nil {
			t.Errorf("ValidateListenAddr(%q) accepted", bad)
		}
	}
}

func TestValidateAllowedHostAndCanonicalHost(t *testing.T) {
	valid := []string{"example.com", "sub.example.com", "*.example.com", "localhost", "127.0.0.1", "::1", "2001:db8::1", "192.0.2.0/24", "2001:db8::/32"}
	for _, pattern := range valid {
		if err := ValidateAllowedHost(pattern); err != nil {
			t.Errorf("ValidateAllowedHost(%q) = %v", pattern, err)
		}
	}
	invalid := []string{
		"", " example.com", "example.com ", "https://example.com", "example.com/path",
		"example.com:443", "user@example.com", "exa mple.com", "*.", "*.*.example.com",
		"foo.*.example.com", "foo*.example.com", "exa_ple.com", "-example.com",
		"example-.com", "example..com", "example.com.", "0177.0.0.1", "2130706433",
		"127.1", "0x7f.0.0.1", "fe80::1%eth0", "example.com\x00", "münchen.example",
		"192.0.2.0/33", "not-a-cidr/bad", "a]b",
	}
	for _, pattern := range invalid {
		if err := ValidateAllowedHost(pattern); err == nil {
			t.Errorf("ValidateAllowedHost(%q) accepted", pattern)
		}
	}

	canon := map[string]string{
		"EXAMPLE.COM":     "example.com",
		"example.com.":    "example.com",
		"127.0.0.1":       "127.0.0.1",
		"2001:db8::1":     "2001:db8::1",
		"Sub.Example.COM": "sub.example.com",
	}
	for raw, want := range canon {
		got, err := CanonicalHost(raw)
		if err != nil || got != want {
			t.Errorf("CanonicalHost(%q) = %q, %v; want %q", raw, got, err, want)
		}
	}
	for _, raw := range []string{"", " example.com", "https://example.com", "example.com:443", "user@example.com", "fe80::1%eth0", "a b", "http://x", "example.com/x", "[::1]", "123456"} {
		if got, err := CanonicalHost(raw); err == nil {
			t.Errorf("CanonicalHost(%q) = %q, want error", raw, got)
		}
	}
}

func TestPrivateAndMetadataClassifiers(t *testing.T) {
	private := []string{
		"127.0.0.1", "127.255.255.254", "10.0.0.1", "172.16.0.1", "192.168.1.1",
		"100.64.0.1", "100.127.255.254", "169.254.1.1", "0.0.0.0", "224.0.0.1",
		"255.255.255.255", "::1", "fc00::1", "fd12::1", "fe80::1", "ff02::1", "::",
	}
	for _, raw := range private {
		ip := parseTestIP(t, raw)
		if !isPrivateOrLocalIP(ip) {
			t.Errorf("isPrivateOrLocalIP(%s) = false, want true", raw)
		}
	}
	public := []string{"8.8.8.8", "1.1.1.1", "93.184.216.34", "2606:4700:4700::1111", "2001:4860:4860::8888"}
	for _, raw := range public {
		ip := parseTestIP(t, raw)
		if isPrivateOrLocalIP(ip) {
			t.Errorf("isPrivateOrLocalIP(%s) = true, want false", raw)
		}
	}
	for _, raw := range []string{"169.254.169.254", "169.254.170.2", "fd00:ec2::254", "169.254.169.253"} {
		if !isAlwaysBlockedMetadataIP(parseTestIP(t, raw)) {
			t.Errorf("metadata IP %s not always blocked", raw)
		}
	}
	for _, host := range []string{"169.254.169.254", "fd00:ec2::254", "metadata.google.internal", "metadata.azure.com", "instance-data", "metadata"} {
		if !isAlwaysBlockedMetadataHost(host) {
			t.Errorf("metadata host %s not always blocked", host)
		}
	}
}

func parseTestIP(t *testing.T, raw string) net.IP {
	t.Helper()
	ip := net.ParseIP(raw)
	if ip == nil {
		t.Fatalf("bad test IP %q", raw)
	}
	return ip
}
