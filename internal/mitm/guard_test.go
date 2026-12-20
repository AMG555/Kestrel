package mitm

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestGuardConstructionFailClosed(t *testing.T) {
	if _, err := NewGuard(Config{AllowPrivate: true}, nil); err == nil {
		t.Fatal("guard without allowed_hosts or scope_file accepted")
	}
	if _, err := NewGuard(Config{AllowedHosts: []string{"bad host"}}, nil); err == nil {
		t.Fatal("guard with invalid host accepted")
	}
	if _, err := NewGuard(Config{ScopeFile: filepath.Join(t.TempDir(), "missing.yaml")}, nil); err == nil {
		t.Fatal("guard with missing scope file accepted")
	}
	badScope := filepath.Join(t.TempDir(), "bad.yaml")
	if err := os.WriteFile(badScope, []byte("in_scope: [not a map\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := NewGuard(Config{ScopeFile: badScope}, nil); err == nil {
		t.Fatal("guard with malformed scope file accepted")
	}
}

func TestGuardDomainMatchingIsStrict(t *testing.T) {
	g, err := NewGuard(Config{AllowedHosts: []string{"example.com", "*.wild.test", "127.0.0.1", "192.0.2.0/24"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]bool{
		"example.com":         true,
		"EXAMPLE.COM":         true,
		"www.example.com":     false, // exact entries do not include subdomains
		"wild.test":           false, // wildcard entries do not include the apex
		"a.wild.test":         true,
		"deep.a.wild.test":    true,
		"badwild.test":        false,
		"a.wild.test.evil":    false,
		"127.0.0.1":           true,
		"192.0.2.77":          true,
		"192.0.3.77":          false,
		"not a host":          false,
		"https://example.com": false,
	}
	for host, want := range cases {
		if got := g.AllowedHostPattern(host); got != want {
			t.Errorf("AllowedHostPattern(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestGuardResolveAllowedWithFakeDNS(t *testing.T) {
	dns := newFakeDNS(t, map[string][]net.IP{
		"example.test":     {net.ParseIP("93.184.216.34")},
		"www.example.test": {net.ParseIP("93.184.216.34")},
		"a.wild.test":      {net.ParseIP("93.184.216.34")},
		"local.test":       {net.ParseIP("127.0.0.1")},
		"mixed.test":       {net.ParseIP("93.184.216.34"), net.ParseIP("169.254.169.254")},
		"cidr.test":        {net.ParseIP("93.184.216.34")},
		"cidrout.test":     {net.ParseIP("93.184.216.35"), net.ParseIP("198.51.100.1")},
		"scoped.test":      {net.ParseIP("93.184.216.34")},
		"sub.scoped.test":  {net.ParseIP("93.184.216.34")},
	})
	resolver := dns.resolver()
	ctx := context.Background()

	allow := func(hosts ...string) *Guard {
		t.Helper()
		g, err := NewGuard(Config{AllowedHosts: hosts, AllowPrivate: false}, resolver)
		if err != nil {
			t.Fatal(err)
		}
		return g
	}

	g := allow("example.test")
	host, ips, err := g.ResolveAllowed(ctx, "example.test")
	if err != nil || host != "example.test" || len(ips) != 1 || ips[0].String() != "93.184.216.34" {
		t.Fatalf("ResolveAllowed(example.test) = %q %v %v", host, ips, err)
	}
	if _, _, err := g.ResolveAllowed(ctx, "www.example.test"); !errors.Is(err, ErrDestinationDenied) {
		t.Fatalf("subdomain allowed by exact entry: %v", err)
	}

	wild := allow("*.wild.test")
	if _, _, err := wild.ResolveAllowed(ctx, "a.wild.test"); err != nil {
		t.Fatalf("wildcard subdomain denied: %v", err)
	}
	if _, _, err := wild.ResolveAllowed(ctx, "wild.test"); !errors.Is(err, ErrDestinationDenied) {
		t.Fatalf("wildcard apex allowed: %v", err)
	}

	local := allow("local.test")
	if _, _, err := local.ResolveAllowed(ctx, "local.test"); !errors.Is(err, ErrDestinationDenied) {
		t.Fatalf("private resolved address allowed without allow_private: %v", err)
	}
	priv, err := NewGuard(Config{AllowedHosts: []string{"local.test", "127.0.0.1"}, AllowPrivate: true}, resolver)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := priv.ResolveAllowed(ctx, "local.test"); err != nil {
		t.Fatalf("private resolved address denied with allow_private: %v", err)
	}
	if _, _, err := priv.ResolveAllowed(ctx, "127.0.0.1"); err != nil {
		t.Fatalf("literal loopback denied with allow_private: %v", err)
	}

	privNoLocal, err := NewGuard(Config{AllowedHosts: []string{"127.0.0.1"}}, resolver)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := privNoLocal.ResolveAllowed(ctx, "127.0.0.1"); !errors.Is(err, ErrDestinationDenied) {
		t.Fatalf("literal loopback allowed without allow_private: %v", err)
	}

	// One forbidden resolved address rejects the destination, even with
	// allow_private set.
	if _, _, err := priv.ResolveAllowed(ctx, "mixed.test"); !errors.Is(err, ErrDestinationDenied) {
		t.Fatalf("mixed public/metadata resolution allowed: %v", err)
	}

	// Cloud metadata endpoints are refused even when explicitly allowlisted and
	// allow_private is true.
	metaGuard, err := NewGuard(Config{
		AllowedHosts: []string{"169.254.169.254", "fd00:ec2::254", "metadata.google.internal", "metadata.azure.com", "mixed.test"},
		AllowPrivate: true,
	}, resolver)
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"169.254.169.254", "fd00:ec2::254", "metadata.google.internal", "metadata.azure.com"} {
		if _, _, err := metaGuard.ResolveAllowed(ctx, host); !errors.Is(err, ErrDestinationDenied) {
			t.Errorf("metadata endpoint %s allowed: %v", host, err)
		}
	}
	if _, _, err := metaGuard.ResolveAllowed(ctx, "mixed.test"); !errors.Is(err, ErrDestinationDenied) {
		t.Fatalf("domain resolving to metadata IP allowed: %v", err)
	}

	// CIDR allowlist requires every resolved address to be inside the CIDR.
	cidr := allow("93.184.216.0/24")
	if _, _, err := cidr.ResolveAllowed(ctx, "cidr.test"); err != nil {
		t.Fatalf("CIDR-matched domain denied: %v", err)
	}
	if _, _, err := cidr.ResolveAllowed(ctx, "cidrout.test"); !errors.Is(err, ErrDestinationDenied) {
		t.Fatalf("partially outside CIDR domain allowed: %v", err)
	}
	if _, _, err := cidr.ResolveAllowed(ctx, "198.51.100.1"); !errors.Is(err, ErrDestinationDenied) {
		t.Fatalf("IP outside CIDR allowed: %v", err)
	}

	// NXDOMAIN and resolver failure are denials, not allows.
	if _, _, err := allow("nx.test").ResolveAllowed(ctx, "nx.test"); !errors.Is(err, ErrDestinationDenied) {
		t.Fatalf("NXDOMAIN allowed: %v", err)
	}
	broken, err := NewGuard(Config{AllowedHosts: []string{"example.test"}}, &net.Resolver{
		PreferGo: true,
		Dial: func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("dns unavailable")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := broken.ResolveAllowed(ctx, "example.test"); !errors.Is(err, ErrDestinationDenied) {
		t.Fatalf("DNS failure allowed: %v", err)
	}

	// Malformed hostnames are denied before resolution.
	if _, _, err := g.ResolveAllowed(ctx, "https://example.test/path"); !errors.Is(err, ErrDestinationDenied) {
		t.Fatalf("malformed host allowed: %v", err)
	}
}

func TestGuardScopeFileIsEnforcedInAdditionToAllowlist(t *testing.T) {
	scopeYAML := `
version: 1
target_name: test
in_scope:
  cidrs: ["192.0.2.0/24"]
  domains: ["scoped.test"]
out_of_scope:
  cidrs: ["192.0.2.99/32"]
  domains: ["blocked.scoped.test"]
options:
  fail_closed: true
  block_cloud_metadata: true
  allow_localhost: false
`
	scopePath := filepath.Join(t.TempDir(), "scope.yaml")
	if err := os.WriteFile(scopePath, []byte(scopeYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	dns := newFakeDNS(t, map[string][]net.IP{
		"scoped.test":         {net.ParseIP("93.184.216.34")},
		"sub.scoped.test":     {net.ParseIP("93.184.216.34")},
		"a.scoped.test":       {net.ParseIP("93.184.216.34")},
		"blocked.scoped.test": {net.ParseIP("93.184.216.34")},
	})
	resolver := dns.resolver()
	ctx := context.Background()

	g, err := NewGuard(Config{
		AllowedHosts: []string{"192.0.2.0/24", "*.scoped.test"},
		ScopeFile:    scopePath,
	}, resolver)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := g.ResolveAllowed(ctx, "192.0.2.10"); err != nil {
		t.Fatalf("in-scope CIDR destination denied: %v", err)
	}
	if _, _, err := g.ResolveAllowed(ctx, "192.0.2.99"); !errors.Is(err, ErrDestinationDenied) {
		t.Fatalf("out-of-scope CIDR destination allowed: %v", err)
	}
	if _, _, err := g.ResolveAllowed(ctx, "a.scoped.test"); err != nil {
		t.Fatalf("in-scope domain allowed by allowlist but denied: %v", err)
	}
	if _, _, err := g.ResolveAllowed(ctx, "blocked.scoped.test"); !errors.Is(err, ErrDestinationDenied) {
		t.Fatalf("out-of-scope domain allowed: %v", err)
	}
	// Allowlisted host not in the scope file is denied.
	if _, _, err := g.ResolveAllowed(ctx, "192.0.2.10"); err != nil {
		t.Fatal(err)
	}
	noScopeHost, err := NewGuard(Config{
		AllowedHosts: []string{"192.0.2.0/24", "93.184.216.34", "*.elsewhere.test"},
		ScopeFile:    scopePath,
	}, resolver)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := noScopeHost.ResolveAllowed(ctx, "93.184.216.34"); !errors.Is(err, ErrDestinationDenied) {
		t.Fatalf("host outside scope file allowed: %v", err)
	}

	// A scope file alone is a valid fail-closed allowlist.
	scopeOnly, err := NewGuard(Config{ScopeFile: scopePath}, resolver)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := scopeOnly.ResolveAllowed(ctx, "192.0.2.10"); err != nil {
		t.Fatalf("scope-only in-scope destination denied: %v", err)
	}
	if _, _, err := scopeOnly.ResolveAllowed(ctx, "8.8.8.8"); !errors.Is(err, ErrDestinationDenied) {
		t.Fatalf("scope-only out-of-scope destination allowed: %v", err)
	}
	if _, _, err := scopeOnly.ResolveAllowed(ctx, "169.254.169.254"); !errors.Is(err, ErrDestinationDenied) {
		t.Fatalf("scope-only metadata destination allowed: %v", err)
	}
}

// fakeDNS is a tiny authoritative UDP DNS responder for deterministic guard
// tests. It answers A queries from a fixed map and returns NXDOMAIN otherwise;
// AAAA queries get an empty answer.
type fakeDNS struct {
	pc      net.PacketConn
	records map[string][]net.IP
	mu      sync.RWMutex
	closed  chan struct{}
}

func newFakeDNS(t *testing.T, records map[string][]net.IP) *fakeDNS {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen fake DNS: %v", err)
	}
	f := &fakeDNS{pc: pc, records: records, closed: make(chan struct{})}
	go f.serve()
	t.Cleanup(func() {
		close(f.closed)
		_ = pc.Close()
	})
	return f
}

func (f *fakeDNS) resolver() *net.Resolver {
	addr := f.pc.LocalAddr().String()
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "udp", addr)
		},
	}
}

func (f *fakeDNS) serve() {
	buf := make([]byte, 2048)
	for {
		n, from, err := f.pc.ReadFrom(buf)
		if err != nil {
			return
		}
		select {
		case <-f.closed:
			return
		default:
		}
		if resp := f.answer(buf[:n]); len(resp) > 0 {
			_, _ = f.pc.WriteTo(resp, from)
		}
	}
}

func (f *fakeDNS) answer(query []byte) []byte {
	if len(query) < 12 {
		return nil
	}
	pos := 12
	name := make([]string, 0, 4)
	for pos < len(query) {
		l := int(query[pos])
		pos++
		if l == 0 {
			break
		}
		if l > 63 || pos+l > len(query) {
			return nil
		}
		name = append(name, strings.ToLower(string(query[pos:pos+l])))
		pos += l
	}
	if pos+4 > len(query) {
		return nil
	}
	qtype := binary.BigEndian.Uint16(query[pos : pos+2])
	questionEnd := pos + 4
	host := strings.Join(name, ".")

	f.mu.RLock()
	ips := append([]net.IP(nil), f.records[host]...)
	f.mu.RUnlock()

	resp := make([]byte, 12, 512)
	copy(resp[0:2], query[0:2])
	if ips == nil && host != "localhost" {
		// Unknown name: NXDOMAIN.
		binary.BigEndian.PutUint16(resp[2:4], 0x8183)
		binary.BigEndian.PutUint16(resp[4:6], 1)
		resp = append(resp, query[12:questionEnd]...)
		return resp
	}
	binary.BigEndian.PutUint16(resp[2:4], 0x8180)
	binary.BigEndian.PutUint16(resp[4:6], 1)
	resp = append(resp, query[12:questionEnd]...)
	answers := uint16(0)
	for _, ip := range ips {
		if qtype == 1 {
			if v4 := ip.To4(); v4 != nil {
				resp = appendAnswer(resp, 1, v4)
				answers++
			}
		} else if qtype == 28 {
			if v4 := ip.To4(); v4 == nil {
				resp = appendAnswer(resp, 28, ip.To16())
				answers++
			}
		}
	}
	binary.BigEndian.PutUint16(resp[6:8], answers)
	return resp
}

func appendAnswer(resp []byte, qtype uint16, data []byte) []byte {
	resp = append(resp, 0xc0, 0x0c) // pointer to question name
	var fixed [10]byte
	binary.BigEndian.PutUint16(fixed[0:2], qtype)
	binary.BigEndian.PutUint16(fixed[2:4], 1) // IN
	binary.BigEndian.PutUint32(fixed[4:8], 60)
	binary.BigEndian.PutUint16(fixed[8:10], uint16(len(data)))
	resp = append(resp, fixed[:]...)
	resp = append(resp, data...)
	return resp
}
