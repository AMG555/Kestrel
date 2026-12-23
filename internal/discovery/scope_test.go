package discovery

import (
	"context"
	"errors"
	"net"
	"testing"
)

func TestParseScopeIsFailClosed(t *testing.T) {
	cases := []string{
		"",
		"not json",
		`{"targets":[]}`,
		`{"domains":[]}`,
		`{"targets":[""]}`,
		`{"targets":["ftp://example.com"]}`,
		`{"targets":["bad host/path"]}`,
		`{"targets":["example.com/not-a-cidr"]}`,
		`{"targets":["exa*mple.com"]}`,
		`{"targets":["example.com"],"exclude":["10.0.0.0/not-a-cidr"]}`,
	}
	for _, raw := range cases {
		if scope, err := ParseScope(raw); err == nil || scope != nil {
			t.Errorf("ParseScope(%q) = (%v, %v), want fail-closed error", raw, scope, err)
		} else if !errors.Is(err, ErrOutOfScope) {
			t.Errorf("ParseScope(%q) error = %v, want ErrOutOfScope", raw, err)
		}
	}
}

func TestScopeCheckURLScopeExcludesPrivateAndMetadata(t *testing.T) {
	ctx := context.Background()

	scope, err := ParseScope(`{"targets":["127.0.0.1"],"exclude":["127.0.0.2"]}`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := scope.CheckURL(ctx, "http://127.0.0.1:8080/", false); !errors.Is(err, ErrUnsafeTarget) {
		t.Fatalf("private target without allow_private = %v, want ErrUnsafeTarget", err)
	}
	if got, err := scope.CheckURL(ctx, "http://127.0.0.1:8080/", true); err != nil || got.Hostname() != "127.0.0.1" {
		t.Fatalf("explicit private target with allow_private = %v, %v", got, err)
	}
	if _, err := scope.CheckURL(ctx, "http://127.0.0.2:8080/", true); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("excluded host = %v, want ErrOutOfScope", err)
	}
	if _, err := scope.CheckURL(ctx, "http://127.0.0.3:8080/", true); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("host outside allowlist = %v, want ErrOutOfScope", err)
	}
	if _, err := scope.CheckURL(ctx, "ftp://127.0.0.1/", true); !errors.Is(err, ErrUnsafeTarget) {
		t.Fatalf("non-http scheme = %v, want ErrUnsafeTarget", err)
	}

	// Cloud metadata stays forbidden even when explicitly listed and private
	// crawling is enabled.
	metaScope, err := ParseScope(`{"targets":["169.254.169.254"]}`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := metaScope.CheckURL(ctx, "http://169.254.169.254/latest/meta-data", true); !errors.Is(err, ErrUnsafeTarget) {
		t.Fatalf("metadata endpoint = %v, want ErrUnsafeTarget", err)
	}
}

func TestScopeCIDRAndDomainRules(t *testing.T) {
	ctx := context.Background()
	scope, err := ParseScope(`{"domains":["localhost"],"targets":["10.0.0.0/24"],"exclude":["10.0.0.0/28","blocked.example.test"]}`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := scope.CheckURL(ctx, "http://10.0.0.20:8080/", true); err != nil {
		t.Fatalf("in-scope CIDR address rejected: %v", err)
	}
	if _, err := scope.CheckURL(ctx, "http://10.0.0.5:8080/", true); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("excluded CIDR address = %v, want ErrOutOfScope", err)
	}
	if _, err := scope.CheckURL(ctx, "http://10.0.1.20:8080/", true); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("outside CIDR address = %v, want ErrOutOfScope", err)
	}
	if _, err := scope.CheckURL(ctx, "https://sub.blocked.example.test/", true); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("excluded domain = %v, want ErrOutOfScope", err)
	}
	if _, err := scope.CheckURL(ctx, "http://localhost:8080/", true); err != nil {
		t.Fatalf("explicit localhost domain rejected: %v", err)
	}
}

func TestScopeAcceptsScopeFileAliases(t *testing.T) {
	ctx := context.Background()
	scope, err := ParseScope(`{"in_scope":["https://example.com/app"],"out_of_scope":["*.gov"]}`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := scope.CheckURL(ctx, "https://example.com/app/login", false); err != nil {
		t.Fatalf("in_scope alias target rejected: %v", err)
	}
	if _, err := scope.CheckURL(ctx, "https://other.example/", false); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("host outside alias target = %v, want ErrOutOfScope", err)
	}
	if _, err := scope.CheckURL(ctx, "https://agency.gov/", false); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("out_of_scope alias target = %v, want ErrOutOfScope", err)
	}

	scope, err = ParseScope(`{"in_scope":{"domains":["example.org"],"urls":["https://example.org/"],"cidrs":["10.10.0.0/24"]},"out_of_scope":{"domains":["blocked.example.org"]}}`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := scope.CheckURL(ctx, "http://10.10.0.5:8080/", true); err != nil {
		t.Fatalf("in_scope object CIDR rejected: %v", err)
	}
	if _, err := scope.CheckURL(ctx, "https://blocked.example.org/", true); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("out_of_scope object domain = %v, want ErrOutOfScope", err)
	}
	if got, err := ParseScope(`{"in_scope":42}`); err == nil || got != nil || !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("malformed alias = (%v, %v), want fail-closed ErrOutOfScope", got, err)
	}
}

func TestCheckResolvedHostRejectsRebindingAndMixedCIDRAnswers(t *testing.T) {
	scope, err := ParseScope(`{"targets":["10.0.0.0/24"],"exclude":["10.0.0.0/28"]}`)
	if err != nil {
		t.Fatal(err)
	}
	good := []net.IP{net.ParseIP("10.0.0.20"), net.ParseIP("10.0.0.21")}
	if err := scope.CheckResolvedHost("app.test", good, true); err != nil {
		t.Fatalf("all in-scope resolved IPs rejected: %v", err)
	}
	if err := scope.CheckResolvedHost("app.test", []net.IP{net.ParseIP("10.0.0.20"), net.ParseIP("10.0.1.20")}, true); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("mixed in/out-of-scope answers = %v, want ErrOutOfScope", err)
	}
	if err := scope.CheckResolvedHost("app.test", []net.IP{net.ParseIP("10.0.0.20"), net.ParseIP("169.254.169.254")}, true); !errors.Is(err, ErrUnsafeTarget) {
		t.Fatalf("metadata answer = %v, want ErrUnsafeTarget", err)
	}
	if err := scope.CheckResolvedHost("app.test", []net.IP{net.ParseIP("10.0.0.20")}, false); !errors.Is(err, ErrUnsafeTarget) {
		t.Fatalf("private answer without allow_private = %v, want ErrUnsafeTarget", err)
	}
	if err := scope.CheckResolvedHost("app.test", []net.IP{net.ParseIP("10.0.0.5")}, true); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("excluded CIDR answer = %v, want ErrOutOfScope", err)
	}
}

func TestURLNormalizationAndNodeKeys(t *testing.T) {
	u := mustParseURL("HTTP://Example.COM:80/a b?x=1#frag")
	if got, want := canonicalURL(u), "http://example.com/a%20b?x=1"; got != want {
		t.Fatalf("canonicalURL = %q, want %q", got, want)
	}
	if got := URLNodeKey("http://example.com/"); got != "url:http://example.com/" {
		t.Fatalf("URLNodeKey = %q", got)
	}
	k1 := FormNodeKey("post", "http://example.com/login", []string{"user", "pass"})
	k2 := FormNodeKey("POST", "http://example.com/login", []string{"pass", "user"})
	k3 := FormNodeKey("POST", "http://example.com/login", []string{"user"})
	if k1 != k2 {
		t.Fatalf("form key not order-independent: %q vs %q", k1, k2)
	}
	if k1 == k3 {
		t.Fatalf("forms with different fields collided: %q", k1)
	}
}
