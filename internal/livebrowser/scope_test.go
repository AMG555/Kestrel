package livebrowser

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

func TestParseScopeAcceptsCanonicalAndAliasRules(t *testing.T) {
	scope, err := ParseScope(`{"targets":["app.example.com"],"exclude":["*.cdn.example.com"],"in_scope":["https://api.example.com/v1"],"out_of_scope":["10.0.0.0/28"]}`)
	if err != nil {
		t.Fatalf("ParseScope: %v", err)
	}
	if err := scope.CheckTarget("https://app.example.com/login"); err != nil {
		t.Fatalf("canonical target refused: %v", err)
	}
	if err := scope.CheckTarget("deep.sub.app.example.com"); err != nil {
		t.Fatalf("subdomain target refused: %v", err)
	}
	if err := scope.CheckTarget("api.example.com"); err != nil {
		t.Fatalf("in_scope URL target refused: %v", err)
	}
	if err := scope.CheckTarget("x.cdn.example.com"); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("excluded wildcard = %v, want ErrOutOfScope", err)
	}
	if err := scope.CheckTarget("10.0.0.5"); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("out_of_scope CIDR = %v, want ErrOutOfScope", err)
	}
	if err := scope.CheckTarget("https://other.example/"); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("unlisted target = %v, want ErrOutOfScope", err)
	}
}

func TestScopeCheckTargetCIDRsAndExcludes(t *testing.T) {
	scope, err := ParseScope(`{"targets":["10.0.0.0/24","192.0.2.10"],"exclude":["10.0.0.0/28","https://blocked.example.com"]}`)
	if err != nil {
		t.Fatalf("ParseScope: %v", err)
	}
	if err := scope.CheckTarget("10.0.0.20"); err != nil {
		t.Fatalf("in-CIDR IP refused: %v", err)
	}
	if err := scope.CheckTarget("10.0.0.5"); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("excluded overlapping IP = %v, want ErrOutOfScope", err)
	}
	if err := scope.CheckTarget("10.0.0.0/26"); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("CIDR overlapping exclude = %v, want ErrOutOfScope", err)
	}
	if err := scope.CheckTarget("10.0.0.64/26"); err != nil {
		t.Fatalf("CIDR inside include and outside exclude refused: %v", err)
	}
	if err := scope.CheckTarget("192.0.2.10"); err != nil {
		t.Fatalf("single IP target refused: %v", err)
	}
	if err := scope.CheckTarget("https://blocked.example.com/"); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("excluded URL host = %v, want ErrOutOfScope", err)
	}
	if err := scope.CheckTarget("http://169.254.169.254/"); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("metadata endpoint target = %v, want ErrOutOfScope", err)
	}
}

func TestScopeCheckURLAllowPrivateAndExcludes(t *testing.T) {
	ctx := context.Background()
	scope, err := ParseScope(`{"targets":["127.0.0.1","example.com"],"exclude":["127.0.0.2","*.evil.example"]}`)
	if err != nil {
		t.Fatalf("ParseScope: %v", err)
	}
	if _, err := scope.CheckURL(ctx, "http://127.0.0.1:8080/", false); !errors.Is(err, ErrUnsafeTarget) {
		t.Fatalf("private target without allow_private = %v, want ErrUnsafeTarget", err)
	}
	got, err := scope.CheckURL(ctx, "http://127.0.0.1:8080/", true)
	if err != nil || got.Hostname() != "127.0.0.1" {
		t.Fatalf("private target with allow_private = (%v, %v)", got, err)
	}
	if _, err := scope.CheckURL(ctx, "http://169.254.169.254/latest/meta-data/", true); !errors.Is(err, ErrUnsafeTarget) {
		t.Fatalf("metadata target with allow_private = %v, want ErrUnsafeTarget", err)
	}
	if _, err := scope.CheckURL(ctx, "https://x.evil.example/", true); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("out-of-scope host = %v, want ErrOutOfScope", err)
	}
	if _, err := scope.CheckURL(ctx, "https://example.com/ok", false); err != nil {
		t.Fatalf("in-scope public host refused: %v", err)
	}
	if _, err := scope.CheckURL(ctx, "file:///etc/passwd", true); !errors.Is(err, ErrUnsafeTarget) {
		t.Fatalf("file scheme = %v, want ErrUnsafeTarget", err)
	}
}

func TestScopeMayMatchHostAndCheckResolvedHost(t *testing.T) {
	scope, err := ParseScope(`{"targets":["example.com"],"exclude":["*.bad.example.com"]}`)
	if err != nil {
		t.Fatalf("ParseScope: %v", err)
	}
	if !scope.MayMatchHost("app.example.com") {
		t.Fatal("MayMatchHost rejected in-scope host")
	}
	if scope.MayMatchHost("x.bad.example.com") || scope.MayMatchHost("other.example") {
		t.Fatal("MayMatchHost accepted excluded/out-of-scope hosts")
	}
	cidrScope, err := ParseScope(`{"targets":["10.0.0.0/24"],"exclude":["10.0.0.0/28"]}`)
	if err != nil {
		t.Fatalf("ParseScope CIDR: %v", err)
	}
	if !cidrScope.MayMatchHost("10.0.0.20") || !cidrScope.MayMatchHost("internal.example") {
		t.Fatal("MayMatchHost rejected potential CIDR match")
	}
	if err := cidrScope.CheckTarget("10.0.0.5"); !errors.Is(err, ErrOutOfScope) {
		t.Fatal("excluded CIDR address accepted")
	}
	if err := scope.CheckResolvedHost("app.example.com", []net.IP{net.ParseIP("93.184.216.34")}, false); err != nil {
		t.Fatalf("resolved in-scope domain refused: %v", err)
	}
	if err := scope.CheckResolvedHost("app.example.com", []net.IP{net.ParseIP("10.0.0.5")}, false); !errors.Is(err, ErrUnsafeTarget) && !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("resolved private IP = %v, want unsafe/out-of-scope refusal", err)
	}
	if err := scope.CheckResolvedHost("app.example.com", []net.IP{net.ParseIP("169.254.169.254")}, true); !errors.Is(err, ErrUnsafeTarget) {
		t.Fatalf("resolved metadata IP = %v, want ErrUnsafeTarget", err)
	}
	if err := scope.CheckResolvedHost("x.bad.example.com", []net.IP{net.ParseIP("93.184.216.34")}, false); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("resolved excluded host = %v, want ErrOutOfScope", err)
	}
	if err := scope.CheckResolvedHost("unknown.example", nil, false); !errors.Is(err, ErrUnsafeTarget) {
		t.Fatalf("unresolved host = %v, want ErrUnsafeTarget", err)
	}

	if err := cidrScope.CheckResolvedHost("internal.example", []net.IP{net.ParseIP("10.0.0.20")}, true); err != nil {
		t.Fatalf("resolved in-CIDR IP refused: %v", err)
	}
	if err := cidrScope.CheckResolvedHost("internal.example", []net.IP{net.ParseIP("10.0.0.20"), net.ParseIP("10.0.1.20")}, true); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("mixed CIDR resolution = %v, want ErrOutOfScope", err)
	}
	if err := cidrScope.CheckResolvedHost("internal.example", []net.IP{net.ParseIP("10.0.0.5")}, true); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("resolved excluded CIDR IP = %v, want ErrOutOfScope", err)
	}

	if _, err := cidrScope.CheckURL(context.Background(), "http://10.0.0.20/", true); err != nil {
		t.Fatalf("in-CIDR URL refused: %v", err)
	}
	if _, err := cidrScope.CheckURL(context.Background(), "http://10.0.0.5/", true); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("excluded in-CIDR URL = %v, want ErrOutOfScope", err)
	}
	if _, err := cidrScope.CheckURL(context.Background(), "http://10.0.1.20/", true); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("out-of-CIDR URL = %v, want ErrOutOfScope", err)
	}
}
