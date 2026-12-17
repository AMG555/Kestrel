package toolguard

import (
	"reflect"
	"testing"
)

func TestExtractCommandHosts(t *testing.T) {
	cases := []struct {
		in   string
		want []string
	}{
		{`nmap -sV 10.0.0.5 -p 80`, []string{"10.0.0.5"}},
		{`curl https://api.example.com/v1/health`, []string{"api.example.com"}},
		{`nuclei -u http://10.0.0.9:8080 -t cves/`, []string{"10.0.0.9"}},
		{`sqlmap -u "http://target.local/login?id=1"`, []string{"target.local"}},
		{`nmap 192.168.1.0/24`, []string{"192.168.1.0"}},
		{`cat /usr/share/wordlists/dirb.txt`, nil},
		{`./tool --output=/tmp/out.json --config=config.yaml`, nil},
		{`sslyze --regular host.example.org:443`, []string{"host.example.org"}},
		{`curl --url=http://in.example.com/path`, []string{"in.example.com"}},
		{`nmap 10.0.0.1 and 10.0.0.1 again`, []string{"10.0.0.1"}},
		{`curl -s 'https://api.example.com/app.js' | grep -oE '(https?://[^"'\''[:space:]]+|/api/[^"'\''[:space:]]+)' | head -30`, []string{"api.example.com"}},
		{`python3 -c "import ssl, socket\nfrom urllib.parse import urlparse\nr = requests.get(target)\nprint(r.headers, ssock.version(), ssock.getpeercert())\nexcept ssl.sslerror as e: pass"`, nil},
	}
	for _, c := range cases {
		got := ExtractCommandHosts(c.in)
		if len(got) == 0 && len(c.want) == 0 {
			continue
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Fatalf("ExtractCommandHosts(%q) = %#v, want %#v", c.in, got, c.want)
		}
	}
}

func TestCheckCommand_NoPolicyOnlyBlocksIMDS(t *testing.T) {
	g := NewEgressGuard(nil)
	if v := g.CheckCommand(`curl http://anywhere.test/`); v != nil {
		t.Fatalf("no policy should permit arbitrary hosts, got %+v", v)
	}
	if v := g.CheckCommand(`curl http://169.254.169.254/latest/meta-data/`); v == nil {
		t.Fatalf("IMDS must be blocked even without a scope policy")
	}
}

func TestCheckCommand_EnforcesInScope(t *testing.T) {
	policy := &ScopeFilePolicy{
		FailClosed:         true,
		BlockCloudMetadata: true,
		InScopeDomains:     []string{"example.com"},
	}
	g := NewEgressGuard(policy)

	if v := g.CheckCommand(`curl https://api.example.com/x`); v != nil {
		t.Fatalf("in-scope host rejected: %+v", v)
	}
	v := g.CheckCommand(`curl https://evil.test/x`)
	if v == nil {
		t.Fatalf("out-of-scope host not rejected")
	}
	if v.Host != "evil.test" {
		t.Fatalf("violation host = %q", v.Host)
	}
}

func TestCheckCommand_SubprocessEmbeddedTarget(t *testing.T) {
	// The egress guard only sees host-native dials; a tool that embeds the
	// target in its argv must be caught here.
	policy := &ScopeFilePolicy{FailClosed: true, BlockCloudMetadata: true, InScopeDomains: []string{"in.example.com"}}
	g := NewEgressGuard(policy)
	if v := g.CheckCommand(`nmap -sV 10.10.10.10`); v == nil {
		t.Fatalf("out-of-scope IP in command not rejected")
	}
	if v := g.CheckCommand(`nmap -sV in.example.com`); v != nil {
		t.Fatalf("in-scope host in command rejected: %+v", v)
	}
}
