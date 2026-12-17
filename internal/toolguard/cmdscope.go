package toolguard

import (
	"context"
	"net"
	"strings"
)

// ExtractCommandHosts scans a command line for embedded network targets — URLs,
// IPv4 addresses, host:port pairs, CIDR blocks and bare domain names — and
// returns the de-duplicated hosts in first-seen order. It is deliberately
// conservative: anything containing a path separator that is neither a URL nor a
// CIDR, or that otherwise does not parse as a host, is ignored, so filesystem
// paths and flags do not become false positives.
func ExtractCommandHosts(cmdline string) []string {
	seen := make(map[string]struct{})
	var hosts []string
	add := func(h string) {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" {
			return
		}
		if _, ok := seen[h]; ok {
			return
		}
		seen[h] = struct{}{}
		hosts = append(hosts, h)
	}

	for _, raw := range strings.Fields(cmdline) {
		tok := trimTokenPunctuation(raw)
		if tok == "" {
			continue
		}
		// Handle "--flag=value" by classifying the value part.
		if i := strings.Index(tok, "="); i > 0 && strings.HasPrefix(tok, "-") {
			tok = trimTokenPunctuation(tok[i+1:])
		}
		if h, ok := classifyCommandToken(tok); ok {
			add(h)
		}
	}
	return hosts
}

// classifyCommandToken returns the host encoded in a single token, if any.
func classifyCommandToken(tok string) (string, bool) {
	if tok == "" {
		return "", false
	}

	// URL form: keep only the authority host. A regex fragment such as
	// "https?://..." is not an authority and must not become a fake host.
	if strings.Contains(tok, "://") {
		if h := ExtractHost(tok); h != "" && (net.ParseIP(h) != nil || looksLikeHostname(h)) {
			return h, true
		}
		return "", false
	}

	// CIDR or single IP with optional prefix length.
	if strings.Contains(tok, "/") {
		if _, ipNet, err := net.ParseCIDR(tok); err == nil && ipNet != nil {
			return ipNet.IP.String(), true
		}
		// A path-like token (contains '/') that is not a CIDR is not a host.
		return "", false
	}

	// Bare IP literal.
	if ip := net.ParseIP(tok); ip != nil {
		return ip.String(), true
	}

	// host:port (including bracketed IPv6).
	if h, _, err := net.SplitHostPort(tok); err == nil {
		h = strings.Trim(h, "[]")
		if net.ParseIP(h) != nil || looksLikeHostname(h) {
			return h, true
		}
	}

	// Bare domain name.
	if looksLikeHostname(tok) {
		return tok, true
	}
	return "", false
}

// trimTokenPunctuation removes surrounding shell/punctuation characters that
// commonly wrap a host in a command line (quotes, parentheses, trailing commas).
func trimTokenPunctuation(tok string) string {
	return strings.Trim(tok, `"'`+"`"+`()[]{},;`)
}

// looksLikeHostname reports whether s is a plausible DNS name: dot-separated
// labels with a 2+ letter alphabetic TLD. Common file extensions are rejected so
// filenames in a command (config.yaml, out.json, results.csv) are not mistaken
// for hosts.
func looksLikeHostname(s string) bool {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" || strings.ContainsAny(s, " /\\:@") {
		return false
	}
	labels := strings.Split(s, ".")
	if len(labels) < 2 {
		return false
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 {
			return false
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
				continue
			}
			return false
		}
	}
	tld := labels[len(labels)-1]
	if len(tld) < 2 {
		return false
	}
	for i := 0; i < len(tld); i++ {
		if tld[i] < 'a' || tld[i] > 'z' {
			return false
		}
	}
	if fileExtensionTLDs[tld] {
		return false
	}
	return true
}

// fileExtensionTLDs lists suffixes that are far more likely to be file
// extensions than DNS TLDs in a command line.
var fileExtensionTLDs = map[string]bool{
	"yaml": true, "yml": true, "json": true, "jsonl": true, "txt": true,
	"xml": true, "csv": true, "md": true, "log": true, "conf": true,
	"cfg": true, "ini": true, "sh": true, "py": true, "js": true, "ts": true,
	"jsx": true, "tsx": true, "go": true, "mod": true, "sum": true, "lock": true,
	"html": true, "htm": true, "db": true, "sqlite": true, "sqlite3": true,
	"pem": true, "key": true, "crt": true, "cer": true, "png": true, "jpg": true,
	"jpeg": true, "gif": true, "svg": true, "pdf": true, "zip": true, "tar": true,
	"gz": true, "sarif": true, "cef": true, "stix": true, "docx": true,
	"xlsx": true, "mmdb": true, "dat": true, "bin": true,
	// Common code attribute/identifier suffixes that appear in Python and
	// shell one-liners (response.headers, ssock.version(), urllib.parse) and
	// are not DNS TLDs. Keeping them out of host extraction stops the scope
	// guard treating ordinary script expressions as out-of-scope hosts.
	"parse": true, "headers": true, "version": true, "getpeercert": true,
	"urlparse": true, "urlencode": true, "getresponse": true, "settimeout": true,
	"makefile": true, "selected_alpn_protocol": true, "cipher": true,
	"readline": true, "readlines": true, "splitlines": true,
	"get": true, "post": true, "put": true, "patch": true, "delete": true,
	"head": true, "options": true, "request": true, "response": true,
	"send": true, "recv": true, "decode": true, "encode": true, "close": true,
	"read": true, "write": true, "items": true, "keys": true, "values": true,
	"lower": true, "upper": true, "strip": true, "split": true, "join": true,
	"format": true, "loads": true, "dumps": true, "append": true, "extend": true,
	"update": true, "content": true, "status": true, "body": true, "text": true,
	"url": true, "host": true, "port": true, "path": true, "query": true,
	"sslerror": true, "certificateerror": true, "timeout": true, "gaierror": true,
	"herror": true, "valueerror": true, "typeerror": true, "keyerror": true,
	"error": true, "exception": true,
}

// CommandScopeViolation describes a host embedded in a command that the scope
// policy forbids.
type CommandScopeViolation struct {
	Host   string
	Reason string
}

// CheckCommand extracts embedded hosts from a command line and evaluates each
// against the guard's scope policy. It returns the first violation, or nil. With
// no scope policy configured, only cloud metadata endpoints are rejected.
func (g *EgressGuard) CheckCommand(cmdline string) *CommandScopeViolation {
	hosts := ExtractCommandHosts(cmdline)
	if len(hosts) == 0 {
		return nil
	}
	var policy *ScopeFilePolicy
	if g != nil {
		policy = g.Policy()
	}
	for _, h := range hosts {
		if IsCloudMetadataEndpoint(h) {
			return &CommandScopeViolation{
				Host:   h,
				Reason: "cloud metadata endpoint (IMDS) is forbidden by ToolGuard",
			}
		}
		if policy == nil {
			continue
		}
		allowed, reason := policy.EvaluateDestination(context.Background(), h, nil)
		if !allowed {
			return &CommandScopeViolation{Host: h, Reason: reason}
		}
	}
	return nil
}
