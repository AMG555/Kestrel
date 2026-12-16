package report

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"kestrel/internal/database"
	"kestrel/internal/mcp"
)

// SurfaceEntry is one host the engagement either declared in scope, discovered
// while testing, or recorded as an asset. It answers the question a reader of a
// pentest report actually asks about coverage: did the work touch this host, and
// did anything come out of it?
type SurfaceEntry struct {
	Host       string    `json:"host"`
	Declared   bool      `json:"declared,omitempty"`
	Executions int       `json:"executions"`
	Findings   int       `json:"findings"`
	Assets     int       `json:"assets,omitempty"`
	LastSeen   time.Time `json:"last_seen,omitempty"`
	// Label is the closed state label materialized for JSON consumers; the
	// method of the same meaning is State(), which Go callers use.
	Label string `json:"state"`
}

// Tested reports whether recorded work reached the host. A declared host with no
// execution and no finding is exactly the gap a coverage ledger exists to show.
func (e SurfaceEntry) Tested() bool {
	return e.Executions > 0 || e.Findings > 0
}

// State is the closed label the report and the console render.
func (e SurfaceEntry) State() string {
	switch {
	case e.Executions > 0:
		return "tested"
	case e.Findings > 0:
		return "finding only"
	case e.Declared:
		return "untested"
	default:
		return "discovered"
	}
}

// stateRank orders entries from the biggest gap to the strongest evidence, so a
// reader meets the hosts nobody touched before the hosts that were tested.
func (e SurfaceEntry) stateRank() int {
	switch e.State() {
	case "untested":
		return 0
	case "finding only":
		return 1
	case "discovered":
		return 2
	default:
		return 3
	}
}

// SurfaceCoverage is the host-level coverage ledger: the declared scope, the
// hosts actually exercised, and the hosts for which work was recorded. It is
// derived from recorded state and never from agent narration, so a run cannot
// claim coverage it did not perform.
type SurfaceCoverage struct {
	Declared       int            `json:"declared"`
	DeclaredTested int            `json:"declared_tested"`
	Observed       int            `json:"observed"`
	WithFindings   int            `json:"with_findings"`
	Entries        []SurfaceEntry `json:"entries"`
}

// Summary is one sentence a report header can print without recomputing counts.
func (s *SurfaceCoverage) Summary() string {
	if s == nil || len(s.Entries) == 0 {
		return ""
	}
	if s.Declared == 0 {
		return fmt.Sprintf("%d host(s) observed across recorded work; %d produced at least one finding. No scope targets were declared, so completeness cannot be measured against a denominator.",
			s.Observed, s.WithFindings)
	}
	pct := 0
	if s.Declared > 0 {
		pct = s.DeclaredTested * 100 / s.Declared
	}
	return fmt.Sprintf("%d of %d declared target host(s) were exercised (%d%%); %d host(s) were observed in total and %d produced at least one finding.",
		s.DeclaredTested, s.Declared, pct, s.Observed, s.WithFindings)
}

// BuildSurfaceCoverage derives host-level coverage from the project's declared
// scope, the recorded tool executions, the assets the run discovered and the
// findings it recorded. Every signal is machine-observed: the scope is stored,
// the executions are stored, the findings are stored.
func BuildSurfaceCoverage(project *database.Project, assets []*database.Asset, execs []*mcp.ToolExecution, vulns []*database.Vulnerability) *SurfaceCoverage {
	byHost := make(map[string]*SurfaceEntry)
	get := func(host string) *SurfaceEntry {
		host = normalizeSurfaceHost(host)
		if host == "" {
			return nil
		}
		e, ok := byHost[host]
		if !ok {
			e = &SurfaceEntry{Host: host}
			byHost[host] = e
		}
		return e
	}

	declaredHosts := declaredScopeHosts(project)
	for _, host := range declaredHosts {
		if e := get(host); e != nil {
			e.Declared = true
		}
	}

	for _, asset := range assets {
		if asset == nil {
			continue
		}
		e := get(firstNonEmpty(asset.Host, asset.Domain))
		if e == nil {
			continue
		}
		e.Assets++
	}

	for _, exec := range execs {
		if exec == nil || exec.Status == mcp.ToolExecutionStatusBlocked {
			// A refused call never reached the host: counting it would let a
			// blocked out-of-scope probe look like coverage.
			continue
		}
		for _, host := range executionHosts(exec) {
			e := get(host)
			if e == nil {
				continue
			}
			e.Executions++
			if exec.StartTime.After(e.LastSeen) {
				e.LastSeen = exec.StartTime
			}
		}
	}

	for _, v := range vulns {
		if v == nil {
			continue
		}
		if e := get(hostFromTarget(v.Target)); e != nil {
			e.Findings++
		}
	}

	out := &SurfaceCoverage{Declared: len(declaredHosts)}
	for _, e := range byHost {
		// Only a recorded execution counts as exercised. A finding with no
		// execution behind it is "finding only": the claim is real enough to
		// keep, but the ledger cannot say the host was tested.
		if e.Declared && e.Executions > 0 {
			out.DeclaredTested++
		}
		if e.Executions > 0 || e.Findings > 0 {
			out.Observed++
		}
		if e.Findings > 0 {
			out.WithFindings++
		}
		entry := *e
		entry.Label = e.State()
		out.Entries = append(out.Entries, entry)
	}
	// Untested declared hosts first: those are the gaps an operator must act on.
	sort.SliceStable(out.Entries, func(i, j int) bool {
		a, b := out.Entries[i], out.Entries[j]
		if a.Declared != b.Declared {
			return a.Declared
		}
		if a.stateRank() != b.stateRank() {
			return a.stateRank() < b.stateRank()
		}
		return a.Host < b.Host
	})
	return out
}

// declaredScopeHosts reads the project's scope document and returns the hosts it
// declares. Wildcards, CIDRs and bare exclusions have no single host to test, so
// they are not counted as a denominator; the scope engine remains the authority
// on what they permit.
func declaredScopeHosts(project *database.Project) []string {
	if project == nil || strings.TrimSpace(project.ScopeJSON) == "" {
		return nil
	}
	var scope struct {
		Targets []string `json:"targets"`
		Domains []string `json:"domains"`
	}
	if err := json.Unmarshal([]byte(project.ScopeJSON), &scope); err != nil {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	for _, raw := range append(scope.Targets, scope.Domains...) {
		host := hostFromTarget(raw)
		if host == "" || strings.Contains(host, "*") || net.ParseIP(host) != nil {
			continue
		}
		if !seen[host] {
			seen[host] = true
			out = append(out, host)
		}
	}
	return out
}

// executionHosts pulls every HTTP host a tool call addressed out of its
// arguments. Only arguments that name a destination are read: a URL/target
// field, or the command line of a fetch command. A header value, query-string
// parameter, payload body or finding record can contain a hostname without the
// run ever visiting it (an Origin header, X-Forwarded-For, an SSRF probe
// parameter), and counting those made the coverage ledger claim hosts nobody
// touched.
func executionHosts(exec *mcp.ToolExecution) []string {
	if exec == nil {
		return nil
	}
	if nonProbeToolNames[strings.ToLower(strings.TrimSpace(exec.ToolName))] {
		return nil
	}
	args := exec.Arguments
	if len(args) == 0 {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	add := func(host string) {
		if host != "" && !seen[host] {
			seen[host] = true
			out = append(out, host)
		}
	}
	// urlValues takes a destination field directly. A URL string names one
	// host (its path/query never adds another); a list is a batch of
	// destinations.
	var urlValues func(v interface{})
	urlValues = func(v interface{}) {
		switch value := v.(type) {
		case string:
			add(hostFromTarget(value))
		case []interface{}:
			for _, item := range value {
				urlValues(item)
			}
		}
	}
	// commandValues reads a shell command line. A bare URL that starts a
	// shell word is a destination; a URL embedded inside a payload argument
	// is data the run sent, not a host it visited.
	var commandValues func(v interface{})
	commandValues = func(v interface{}) {
		switch value := v.(type) {
		case string:
			if !fetchVerbRE.MatchString(value) {
				return
			}
			for _, loc := range embeddedURLRE.FindAllStringIndex(value, -1) {
				if !urlStartsWord(value, loc[0]) {
					continue
				}
				add(hostFromTarget(value[loc[0]:loc[1]]))
			}
		case []interface{}:
			for _, item := range value {
				commandValues(item)
			}
		}
	}
	for key, value := range args {
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "url", "urls", "uri", "uris", "target", "targets", "target_url", "target_urls", "endpoint", "endpoints", "base_url":
			urlValues(value)
		case "command", "commands", "cmd", "script", "shell_command":
			commandValues(value)
		}
	}
	return out
}

// nonProbeToolNames are bookkeeping/deliverable tools whose arguments can carry
// a target URL without any request being sent. Their findings are counted by
// the findings signal, not as an exercised host.
var nonProbeToolNames = map[string]bool{
	"record_vulnerability": true,
	"list_vulnerabilities": true,
	"get_vulnerability":    true,
	"update_vulnerability": true,
	"delete_vulnerability": true,
	"confirm_finding":      true,
	"dedupe_findings":      true,
	"upsert_project_fact":  true,
	"add_project_fact":     true,
	"get_project_fact":     true,
	"list_project_facts":   true,
	"delete_project_fact":  true,
}

// fetchVerbRE recognizes a shell command whose argument fetches a URL. It is
// deliberately narrow: a command payload that happens to contain "http" inside
// another word does not qualify.
var fetchVerbRE = regexp.MustCompile(`(?i)(?:^|[\s;&|(])(curl|wget|http|httpie|xh)(?:\s|$)`)

// embeddedURLRE finds an http(s) URL inside free-form text such as a command
// line. Quotes, shells separators and angle brackets end the URL.
var embeddedURLRE = regexp.MustCompile("(?i)https?://[^\\s\"'<>|;`]+")

// urlStartsWord reports whether the URL at index i in s is the start of a
// shell word: at the beginning, after whitespace or a shell separator, or in
// a quoted word that itself starts there. A URL after "=" inside a query
// string, a JSON value or an HTML attribute does not qualify, except for an
// explicit --url= tail.
func urlStartsWord(s string, i int) bool {
	j := i - 1
	if j >= 0 && (s[j] == '"' || s[j] == '\'') {
		j--
	}
	if j < 0 {
		return true
	}
	switch s[j] {
	case ' ', '\t', '\n', '\r', '(', '`', ';', '&', '|':
		return true
	case '=':
		prefix := strings.ToLower(strings.TrimSpace(s[:j]))
		return strings.HasSuffix(prefix, "--url") || strings.HasSuffix(prefix, "curl url") || strings.HasSuffix(prefix, " -url")
	}
	return false
}

// hostFromTarget extracts a lowercase hostname from a URL, a bare domain or a
// host:port pair. Anything that is not a concrete host (empty, wildcard, CIDR)
// returns "".
func hostFromTarget(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.Contains(raw, "*") {
		return ""
	}
	if _, _, err := net.ParseCIDR(raw); err == nil {
		return ""
	}
	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil {
			return plausibleHost(u.Hostname())
		}
		return ""
	}
	// A bare host (optionally with a port and path).
	if i := strings.IndexAny(raw, "/?# "); i >= 0 {
		raw = raw[:i]
	}
	if host, _, err := net.SplitHostPort(raw); err == nil {
		raw = host
	}
	return plausibleHost(raw)
}

// plausibleHost keeps a real hostname and drops the bare tokens that appear in
// tool arguments (a port number, an HTTP method, a username). Without this a
// coverage table fills with hosts the run never touched.
func plausibleHost(raw string) string {
	raw = normalizeSurfaceHost(raw)
	if raw == "" || raw == "localhost" {
		return raw
	}
	if net.ParseIP(raw) != nil {
		return raw
	}
	// A tool argument is full of strings that are not hosts: a port ("3"), an
	// HTTP method ("GET"), a username ("admin"), and — in a real run — an XSS
	// payload such as "{document.write(searchterms|img". A hostname is a dotted
	// run of DNS labels and nothing else, so an anchored check is the cheapest
	// way to keep the ledger from inventing hosts the run never touched.
	if !hostnameRE.MatchString(raw) {
		return ""
	}
	return raw
}

// hostnameRE is the DNS label grammar: letters, digits and inner hyphens, at
// least two labels. It is deliberately stricter than the resolver (no trailing
// dot except the one normalizeSurfaceHost removes, no underscore, no wildcard).
var hostnameRE = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)

func normalizeSurfaceHost(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	host = strings.TrimSuffix(host, ".")
	host = strings.TrimPrefix(host, "[")
	host = strings.TrimSuffix(host, "]")
	return host
}
