// Package pathguard denies file-tool and shell access to operator credential
// paths that no legitimate engagement step needs to read.
//
// A pentest agent reads attacker-controlled text (scanner output, HTTP bodies,
// error pages) with tools in hand. A prompt-injection payload that persuades it
// to read the operator's SSH key or cloud credentials turns a scan into a
// credential-exfiltration primitive. The egress guard stops the data leaving
// the host; this stops it being collected in the first place.
//
// A Policy is a small ordered list of deny patterns: absolute paths, `~`-
// relative paths, or globs (`*`, `?`, `**`). It matches three kinds of input —
// a filesystem path (from a file tool), the path-like arguments of a tool call,
// and a shell command string (where it looks for the literal deny prefixes, so
// `cat ~/.ssh/id_rsa` is refused without pretending to parse shell). A nil
// *Policy is disabled and every method is a no-op, so callers can consult a
// global policy unconditionally.
package pathguard

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// DefaultDeniedPaths is the credential set denied when an operator enables the
// guard (the default) without supplying their own list. Only operator-secret
// locations are included: a project-local key staged in a workspace is still
// readable, and the patterns are home-relative so they never match a path under
// an engagement directory.
var DefaultDeniedPaths = []string{
	"~/.ssh/**",
	"~/.aws/**",
	"~/.config/gcloud/**",
	"~/.azure/**",
	"~/.kube/config",
	"~/.docker/config.json",
	"~/.netrc",
	"~/.git-credentials",
	"~/.npmrc",
	"~/.pypirc",
	"~/.config/gh/hosts.yml",
	"**/kestrel_deploy_key",
}

// Policy is a compiled deny list. The zero value is not usable; build one with
// New. A nil *Policy is a disabled policy.
type Policy struct {
	rules []rule
}

type rule struct {
	raw string
	// base is the longest literal prefix of the pattern (with `~` expanded).
	// A path at or under base is denied without needing the regexp.
	base string
	// tildeBase is the `~` form of base, kept so a command string that spells
	// the path with `~` is still matched. Empty when the pattern has no `~`.
	tildeBase string
	// segment is the literal file name of the pattern when base is empty (for a
	// pattern such as `**/kestrel_deploy_key`), used to recognize the file name
	// in a shell command.
	segment string
	// re matches a cleaned absolute path against the compiled glob. Nil for a
	// pure-prefix rule.
	re *regexp.Regexp
}

// New compiles patterns into a Policy. A nil/empty slice yields a disabled
// (nil) policy, so a caller can build one unconditionally. A pattern that is
// not a well-formed glob (for example an unmatched `[`) is treated literally
// rather than as a rule that matches nothing.
func New(patterns []string) (*Policy, error) {
	cleaned := make([]string, 0, len(patterns))
	for _, p := range patterns {
		if s := strings.TrimSpace(p); s != "" {
			cleaned = append(cleaned, s)
		}
	}
	if len(cleaned) == 0 {
		return nil, nil
	}
	home, _ := os.UserHomeDir()
	p := &Policy{}
	for _, raw := range cleaned {
		r, err := compileRule(raw, home)
		if err != nil {
			return nil, err
		}
		p.rules = append(p.rules, r)
	}
	return p, nil
}

// Enabled reports whether the policy denies anything.
func (p *Policy) Enabled() bool { return p != nil && len(p.rules) > 0 }

// Rules returns the raw patterns, for diagnostics.
func (p *Policy) Rules() []string {
	if p == nil {
		return nil
	}
	out := make([]string, 0, len(p.rules))
	for _, r := range p.rules {
		out = append(out, r.raw)
	}
	return out
}

// Denied reports whether path falls under a deny rule, returning the matching
// pattern. It is safe on a nil policy (always false).
func (p *Policy) Denied(path string) (string, bool) {
	if !p.Enabled() {
		return "", false
	}
	candidate := strings.TrimSpace(path)
	if candidate == "" {
		return "", false
	}
	expanded := expandTilde(candidate)
	abs := expanded
	if !filepath.IsAbs(abs) {
		if a, err := filepath.Abs(abs); err == nil {
			abs = a
		}
	}
	abs = filepath.Clean(abs)
	for _, r := range p.rules {
		if r.matches(abs) {
			return r.raw, true
		}
	}
	return "", false
}

// CheckArgs scans a tool call's arguments for path-like values and returns the
// first denied path and the rule it matched.
func (p *Policy) CheckArgs(args map[string]interface{}) (path, rule string, denied bool) {
	if !p.Enabled() || len(args) == 0 {
		return "", "", false
	}
	for _, candidate := range pathCandidates(args) {
		if m, ok := p.Denied(candidate); ok {
			return candidate, m, true
		}
	}
	return "", "", false
}

// CheckCommand reports whether a shell command string touches a denied path.
// It deliberately does not parse shell: it looks for the literal deny prefixes
// (in absolute, `~` and `$HOME` spellings), which is exact for the credential
// paths in the default list and cannot be defeated by quoting or indirection.
func (p *Policy) CheckCommand(command string) (rule string, denied bool) {
	if !p.Enabled() {
		return "", false
	}
	cmd := strings.TrimSpace(command)
	if cmd == "" {
		return "", false
	}
	home, _ := os.UserHomeDir()
	for _, r := range p.rules {
		for _, needle := range r.commandNeedles(home) {
			if needle == "" {
				continue
			}
			if strings.Contains(cmd, needle) {
				return r.raw, true
			}
		}
	}
	return "", false
}

func (r rule) matches(abs string) bool {
	if r.base != "" {
		if abs == r.base || strings.HasPrefix(abs, r.base+string(filepath.Separator)) {
			return true
		}
	}
	if r.re != nil && r.re.MatchString(abs) {
		return true
	}
	return false
}

// commandNeedles lists literal substrings whose presence in a command means the
// command reaches this rule's path.
func (r rule) commandNeedles(home string) []string {
	var out []string
	if r.base != "" {
		out = append(out, r.base)
		if r.tildeBase != "" {
			out = append(out, r.tildeBase)
		}
		if home != "" {
			out = append(out, "$HOME"+strings.TrimPrefix(r.base, home), "${HOME}"+strings.TrimPrefix(r.base, home))
		}
	}
	if r.segment != "" && len(r.segment) >= 8 {
		out = append(out, r.segment)
	}
	return out
}

func compileRule(raw, home string) (rule, error) {
	r := rule{raw: raw}
	expanded := expandTildeWith(raw, home)
	r.base = globBase(expanded)
	if strings.HasPrefix(raw, "~") && home != "" {
		r.tildeBase = globBase(raw)
	}
	if r.base == "" {
		r.segment = globBaseSegment(expanded)
	}
	if hasGlobMeta(raw) {
		re, err := globToRegexp(expanded)
		if err != nil {
			return rule{}, err
		}
		r.re = re
	}
	return r, nil
}

// expandTilde rewrites a leading `~` to the current user's home directory.
func expandTilde(p string) string {
	home, _ := os.UserHomeDir()
	return expandTildeWith(p, home)
}

func expandTildeWith(p, home string) string {
	p = strings.TrimSpace(p)
	if home == "" {
		return p
	}
	if p == "~" {
		return home
	}
	if strings.HasPrefix(p, "~/") {
		return filepath.Join(home, p[2:])
	}
	return p
}

// globBase returns the literal path prefix of a pattern, before its first glob
// metacharacter, with any trailing separator removed.
func globBase(pattern string) string {
	idx := strings.IndexAny(pattern, "*?[")
	if idx < 0 {
		return filepath.Clean(pattern)
	}
	base := pattern[:idx]
	base = strings.TrimRight(base, string(filepath.Separator))
	if base == "" {
		return ""
	}
	// A base that is only a drive/root is not useful.
	if base == string(filepath.Separator) {
		return ""
	}
	return filepath.Clean(base)
}

// globBaseSegment returns the literal file name at the end of a pattern whose
// base is empty (e.g. `**/kestrel_deploy_key` -> `kestrel_deploy_key`).
func globBaseSegment(pattern string) string {
	trimmed := strings.TrimRight(pattern, string(filepath.Separator))
	if i := strings.LastIndexAny(trimmed, "*?["); i >= 0 {
		trimmed = trimmed[i+1:]
	}
	if i := strings.LastIndex(trimmed, string(filepath.Separator)); i >= 0 {
		trimmed = trimmed[i+1:]
	}
	if strings.ContainsAny(trimmed, "*?[") {
		return ""
	}
	return trimmed
}

func hasGlobMeta(pattern string) bool {
	return strings.ContainsAny(pattern, "*?[")
}

// globToRegexp compiles a glob (with `**` meaning "any characters, including
// separators") into an anchored regexp over a cleaned absolute path.
func globToRegexp(pattern string) (*regexp.Regexp, error) {
	var b strings.Builder
	b.WriteString("^")
	for i := 0; i < len(pattern); i++ {
		c := pattern[i]
		switch c {
		case '*':
			if i+1 < len(pattern) && pattern[i+1] == '*' {
				b.WriteString(".*")
				i++
			} else {
				b.WriteString("[^" + regexp.QuoteMeta(string(filepath.Separator)) + "]*")
			}
		case '?':
			b.WriteString("[^" + regexp.QuoteMeta(string(filepath.Separator)) + "]")
		case '[':
			end := strings.IndexByte(pattern[i:], ']')
			if end < 0 {
				b.WriteString(regexp.QuoteMeta(string(c)))
				continue
			}
			b.WriteString(pattern[i : i+end+1])
			i += end
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	b.WriteString("$")
	return regexp.Compile(b.String())
}

// pathCandidates returns every string value under a path-ish key of a tool-call
// argument map, recursing into nested maps and arrays.
func pathCandidates(args map[string]interface{}) []string {
	var out []string
	var walk func(prefix string, v interface{})
	walk = func(key string, v interface{}) {
		switch val := v.(type) {
		case string:
			if isPathKey(key) && strings.TrimSpace(val) != "" {
				out = append(out, strings.TrimSpace(val))
			}
		case map[string]interface{}:
			for k, inner := range val {
				walk(k, inner)
			}
		case []interface{}:
			for _, item := range val {
				walk(key, item)
			}
		}
	}
	// Deterministic order: iterate keys sorted so the reported matching path is
	// stable across runs.
	keys := make([]string, 0, len(args))
	for k := range args {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		walk(k, args[k])
	}
	return out
}

// pathKeys are the argument names whose values are filesystem paths.
var pathKeys = map[string]struct{}{
	"path": {}, "file_path": {}, "filepath": {}, "file": {}, "filename": {},
	"dir": {}, "directory": {}, "target_path": {}, "dest": {}, "destination": {},
	"src": {}, "source": {}, "pattern": {}, "glob": {}, "include": {},
}

func isPathKey(key string) bool {
	_, ok := pathKeys[strings.ToLower(strings.TrimSpace(key))]
	return ok
}

// Process-wide policy state: the policy consulted by the agent's file and shell
// choke points, set once at startup.
var (
	globalMu  sync.RWMutex
	globalPol *Policy
)

// SetGlobal installs the process-wide policy consulted by the agent's file and
// shell choke points. A nil policy disables the guard.
func SetGlobal(p *Policy) {
	globalMu.Lock()
	globalPol = p
	globalMu.Unlock()
}

// Global returns the process-wide policy (nil when disabled).
func Global() *Policy {
	globalMu.RLock()
	defer globalMu.RUnlock()
	return globalPol
}
