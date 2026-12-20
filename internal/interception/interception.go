// Package interception implements the pure approval-policy layer that refines
// Kestrel's human-in-the-loop tool approval.
//
// It is deliberately additive: rules are only consulted after the existing HITL
// check has already decided that a tool call requires approval, so an
// unconfigured installation (interception.enabled=false, the default) behaves
// exactly as before. Rules are ordered allow/deny entries matched against a
// tool name and bounded argument conditions (substring, RE2 regular expression
// and argv-prefix). Deny rules always take precedence over allow rules, so an
// earlier allow cannot mask a later deny.
//
// The package also provides helper logic for the per-task turbo exception and
// the per-project target-scope gate. Those are wired in internal/handler; this
// package stays deterministic and performs no I/O.
package interception

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"kestrel/internal/commandguard"
	"kestrel/internal/discovery"
)

const (
	// ActionAllow approves a matched call without asking the reviewer.
	ActionAllow = "allow"
	// ActionDeny rejects a matched call.
	ActionDeny = "deny"
	// ActionNone means no rule matched.
	ActionNone = "none"

	// MaxRules bounds the number of configured rules.
	MaxRules = 100
	// MaxRuleNameLen bounds a rule name (used in provenance as rule:<name>).
	MaxRuleNameLen = 64
	// MaxToolLen bounds a tool pattern.
	MaxToolLen = 128
	// MaxRulesContains bounds arguments_contains entries per rule.
	MaxRulesContains = 16
	// MaxContainsLen bounds one arguments_contains string.
	MaxContainsLen = 256
	// MaxRegexLen bounds one RE2 expression.
	MaxRegexLen = 512
	// MaxArgvPrefix bounds one argv_prefix token list.
	MaxArgvPrefix = 16
	// MaxArgvTokenLen bounds one argv_prefix token.
	MaxArgvTokenLen = 128
	// MaxReasonLen bounds a rule reason stored in approval logs.
	MaxReasonLen = 256
	// MaxArgumentsBytes bounds the tool arguments inspected by a policy.
	MaxArgumentsBytes = 1 << 20
	// MaxArgumentStrings bounds decoded string leaves inspected per call.
	MaxArgumentStrings = 256

	// DefaultTurboTTLSeconds is the default per-task turbo lifetime.
	DefaultTurboTTLSeconds = 300
	// DefaultTurboMaxTTLSeconds is the default maximum turbo lifetime.
	DefaultTurboMaxTTLSeconds = 3600
	// HardTurboTTLSeconds is the hard upper bound on turbo lifetime.
	HardTurboTTLSeconds = 86400

	// ScopeGateDecidedBy is the provenance label for scope-gate decisions.
	ScopeGateDecidedBy = "scope_gate"
	// TurboDecidedBy is the provenance label for turbo approvals.
	TurboDecidedBy = "turbo"
)

var (
	ruleNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)
	toolPatternRe   = regexp.MustCompile(`^[a-zA-Z0-9_.:/-]+\*?$`)
)

// Config is the YAML/JSON configuration for interception. It is off by
// default. Rules are validated even while disabled so a malformed policy cannot
// be silently skipped and later enabled by a single boolean flip.
type Config struct {
	// Enabled turns the interception policy layer on. Rules, turbo and the
	// project scope gate are only consulted while this is true, and only after
	// existing HITL would already have asked for approval.
	Enabled bool `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	// Rules are ordered allow/deny entries. Deny rules take precedence over
	// allow rules. Argument conditions inside a rule are ANDed; entries within
	// arguments_contains must all be present.
	Rules []RuleConfig `yaml:"rules,omitempty" json:"rules,omitempty"`
	// Turbo configures the per-task auto-approval exception.
	Turbo TurboConfig `yaml:"turbo,omitempty" json:"turbo,omitempty"`
}

// RuleConfig describes one interception rule.
type RuleConfig struct {
	// Name identifies the rule in provenance (rule:<name>) and logs.
	Name string `yaml:"name" json:"name"`
	// Action is allow or deny.
	Action string `yaml:"action" json:"action"`
	// Tool is an exact tool name or a trailing-wildcard prefix such as browser_*.
	Tool string `yaml:"tool" json:"tool"`
	// ArgumentsContains matches when every listed substring occurs in the raw
	// arguments JSON or any decoded string argument value.
	ArgumentsContains []string `yaml:"arguments_contains,omitempty" json:"arguments_contains,omitempty"`
	// ArgumentsRegex is a Go RE2 expression matched against the raw arguments
	// JSON or any decoded string argument value.
	ArgumentsRegex string `yaml:"arguments_regex,omitempty" json:"arguments_regex,omitempty"`
	// ArgvPrefix matches when any command-bearing string argument parses (with
	// the quote-aware command parser) into argv tokens beginning with these
	// tokens. The first token is compared by base name, case-insensitively.
	ArgvPrefix []string `yaml:"argv_prefix,omitempty" json:"argv_prefix,omitempty"`
	// Reason is recorded as the approval comment when this rule decides a call.
	Reason string `yaml:"reason,omitempty" json:"reason,omitempty"`
}

// TurboConfig configures per-task turbo approval. Turbo only auto-approves a
// call that already required HITL approval, never a dangerous tool and never
// when a deny rule or scope gate matched.
type TurboConfig struct {
	Enabled bool `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	// DefaultTTLSeconds is used when an operator enables turbo without a TTL
	// (default 300, hard cap 86400).
	DefaultTTLSeconds int `yaml:"default_ttl_seconds,omitempty" json:"default_ttl_seconds,omitempty"`
	// MaxTTLSeconds is the upper bound a toggle may request (default 3600,
	// hard cap 86400).
	MaxTTLSeconds int `yaml:"max_ttl_seconds,omitempty" json:"max_ttl_seconds,omitempty"`
}

// Decision is the outcome of evaluating configured rules.
type Decision struct {
	Action    string
	Rule      string
	Reason    string
	DecidedBy string
}

// Policy is a compiled, immutable interception policy.
type Policy struct {
	enabled bool
	rules   []compiledRule
	turbo   TurboConfig
}

type compiledRule struct {
	name       string
	action     string
	tool       string
	contains   []string
	regex      *regexp.Regexp
	argvPrefix []string
	reason     string
}

// Compile validates cfg and returns an immutable policy. Validation is
// fail-closed: a duplicate name, unsupported action, unsafe name, invalid tool
// pattern, invalid regular expression, empty/oversized condition or invalid
// TTL range is an error even when cfg.Enabled is false.
func Compile(cfg Config) (*Policy, error) {
	if len(cfg.Rules) > MaxRules {
		return nil, fmt.Errorf("interception: at most %d rules are allowed", MaxRules)
	}
	seenNames := make(map[string]struct{}, len(cfg.Rules))
	rules := make([]compiledRule, 0, len(cfg.Rules))
	for i, raw := range cfg.Rules {
		name := strings.ToLower(strings.TrimSpace(raw.Name))
		if name == "" {
			return nil, fmt.Errorf("interception: rules[%d].name is required", i)
		}
		if len(name) > MaxRuleNameLen || !ruleNamePattern.MatchString(name) {
			return nil, fmt.Errorf("interception: rules[%d].name must be 1-%d characters of letters, digits, '.', '_' or '-'", i, MaxRuleNameLen)
		}
		if _, dup := seenNames[name]; dup {
			return nil, fmt.Errorf("interception: rules[%d].name %q is duplicated", i, name)
		}
		seenNames[name] = struct{}{}
		action := strings.ToLower(strings.TrimSpace(raw.Action))
		if action != ActionAllow && action != ActionDeny {
			return nil, fmt.Errorf("interception: rules[%d].action must be allow or deny", i)
		}
		tool := strings.ToLower(strings.TrimSpace(raw.Tool))
		if tool == "" || len(tool) > MaxToolLen || !toolPatternRe.MatchString(tool) {
			return nil, fmt.Errorf("interception: rules[%d].tool must be a tool name or trailing-wildcard pattern", i)
		}
		if len(raw.ArgumentsContains) > MaxRulesContains {
			return nil, fmt.Errorf("interception: rules[%d].arguments_contains has more than %d entries", i, MaxRulesContains)
		}
		contains := make([]string, 0, len(raw.ArgumentsContains))
		for j, needle := range raw.ArgumentsContains {
			needle = strings.TrimSpace(needle)
			if needle == "" {
				return nil, fmt.Errorf("interception: rules[%d].arguments_contains[%d] must not be empty", i, j)
			}
			if utf8.RuneCountInString(needle) > MaxContainsLen {
				return nil, fmt.Errorf("interception: rules[%d].arguments_contains[%d] exceeds %d characters", i, j, MaxContainsLen)
			}
			if hasControl(needle) {
				return nil, fmt.Errorf("interception: rules[%d].arguments_contains[%d] contains control characters", i, j)
			}
			contains = append(contains, needle)
		}
		var re *regexp.Regexp
		pattern := strings.TrimSpace(raw.ArgumentsRegex)
		if pattern != "" {
			if len(pattern) > MaxRegexLen {
				return nil, fmt.Errorf("interception: rules[%d].arguments_regex exceeds %d bytes", i, MaxRegexLen)
			}
			compiled, err := regexp.Compile(pattern)
			if err != nil {
				return nil, fmt.Errorf("interception: rules[%d].arguments_regex is invalid: %w", i, err)
			}
			re = compiled
		}
		if len(raw.ArgvPrefix) > MaxArgvPrefix {
			return nil, fmt.Errorf("interception: rules[%d].argv_prefix has more than %d tokens", i, MaxArgvPrefix)
		}
		argvPrefix := make([]string, 0, len(raw.ArgvPrefix))
		for j, token := range raw.ArgvPrefix {
			token = strings.TrimSpace(token)
			if token == "" {
				return nil, fmt.Errorf("interception: rules[%d].argv_prefix[%d] must not be empty", i, j)
			}
			if utf8.RuneCountInString(token) > MaxArgvTokenLen {
				return nil, fmt.Errorf("interception: rules[%d].argv_prefix[%d] exceeds %d characters", i, j, MaxArgvTokenLen)
			}
			if hasControl(token) {
				return nil, fmt.Errorf("interception: rules[%d].argv_prefix[%d] contains control characters", i, j)
			}
			argvPrefix = append(argvPrefix, token)
		}
		reason := strings.TrimSpace(raw.Reason)
		if utf8.RuneCountInString(reason) > MaxReasonLen {
			return nil, fmt.Errorf("interception: rules[%d].reason exceeds %d characters", i, MaxReasonLen)
		}
		if hasControl(reason) {
			return nil, fmt.Errorf("interception: rules[%d].reason contains control characters", i)
		}
		if reason == "" {
			reason = fmt.Sprintf("matched %s rule %s", action, name)
		}
		rules = append(rules, compiledRule{
			name:       name,
			action:     action,
			tool:       tool,
			contains:   contains,
			regex:      re,
			argvPrefix: argvPrefix,
			reason:     reason,
		})
	}
	turbo, err := normalizeTurboConfig(cfg.Turbo)
	if err != nil {
		return nil, err
	}
	return &Policy{enabled: cfg.Enabled, rules: rules, turbo: turbo}, nil
}

func normalizeTurboConfig(t TurboConfig) (TurboConfig, error) {
	if t.DefaultTTLSeconds < 0 {
		return t, fmt.Errorf("interception: turbo.default_ttl_seconds must not be negative")
	}
	if t.MaxTTLSeconds < 0 {
		return t, fmt.Errorf("interception: turbo.max_ttl_seconds must not be negative")
	}
	maxTTL := t.MaxTTLSeconds
	if maxTTL == 0 {
		maxTTL = DefaultTurboMaxTTLSeconds
	}
	if maxTTL > HardTurboTTLSeconds {
		return t, fmt.Errorf("interception: turbo.max_ttl_seconds must not exceed %d", HardTurboTTLSeconds)
	}
	defaultTTL := t.DefaultTTLSeconds
	if defaultTTL == 0 {
		defaultTTL = DefaultTurboTTLSeconds
	}
	if defaultTTL > maxTTL {
		return t, fmt.Errorf("interception: turbo.default_ttl_seconds must not exceed turbo.max_ttl_seconds")
	}
	if defaultTTL > HardTurboTTLSeconds {
		return t, fmt.Errorf("interception: turbo.default_ttl_seconds must not exceed %d", HardTurboTTLSeconds)
	}
	t.DefaultTTLSeconds = defaultTTL
	t.MaxTTLSeconds = maxTTL
	return t, nil
}

// ValidateConfig validates an interception configuration without retaining a
// compiled policy. Configuration loading uses it to fail closed on malformed
// rules even when interception is disabled.
func ValidateConfig(cfg Config) error {
	_, err := Compile(cfg)
	return err
}

// Enabled reports whether the policy layer is active. A disabled policy never
// decides a tool call.
func (p *Policy) Enabled() bool {
	return p != nil && p.enabled
}

// TurboEnabled reports whether turbo approval is enabled by configuration.
func (p *Policy) TurboEnabled() bool {
	return p != nil && p.enabled && p.turbo.Enabled
}

// TurboDefaultTTLSeconds returns the normalized default turbo TTL.
func (p *Policy) TurboDefaultTTLSeconds() int {
	if p == nil || p.turbo.DefaultTTLSeconds <= 0 {
		return DefaultTurboTTLSeconds
	}
	return p.turbo.DefaultTTLSeconds
}

// TurboMaxTTLSeconds returns the normalized maximum turbo TTL.
func (p *Policy) TurboMaxTTLSeconds() int {
	if p == nil || p.turbo.MaxTTLSeconds <= 0 {
		return DefaultTurboMaxTTLSeconds
	}
	return p.turbo.MaxTTLSeconds
}

// NormalizeTurboTTL resolves a requested per-task turbo lifetime against the
// configured default and maximum. Zero requests the default, negative values
// are rejected, and a request above the configured (or hard) maximum is refused
// rather than silently shortened so the caller sees the actual bound.
func NormalizeTurboTTL(requested, defaultTTL, maxTTL int) (int, error) {
	if defaultTTL <= 0 {
		defaultTTL = DefaultTurboTTLSeconds
	}
	if maxTTL <= 0 {
		maxTTL = DefaultTurboMaxTTLSeconds
	}
	if maxTTL > HardTurboTTLSeconds {
		maxTTL = HardTurboTTLSeconds
	}
	if defaultTTL > maxTTL {
		defaultTTL = maxTTL
	}
	if requested < 0 {
		return 0, fmt.Errorf("interception: ttl_seconds must not be negative")
	}
	if requested == 0 {
		requested = defaultTTL
	}
	if requested > maxTTL {
		return 0, fmt.Errorf("interception: ttl_seconds must not exceed %d", maxTTL)
	}
	return requested, nil
}

// RuleNames returns configured rule names in order. It is used by status
// responses and tests; the names are validated and safe to display.
func (p *Policy) RuleNames() []string {
	if p == nil {
		return nil
	}
	out := make([]string, 0, len(p.rules))
	for _, r := range p.rules {
		out = append(out, r.name)
	}
	return out
}

// Evaluate applies the configured rules to one tool call. It returns ActionNone
// when the policy is disabled or no rule matches. Deny rules take precedence:
// all rules are scanned and the first matching deny wins even if an allow rule
// matched earlier; otherwise the first matching allow wins.
func (p *Policy) Evaluate(toolName, arguments string) Decision {
	none := Decision{Action: ActionNone}
	if !p.Enabled() {
		return none
	}
	if len(arguments) > MaxArgumentsBytes {
		return Decision{
			Action:    ActionDeny,
			Rule:      "policy_arguments_limit",
			Reason:    fmt.Sprintf("arguments exceed the %d-byte interception inspection limit", MaxArgumentsBytes),
			DecidedBy: "rule:policy_arguments_limit",
		}
	}
	view := newArgumentView(toolName, arguments)
	toolLower := strings.ToLower(strings.TrimSpace(toolName))
	var allowed *compiledRule
	for i := range p.rules {
		r := &p.rules[i]
		if !matchToolPattern(r.tool, toolLower) {
			continue
		}
		if !r.matches(view) {
			continue
		}
		if r.action == ActionDeny {
			return Decision{
				Action:    ActionDeny,
				Rule:      r.name,
				Reason:    r.reason,
				DecidedBy: "rule:" + r.name,
			}
		}
		if allowed == nil {
			allowed = r
		}
	}
	if allowed != nil {
		return Decision{
			Action:    ActionAllow,
			Rule:      allowed.name,
			Reason:    allowed.reason,
			DecidedBy: "rule:" + allowed.name,
		}
	}
	return none
}

func matchToolPattern(pattern, tool string) bool {
	if strings.HasSuffix(pattern, "*") {
		return strings.HasPrefix(tool, strings.TrimSuffix(pattern, "*"))
	}
	return pattern == tool
}

func (r *compiledRule) matches(view *argumentView) bool {
	for _, needle := range r.contains {
		if !view.contains(needle) {
			return false
		}
	}
	if r.regex != nil && !view.matchRegex(r.regex) {
		return false
	}
	if len(r.argvPrefix) > 0 && !view.matchArgvPrefix(r.argvPrefix) {
		return false
	}
	return true
}

func hasControl(s string) bool {
	return strings.IndexFunc(s, unicode.IsControl) >= 0
}

// argumentView holds bounded decoded argument strings plus the raw JSON. It is
// built once per evaluation so multiple conditions do not repeatedly parse the
// same tool arguments.
type argumentView struct {
	raw      string
	texts    []string
	commands []string
}

func newArgumentView(toolName, arguments string) *argumentView {
	v := &argumentView{raw: arguments}
	trimmed := strings.TrimSpace(arguments)
	if trimmed == "" {
		return v
	}
	var decoded interface{}
	if err := json.Unmarshal([]byte(trimmed), &decoded); err == nil {
		seen := make(map[string]struct{})
		addText := func(s string) {
			if s == "" || len(seen) >= MaxArgumentStrings {
				return
			}
			if _, ok := seen[s]; ok {
				return
			}
			seen[s] = struct{}{}
			v.texts = append(v.texts, s)
		}
		var walk func(interface{}, string)
		walk = func(value interface{}, keyHint string) {
			switch t := value.(type) {
			case string:
				addText(t)
				if commandKey(keyHint) || looksLikeCommand(t) {
					v.commands = append(v.commands, t)
				}
			case []interface{}:
				for _, item := range t {
					walk(item, keyHint)
				}
			case map[string]interface{}:
				keys := make([]string, 0, len(t))
				for k := range t {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				for _, k := range keys {
					walk(t[k], k)
				}
			}
		}
		walk(decoded, "")
		if commandKey(toolName) && len(v.texts) > 0 {
			v.commands = append(v.commands, v.texts...)
		}
	} else {
		v.texts = append(v.texts, trimmed)
		if looksLikeCommand(trimmed) || commandKey(toolName) {
			v.commands = append(v.commands, trimmed)
		}
	}
	return v
}

func commandKey(key string) bool {
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "command", "cmd", "script", "shell", "line", "argv", "args", "code":
		return true
	}
	return false
}

// looksLikeCommand is a cheap check for a string containing spaces or quotes;
// the quote-aware parser still decides whether it can be tokenized.
func looksLikeCommand(s string) bool {
	return strings.ContainsAny(strings.TrimSpace(s), " \t'\"")
}

func (v *argumentView) contains(needle string) bool {
	if strings.Contains(v.raw, needle) {
		return true
	}
	for _, text := range v.texts {
		if strings.Contains(text, needle) {
			return true
		}
	}
	return false
}

func (v *argumentView) matchRegex(re *regexp.Regexp) bool {
	if re.MatchString(v.raw) {
		return true
	}
	for _, text := range v.texts {
		if re.MatchString(text) {
			return true
		}
	}
	for _, text := range v.commands {
		if re.MatchString(text) {
			return true
		}
	}
	return false
}

func (v *argumentView) matchArgvPrefix(prefix []string) bool {
	for _, candidate := range v.commands {
		argv, err := commandguard.Parse(strings.TrimSpace(candidate))
		if err != nil || len(argv) == 0 || len(argv) < len(prefix) {
			continue
		}
		ok := true
		for i := range prefix {
			want := strings.TrimSpace(prefix[i])
			got := strings.TrimSpace(argv[i])
			if i == 0 {
				if !strings.EqualFold(filepath.Base(got), filepath.Base(want)) {
					ok = false
					break
				}
				continue
			}
			if got != want {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

// IsDangerousTool reports whether a tool is on the closed list of execution or
// mutation tools that per-task turbo approval must never auto-approve. External
// MCP tool names are checked by their final segment after "::".
func IsDangerousTool(toolName string) bool {
	name := strings.ToLower(strings.TrimSpace(toolName))
	if idx := strings.LastIndex(name, "::"); idx >= 0 {
		name = name[idx+2:]
	}
	switch name {
	case "execute", "exec", "shell", "terminal", "terminal_execute",
		"execute_command", "run_command", "run_shell",
		"write_file", "edit_file", "delete_file", "create_file", "modify_file", "apply_patch",
		"webshell_exec", "webshell_file_write",
		"c2_task", "c2_task_manage", "c2_file", "c2_payload", "c2_listener",
		"batch_task_create", "batch_task_start", "batch_task_rerun", "batch_task_add_task",
		"manage_webshell_add", "manage_webshell_update", "manage_webshell_delete", "manage_webshell_test",
		"replay_traffic", "browser_act", "stage_workspace_file":
		return true
	}
	return false
}

// ScopeResult is the outcome of a static project scope-gate check.
type ScopeResult struct {
	Allowed bool
	Reason  string
	Targets []string
}

// CheckScope evaluates tool arguments against a project scope_json document
// using the same fail-closed allowlist/exclude semantics as discovery, without
// DNS or network I/O. A missing or malformed scope is refused; a call from
// which no target can be extracted is also refused while the gate is enabled.
// Every extracted target must be in scope and not excluded.
func CheckScope(scopeJSON, arguments string) ScopeResult {
	scope, err := discovery.ParseScope(scopeJSON)
	if err != nil {
		return ScopeResult{Allowed: false, Reason: boundedReason(err.Error())}
	}
	targets, extractErr := ExtractTargets(arguments)
	if extractErr != nil {
		return ScopeResult{Allowed: false, Reason: boundedReason(extractErr.Error())}
	}
	if len(targets) == 0 {
		return ScopeResult{Allowed: false, Reason: "scope gate refused the call: no target could be extracted from tool arguments"}
	}
	for _, target := range targets {
		if err := scope.CheckTarget(target); err != nil {
			return ScopeResult{Allowed: false, Reason: boundedReason(err.Error()), Targets: targets}
		}
	}
	return ScopeResult{Allowed: true, Targets: targets}
}

func boundedReason(s string) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " "))
	if utf8.RuneCountInString(s) > MaxReasonLen {
		runes := []rune(s)
		s = string(runes[:MaxReasonLen])
	}
	return s
}

const maxExtractedTargets = 32

var (
	urlPattern            = regexp.MustCompile(`(?i)https?://[^\s"'<>\\]+`)
	hostnamePattern       = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$`)
	commonFileExtensionRe = regexp.MustCompile(`(?i)\.(txt|json|log|csv|xml|ya?ml|md|html?|js|ts|php|py|rb|go|java|c|cpp|sh|zip|tar|gz|png|jpe?g|gif|svg|pdf|db|sqlite|conf|ini|toml)$`)
	explicitTargetKeyNorm = map[string]struct{}{}
)

func init() {
	for _, key := range []string{
		"url", "urls", "uri", "uris", "endpoint", "endpoints", "target", "targets",
		"targeturl", "targeturls", "targethost", "targethosts", "host", "hosts",
		"hostname", "hostnames", "domain", "domains", "ip", "ips", "address",
		"addresses", "baseurl", "baseurls", "origin", "origins", "server", "servers",
		"scope", "urlslist", "hostlist", "targetlist",
	} {
		explicitTargetKeyNorm[key] = struct{}{}
	}
}

func normalizeKey(key string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(key)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// ExtractTargets extracts bounded target strings (URLs, hosts, IPs, CIDRs)
// from decoded tool arguments. Recognized explicit target fields contribute
// bare host/IP values; any string value contributes embedded http(s) URLs; and
// command-bearing strings contribute URL/IP and hostname tokens (skipping flags
// and common file names).
func ExtractTargets(arguments string) ([]string, error) {
	if len(arguments) > MaxArgumentsBytes {
		return nil, fmt.Errorf("arguments exceed the %d-byte scope inspection limit", MaxArgumentsBytes)
	}
	trimmed := strings.TrimSpace(arguments)
	if trimmed == "" {
		return nil, nil
	}
	collector := &targetCollector{seen: map[string]struct{}{}}
	var decoded interface{}
	if err := json.Unmarshal([]byte(trimmed), &decoded); err == nil {
		collector.walk(decoded, false, false)
	} else {
		collector.scanText(trimmed, false)
	}
	if collector.tooMany {
		return nil, fmt.Errorf("more than %d targets were provided", maxExtractedTargets)
	}
	return collector.targets, nil
}

type targetCollector struct {
	targets []string
	seen    map[string]struct{}
	tooMany bool
}

func (c *targetCollector) add(raw string) {
	if c.tooMany {
		return
	}
	target := strings.TrimSpace(raw)
	target = strings.Trim(target, `"'<>[](){}`)
	if target == "" {
		return
	}
	if len(target) > 512 {
		target = target[:512]
	}
	key := strings.ToLower(target)
	if _, ok := c.seen[key]; ok {
		return
	}
	if len(c.targets) >= maxExtractedTargets {
		c.tooMany = true
		return
	}
	c.seen[key] = struct{}{}
	c.targets = append(c.targets, target)
}

func (c *targetCollector) walk(value interface{}, explicitKey, commandKeyHint bool) {
	switch t := value.(type) {
	case string:
		if explicitKey {
			c.addExplicitValue(t)
		}
		c.scanText(t, commandKeyHint)
	case []interface{}:
		for _, item := range t {
			c.walk(item, explicitKey, commandKeyHint)
		}
	case map[string]interface{}:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			nk := normalizeKey(k)
			_, explicit := explicitTargetKeyNorm[nk]
			c.walk(t[k], explicit, commandKey(k))
		}
	}
}

func (c *targetCollector) addExplicitValue(value string) {
	value = strings.TrimSpace(value)
	if value == "" {
		return
	}
	if strings.ContainsAny(value, " \t,") {
		for _, part := range strings.FieldsFunc(value, func(r rune) bool {
			return r == ' ' || r == '\t' || r == ',' || r == ';' || r == '\n'
		}) {
			c.addTargetToken(part, true)
		}
		return
	}
	if strings.Contains(value, "://") {
		c.addTargetToken(value, true)
		return
	}
	if strings.Contains(value, "/") {
		if _, _, err := parseCIDR(value); err == nil {
			c.add(value)
			return
		}
		if slash := strings.Index(value, "/"); slash > 0 {
			c.addTargetToken(value[:slash], true)
			return
		}
	}
	c.addTargetToken(value, true)
}

func (c *targetCollector) scanText(text string, commandHint bool) {
	for _, match := range urlPattern.FindAllString(text, -1) {
		c.add(strings.TrimRight(match, ".,;:!?)]}"))
	}
	if commandHint {
		if argv, err := commandguard.Parse(strings.TrimSpace(text)); err == nil {
			for _, token := range argv {
				c.addTargetToken(token, false)
			}
		}
		return
	}
	for _, field := range strings.Fields(text) {
		if strings.Contains(field, "://") {
			continue
		}
		if ip := parseIPToken(field); ip != "" {
			c.add(ip)
		}
	}
}

func (c *targetCollector) addTargetToken(raw string, explicit bool) {
	token := strings.TrimSpace(raw)
	token = strings.Trim(token, `"'<>()[]{},;`)
	if token == "" {
		return
	}
	if strings.HasPrefix(token, "-") && !explicit {
		return
	}
	if strings.Contains(token, "://") {
		if u := parseURLHost(token); u != "" {
			c.add(token)
		}
		return
	}
	if ip := parseIPToken(token); ip != "" {
		c.add(ip)
		return
	}
	if !explicit && (strings.ContainsAny(token, `/\=`) || strings.HasPrefix(token, ".") || strings.HasPrefix(token, "-")) {
		return
	}
	if host, _, err := splitHostPort(token); err == nil && host != "" {
		token = host
	}
	if !explicit && commonFileExtensionRe.MatchString(token) {
		return
	}
	if hostnamePattern.MatchString(token) {
		c.add(strings.ToLower(token))
	}
}

func parseURLHost(raw string) string {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), ".,;:!?)]}")
	idx := strings.Index(trimmed, "://")
	if idx < 0 {
		return ""
	}
	scheme := strings.ToLower(trimmed[:idx])
	if scheme != "http" && scheme != "https" {
		return ""
	}
	rest := trimmed[idx+3:]
	if slash := strings.IndexAny(rest, "/?#"); slash >= 0 {
		rest = rest[:slash]
	}
	if at := strings.LastIndex(rest, "@"); at >= 0 {
		rest = rest[at+1:]
	}
	if rest == "" {
		return ""
	}
	return trimmed
}

func parseIPToken(token string) string {
	token = strings.TrimSpace(token)
	token = strings.Trim(token, `"'<>()[]{},;`)
	if token == "" {
		return ""
	}
	if host, _, err := splitHostPort(token); err == nil && host != "" {
		if ip := netParseIP(host); ip != "" {
			return ip
		}
	}
	if ip := netParseIP(strings.Trim(token, "[]")); ip != "" {
		return ip
	}
	if strings.Contains(token, "/") {
		if _, _, err := parseCIDR(token); err == nil {
			return token
		}
	}
	return ""
}
