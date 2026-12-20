package interception

import (
	"strings"
	"testing"
)

func TestCompileDisabledAndRuleEvaluation(t *testing.T) {
	cfg := Config{
		Enabled: true,
		Rules: []RuleConfig{
			{Name: "allow-browser", Action: "allow", Tool: "browser_*", Reason: "read-only browsing"},
			{Name: "deny-secrets", Action: "deny", Tool: "read_file", ArgumentsContains: []string{".env", "secret"}},
			{Name: "allow-safe-display", Action: "allow", Tool: "list_*"},
			{Name: "allow-curl", Action: "allow", Tool: "execute", ArgumentsContains: []string{"--target"}},
			{Name: "deny-shell-curl", Action: "deny", Tool: "execute", ArgvPrefix: []string{"curl", "--target"}},
			{Name: "deny-regex", Action: "deny", Tool: "http_request", ArgumentsRegex: `(?i)(169\.254\.169\.254|metadata\.google)`},
			{Name: "allow-command", Action: "allow", Tool: "execute", ArgumentsContains: []string{"list_files"}},
		},
	}
	policy, err := Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !policy.Enabled() || policy.TurboEnabled() {
		t.Fatalf("enabled=%v turbo=%v", policy.Enabled(), policy.TurboEnabled())
	}
	if got := policy.RuleNames(); len(got) != 7 || got[0] != "allow-browser" || got[6] != "allow-command" {
		t.Fatalf("rule names = %v", got)
	}

	cases := []struct {
		name, tool, args, action, rule string
	}{
		{"wildcard allow", "Browser_Navigate", `{"url":"https://example.test"}`, ActionAllow, "allow-browser"},
		{"deny contains all", "read_file", `{"path":"/app/.env","note":"secret"}`, ActionDeny, "deny-secrets"},
		{"contains is AND", "read_file", `{"path":"/app/.env"}`, ActionNone, ""},
		{"allow exact", "list_files", `{}`, ActionAllow, "allow-safe-display"},
		{"argv prefix quoted", "execute", `{"command":"curl --target https://example.test"}`, ActionDeny, "deny-shell-curl"},
		{"argv prefix first token base name", "execute", `{"command":"/usr/bin/curl --target https://example.test"}`, ActionDeny, "deny-shell-curl"},
		{"argv prefix mismatch arg", "execute", `{"command":"curl --other https://example.test"}`, ActionNone, ""},
		{"regex", "http_request", `{"url":"http://metadata.google.internal/latest"}`, ActionDeny, "deny-regex"},
		// A matching allow rule earlier cannot mask a later deny rule.
		{"deny precedence", "execute", `{"command":"curl --target https://example.test"}`, ActionDeny, "deny-shell-curl"},
		{"allow fallback", "execute", `{"command":"list_files /tmp"}`, ActionAllow, "allow-command"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := policy.Evaluate(tc.tool, tc.args)
			if got.Action != tc.action || got.Rule != tc.rule {
				t.Fatalf("decision = %+v, want action=%q rule=%q", got, tc.action, tc.rule)
			}
			if tc.action == ActionNone && (got.DecidedBy != "" || got.Reason != "") {
				t.Fatalf("none decision carries extra fields: %+v", got)
			}
			if tc.action == ActionDeny || tc.action == ActionAllow {
				if !strings.HasPrefix(got.DecidedBy, "rule:") || got.Reason == "" {
					t.Fatalf("decision provenance = %+v", got)
				}
			}
		})
	}

	disabled, err := Compile(Config{Enabled: false, Rules: cfg.Rules})
	if err != nil {
		t.Fatal(err)
	}
	if disabled.Enabled() || disabled.TurboEnabled() {
		t.Fatal("disabled policy reported enabled")
	}
	if got := disabled.Evaluate("execute", `{"command":"curl --target https://example.test"}`); got.Action != ActionNone {
		t.Fatalf("disabled policy decided: %+v", got)
	}
}

func TestEvaluateOversizedArgumentsFailsClosed(t *testing.T) {
	policy, err := Compile(Config{Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	got := policy.Evaluate("probe", `{"data":"`+strings.Repeat("a", MaxArgumentsBytes)+`"}`)
	if got.Action != ActionDeny || got.DecidedBy != "rule:policy_arguments_limit" {
		t.Fatalf("oversized decision = %+v", got)
	}
}

func TestTurboDefaultsAndBounds(t *testing.T) {
	policy, err := Compile(Config{
		Enabled: true,
		Turbo:   TurboConfig{Enabled: true, DefaultTTLSeconds: 60, MaxTTLSeconds: 600},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !policy.TurboEnabled() || policy.TurboDefaultTTLSeconds() != 60 || policy.TurboMaxTTLSeconds() != 600 {
		t.Fatalf("turbo = %d/%d enabled=%v", policy.TurboDefaultTTLSeconds(), policy.TurboMaxTTLSeconds(), policy.TurboEnabled())
	}
	defaults, err := Compile(Config{Enabled: true, Turbo: TurboConfig{Enabled: true}})
	if err != nil {
		t.Fatal(err)
	}
	if defaults.TurboDefaultTTLSeconds() != DefaultTurboTTLSeconds || defaults.TurboMaxTTLSeconds() != DefaultTurboMaxTTLSeconds {
		t.Fatalf("defaults = %d/%d", defaults.TurboDefaultTTLSeconds(), defaults.TurboMaxTTLSeconds())
	}
	off, err := Compile(Config{Enabled: false, Turbo: TurboConfig{Enabled: true}})
	if err != nil {
		t.Fatal(err)
	}
	if off.TurboEnabled() {
		t.Fatal("turbo reported enabled while master switch is off")
	}
}

func TestCompileRejectsMalformedConfigEvenWhenDisabled(t *testing.T) {
	cases := map[string]Config{
		"missing name":     {Rules: []RuleConfig{{Action: "allow", Tool: "x"}}},
		"bad name":         {Rules: []RuleConfig{{Name: "Bad Name", Action: "allow", Tool: "x"}}},
		"duplicate name":   {Rules: []RuleConfig{{Name: "a", Action: "allow", Tool: "x"}, {Name: "A", Action: "deny", Tool: "y"}}},
		"bad action":       {Rules: []RuleConfig{{Name: "a", Action: "audit", Tool: "x"}}},
		"empty tool":       {Rules: []RuleConfig{{Name: "a", Action: "allow", Tool: ""}}},
		"bad tool pattern": {Rules: []RuleConfig{{Name: "a", Action: "allow", Tool: "x*y"}}},
		"empty contains":   {Rules: []RuleConfig{{Name: "a", Action: "allow", Tool: "x", ArgumentsContains: []string{" "}}}},
		"control contains": {Rules: []RuleConfig{{Name: "a", Action: "allow", Tool: "x", ArgumentsContains: []string{"a\nb"}}}},
		"bad regex":        {Rules: []RuleConfig{{Name: "a", Action: "allow", Tool: "x", ArgumentsRegex: "("}}},
		"empty argv":       {Rules: []RuleConfig{{Name: "a", Action: "allow", Tool: "x", ArgvPrefix: []string{""}}}},
		"negative default": {Turbo: TurboConfig{DefaultTTLSeconds: -1}},
		"negative max":     {Turbo: TurboConfig{MaxTTLSeconds: -1}},
		"default over max": {Turbo: TurboConfig{DefaultTTLSeconds: 120, MaxTTLSeconds: 60}},
		"over hard cap":    {Turbo: TurboConfig{MaxTTLSeconds: HardTurboTTLSeconds + 1}},
	}
	for name, cfg := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Compile(cfg); err == nil {
				t.Fatalf("Compile(%+v) succeeded", cfg)
			}
			if err := ValidateConfig(cfg); err == nil {
				t.Fatalf("ValidateConfig(%+v) succeeded", cfg)
			}
		})
	}
}

func TestIsDangerousTool(t *testing.T) {
	for _, name := range []string{"execute", "shell", "EXECUTE_COMMAND", "external::terminal", "write_file", "c2_task", "browser_act"} {
		if !IsDangerousTool(name) {
			t.Fatalf("%q should be dangerous", name)
		}
	}
	for _, name := range []string{"record_vulnerability", "crawl_surface", "http_request", "browser_snapshot"} {
		if IsDangerousTool(name) {
			t.Fatalf("%q should not be dangerous", name)
		}
	}
}

func TestCheckScopeStaticFailClosed(t *testing.T) {
	scopeJSON := `{"targets":["example.test","*.lab.example.test","192.0.2.0/24","198.51.100.7"],"exclude":["admin.lab.example.test","198.51.100.7"]}`
	allowed := []string{
		`{"url":"https://example.test/a"}`,
		`{"target":"sub.example.test"}`,
		`{"hosts":["api.lab.example.test","example.test"]}`,
		`{"target":"192.0.2.44"}`,
		`{"command":"curl https://example.test/hello"}`,
		`{"argv":["example.test"]}`,
	}
	for _, args := range allowed {
		t.Run("allowed/"+args, func(t *testing.T) {
			got := CheckScope(scopeJSON, args)
			if !got.Allowed {
				t.Fatalf("CheckScope(%s) denied: %+v", args, got)
			}
			if len(got.Targets) == 0 {
				t.Fatalf("CheckScope(%s) reported no targets", args)
			}
		})
	}

	denied := map[string]string{
		"out of scope":         `{"url":"https://attacker.test/a"}`,
		"excluded domain":      `{"url":"https://admin.lab.example.test/a"}`,
		"excluded IP":          `{"target":"198.51.100.7"}`,
		"outside CIDR":         `{"target":"192.0.2.300"}`,
		"private out of scope": `{"target":"127.0.0.1"}`,
		"metadata":             `{"url":"http://169.254.169.254/latest/meta-data"}`,
		"no target":            `{"path":"/tmp/file"}`,
		"empty args":           `{}`,
	}
	for name, args := range denied {
		t.Run("denied/"+name, func(t *testing.T) {
			got := CheckScope(scopeJSON, args)
			if got.Allowed {
				t.Fatalf("CheckScope(%s) allowed: %+v", args, got)
			}
			if !strings.Contains(strings.ToLower(got.Reason), "scope") && !strings.Contains(strings.ToLower(got.Reason), "target") && !strings.Contains(strings.ToLower(got.Reason), "refus") {
				t.Fatalf("reason is not bounded/clear: %q", got.Reason)
			}
		})
	}

	for name, malformed := range map[string]string{
		"empty":        "",
		"invalid json": "{",
		"no targets":   `{"targets":[],"domains":[]}`,
		"bad target":   `{"targets":["https://"]}`,
	} {
		t.Run("malformed scope/"+name, func(t *testing.T) {
			if got := CheckScope(malformed, `{"url":"https://example.test"}`); got.Allowed {
				t.Fatalf("malformed scope allowed: %+v", got)
			}
		})
	}
}

func TestCheckScopeCIDROverlapAndMetadata(t *testing.T) {
	scopeJSON := `{"targets":["10.0.0.0/24"],"exclude":["10.0.0.128/25"]}`
	if got := CheckScope(scopeJSON, `{"target":"10.0.0.10"}`); !got.Allowed {
		t.Fatalf("in-scope IP denied: %+v", got)
	}
	if got := CheckScope(scopeJSON, `{"target":"10.0.0.200"}`); got.Allowed {
		t.Fatalf("excluded IP allowed: %+v", got)
	}
	if got := CheckScope(scopeJSON, `{"target":"10.0.0.0/16"}`); got.Allowed {
		t.Fatalf("broader overlapping CIDR allowed: %+v", got)
	}
	if got := CheckScope(scopeJSON, `{"target":"10.0.0.0/25"}`); !got.Allowed {
		t.Fatalf("narrow in-scope CIDR denied: %+v", got)
	}
	if got := CheckScope(`{"targets":["169.254.169.254"]}`, `{"target":"169.254.169.254"}`); got.Allowed {
		t.Fatalf("metadata endpoint allowed by explicit scope: %+v", got)
	}
}

func TestExtractTargetsBoundsAndCommandParsing(t *testing.T) {
	args := `{"targets":["a.test","b.test","c.test"],"command":"curl -H 'X-Test: ok' https://d.test/path"}`
	targets, err := ExtractTargets(args)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"a.test": true, "b.test": true, "c.test": true, "https://d.test/path": true}
	for _, target := range targets {
		delete(want, target)
	}
	if len(want) != 0 {
		t.Fatalf("missing targets %v in %v", want, targets)
	}

	var parts []string
	for i := 0; i < maxExtractedTargets+1; i++ {
		parts = append(parts, `"t`+string(rune('a'+i%26))+string(rune('a'+i/26))+`.test"`)
	}
	if _, err := ExtractTargets(`{"targets":[` + strings.Join(parts, ",") + `]}`); err == nil {
		t.Fatal("expected too-many-targets error")
	}
	if _, err := ExtractTargets(`{"data":"` + strings.Repeat("a", MaxArgumentsBytes+1) + `"}`); err == nil {
		t.Fatal("expected oversized argument error")
	}
}

func TestNormalizeTurboTTL(t *testing.T) {
	if got, err := NormalizeTurboTTL(0, 0, 0); err != nil || got != DefaultTurboTTLSeconds {
		t.Fatalf("zero defaults = %d, %v", got, err)
	}
	if got, err := NormalizeTurboTTL(0, 45, 120); err != nil || got != 45 {
		t.Fatalf("configured default = %d, %v", got, err)
	}
	if got, err := NormalizeTurboTTL(120, 45, 120); err != nil || got != 120 {
		t.Fatalf("max boundary = %d, %v", got, err)
	}
	if _, err := NormalizeTurboTTL(121, 45, 120); err == nil {
		t.Fatal("request above max was accepted")
	}
	if _, err := NormalizeTurboTTL(-1, 45, 120); err == nil {
		t.Fatal("negative ttl was accepted")
	}
	if got, err := NormalizeTurboTTL(HardTurboTTLSeconds, 0, 999999); err != nil || got != HardTurboTTLSeconds {
		t.Fatalf("hard cap = %d, %v", got, err)
	}
	if _, err := NormalizeTurboTTL(HardTurboTTLSeconds+1, 0, 999999); err == nil {
		t.Fatal("request above hard cap was accepted")
	}
}
