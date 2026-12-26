package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kestrel/internal/budget"
)

func TestEnsureLocalConfigCreatesFromExample(t *testing.T) {
	dir := t.TempDir()
	examplePath := filepath.Join(dir, "config.example.yaml")
	configPath := filepath.Join(dir, "config.yaml")

	example := []byte(`auth:
  session_duration_hours: 12
server:
  host: 127.0.0.1
  port: 8080
`)
	if err := os.WriteFile(examplePath, example, 0644); err != nil {
		t.Fatalf("write example: %v", err)
	}

	result, err := EnsureLocalConfig(configPath)
	if err != nil {
		t.Fatalf("EnsureLocalConfig: %v", err)
	}
	if !result.Created {
		t.Fatal("Created = false, want true")
	}
	if result.ExamplePath != examplePath {
		t.Fatalf("ExamplePath = %q, want %q", result.ExamplePath, examplePath)
	}

	cfg, err := Load(configPath)
	if err != nil {
		t.Fatalf("Load generated config: %v", err)
	}
	if cfg.Auth.SessionDurationHours != 12 {
		t.Fatalf("SessionDurationHours = %d, want 12", cfg.Auth.SessionDurationHours)
	}

	second, err := EnsureLocalConfig(configPath)
	if err != nil {
		t.Fatalf("EnsureLocalConfig existing: %v", err)
	}
	if second.Created {
		t.Fatal("Created = true for existing config, want false")
	}
}

func TestC2ConfigDefaultOptIn(t *testing.T) {
	var c C2Config
	if c.EnabledEffective() {
		t.Fatal("expected C2Config to be disabled by default")
	}
	tTrue := true
	c.Enabled = &tTrue
	if !c.EnabledEffective() {
		t.Fatal("expected C2Config to be enabled when explicitly set to true")
	}
	tFalse := false
	c.Enabled = &tFalse
	if c.EnabledEffective() {
		t.Fatal("expected C2Config to be disabled when explicitly set to false")
	}
}

// TestFindingReliabilityConfig covers the model-tier reliability annotation
// switch: it defaults to enabled (so mixing in a cheap model is visible without
// configuration) and is honored when explicitly disabled, plus the YAML shape of
// the custom rule table round-trips through Load.
func TestFindingReliabilityConfig(t *testing.T) {
	var c FindingReliabilityConfig
	if !c.EnabledEffective() {
		t.Fatal("finding reliability should default to enabled")
	}
	tFalse := false
	c.Enabled = &tFalse
	if c.EnabledEffective() {
		t.Fatal("explicit enabled=false must be honored")
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	initial := strings.Join([]string{
		"server:",
		"  host: 127.0.0.1",
		"  port: 8080",
		"finding_reliability:",
		"  enabled: true",
		"  rules:",
		"    - pattern: opus",
		"      tier: frontier",
		"    - pattern: mini",
		"      tier: economy",
		"",
	}, "\n")
	if err := os.WriteFile(path, []byte(initial), 0644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.FindingReliability.EnabledEffective() {
		t.Fatal("loaded config should have reliability enabled")
	}
	if len(cfg.FindingReliability.Rules) != 2 {
		t.Fatalf("rules = %d, want 2", len(cfg.FindingReliability.Rules))
	}
	if cfg.FindingReliability.Rules[0].Pattern != "opus" || cfg.FindingReliability.Rules[0].Tier != "frontier" {
		t.Fatalf("first rule = %#v", cfg.FindingReliability.Rules[0])
	}
}

// TestPricingConfig covers the cost-estimate switch and the YAML shape of a rate
// entry, so a mis-typed key is caught at load time rather than silently ignored.
func TestPricingConfig(t *testing.T) {
	var c PricingConfig
	if !c.EnabledEffective() {
		t.Fatal("pricing should default to enabled")
	}
	tFalse := false
	c.Enabled = &tFalse
	if c.EnabledEffective() {
		t.Fatal("explicit enabled=false must be honored")
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	initial := strings.Join([]string{
		"server:",
		"  host: 127.0.0.1",
		"  port: 8080",
		"pricing:",
		"  currency: EUR",
		"  rates:",
		"    - model: gpt-4o",
		"      input_per_mtok: 2.5",
		"      output_per_mtok: 10",
		"      cached_input_per_mtok: 1.25",
		"",
	}, "\n")
	if err := os.WriteFile(path, []byte(initial), 0644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Pricing.Currency != "EUR" {
		t.Fatalf("currency = %q, want EUR", cfg.Pricing.Currency)
	}
	if len(cfg.Pricing.Rates) != 1 {
		t.Fatalf("rates = %d, want 1", len(cfg.Pricing.Rates))
	}
	r := cfg.Pricing.Rates[0]
	if r.ModelPattern != "gpt-4o" || r.InputPerMTok != 2.5 || r.OutputPerMTok != 10 || r.CachedInputPerMTok != 1.25 {
		t.Fatalf("rate = %#v", r)
	}
}

// TestRunBudgetPolicy covers the mapping from pricing config to the spend-ceiling
// policy, including the default (inert) case and the warn-fraction clamp.
func TestRunBudgetPolicy(t *testing.T) {
	t.Parallel()

	// No cap: the zero policy must be inert.
	if p := (PricingConfig{}).RunBudgetPolicy(); p.Enabled() {
		t.Fatalf("no max_run_usd must yield a disabled policy: %+v", p)
	}

	p := PricingConfig{MaxRunUSD: 5}.RunBudgetPolicy()
	if !p.Enabled() || p.LimitUSD != 5 {
		t.Fatalf("policy = %+v, want an enabled 5 USD cap", p)
	}
	if p.Currency != "USD" {
		t.Fatalf("currency = %q, want the default USD", p.Currency)
	}
	if p.WarnFraction != budget.DefaultWarnFraction {
		t.Fatalf("warn fraction = %v, want the default %v", p.WarnFraction, budget.DefaultWarnFraction)
	}

	// An explicit currency is normalized to upper case and a valid warn
	// fraction is preserved.
	p = PricingConfig{MaxRunUSD: 5, Currency: "eur", WarnFraction: 0.5}.RunBudgetPolicy()
	if p.Currency != "EUR" || p.WarnFraction != 0.5 {
		t.Fatalf("policy = %+v, want EUR at 0.5", p)
	}

	// A negative cap is treated as no cap.
	if p := (PricingConfig{MaxRunUSD: -1}).RunBudgetPolicy(); p.Enabled() {
		t.Fatalf("a negative cap must be disabled: %+v", p)
	}

	// The ceiling-reached behavior and pause window map through, defaulting to
	// stop and the default window.
	p = PricingConfig{MaxRunUSD: 5}.RunBudgetPolicy()
	if p.Mode != budget.ModeStop {
		t.Fatalf("default mode = %q, want stop", p.Mode)
	}
	if d, ok := p.PauseWindow(); !ok || d != time.Duration(budget.DefaultPauseSeconds)*time.Second {
		t.Fatalf("default pause window = %v ok=%v", d, ok)
	}

	p = PricingConfig{MaxRunUSD: 5, OnExceeded: "pause", PauseTimeoutSeconds: 30}.RunBudgetPolicy()
	if p.Mode != budget.ModePause || p.PauseSeconds != 30 {
		t.Fatalf("pause policy = %+v, want pause/30s", p)
	}

	p = PricingConfig{MaxRunUSD: 5, OnExceeded: "PAUSE", PauseTimeoutSeconds: -1}.RunBudgetPolicy()
	if p.Mode != budget.ModePause {
		t.Fatalf("mode should be case-insensitive, got %q", p.Mode)
	}
	if _, ok := p.PauseWindow(); ok {
		t.Fatal("a -1 pause window must mean wait until cancellation")
	}

	// An unknown mode falls back to the safe default of stopping.
	if p := (PricingConfig{MaxRunUSD: 5, OnExceeded: "explode"}).RunBudgetPolicy(); p.Mode != budget.ModeStop {
		t.Fatalf("unknown mode = %q, want stop", p.Mode)
	}
}

func TestQuiescenceConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	initial := strings.Join([]string{
		"server:",
		"  host: 127.0.0.1",
		"  port: 8080",
		"agent:",
		"  quiescence_idle_seconds: 900",
		"  quiescence_stop: true",
		"",
	}, "\n")
	if err := os.WriteFile(path, []byte(initial), 0644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Agent.QuiescenceIdleSeconds != 900 {
		t.Fatalf("quiescence_idle_seconds = %d, want 900", cfg.Agent.QuiescenceIdleSeconds)
	}
	if !cfg.Agent.QuiescenceStop {
		t.Fatalf("quiescence_stop must be honored")
	}

	// Omitted keys leave the watchdog disabled and non-stopping.
	minimalPath := filepath.Join(dir, "minimal.yaml")
	if err := os.WriteFile(minimalPath, []byte("server:\n  host: 127.0.0.1\n  port: 8080\n"), 0644); err != nil {
		t.Fatalf("write minimal config: %v", err)
	}
	defaults, err := Load(minimalPath)
	if err != nil {
		t.Fatalf("Load defaults: %v", err)
	}
	if defaults.Agent.QuiescenceIdleSeconds != 0 || defaults.Agent.QuiescenceStop {
		t.Fatalf("quiescence must default to off, got %d/%v", defaults.Agent.QuiescenceIdleSeconds, defaults.Agent.QuiescenceStop)
	}
}

func TestEgressNoiseProfileConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	initial := strings.Join([]string{
		"server:",
		"  host: 127.0.0.1",
		"  port: 8080",
		"security:",
		"  egress_noise_profile: Balanced",
		"",
	}, "\n")
	if err := os.WriteFile(path, []byte(initial), 0644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := cfg.Security.EgressNoiseProfileEffective(); got != "balanced" {
		t.Fatalf("egress_noise_profile effective = %q, want balanced", got)
	}

	// Omitted key defaults to off (strict passthrough).
	minimalPath := filepath.Join(dir, "minimal.yaml")
	if err := os.WriteFile(minimalPath, []byte("server:\n  host: 127.0.0.1\n  port: 8080\n"), 0644); err != nil {
		t.Fatalf("write minimal config: %v", err)
	}
	defaults, err := Load(minimalPath)
	if err != nil {
		t.Fatalf("Load defaults: %v", err)
	}
	if got := defaults.Security.EgressNoiseProfileEffective(); got != "" {
		t.Fatalf("egress_noise_profile default = %q, want empty (off)", got)
	}
}

func TestPromptCacheEffective(t *testing.T) {
	tr := true
	fa := false
	cases := []struct {
		name string
		cfg  OpenAIConfig
		want bool
	}{
		{"anthropic default on", OpenAIConfig{Provider: "claude"}, true},
		{"anthropic alias default on", OpenAIConfig{Provider: "Anthropic"}, true},
		{"openai default off", OpenAIConfig{Provider: "openai"}, false},
		{"deepseek endpoint default off even as claude", OpenAIConfig{Provider: "claude", BaseURL: "https://api.deepseek.com/anthropic"}, false},
		{"explicit on wins", OpenAIConfig{Provider: "openai", PromptCache: &tr}, true},
		{"explicit off wins", OpenAIConfig{Provider: "claude", PromptCache: &fa}, false},
	}
	for _, tc := range cases {
		if got := tc.cfg.PromptCacheEffective(); got != tc.want {
			t.Errorf("%s: PromptCacheEffective = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestPromptCacheYAMLRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	initial := strings.Join([]string{
		"server:",
		"  host: 127.0.0.1",
		"  port: 8080",
		"openai:",
		"  provider: claude",
		"  model: claude-x",
		"  prompt_cache: false",
		"",
	}, "\n")
	if err := os.WriteFile(path, []byte(initial), 0644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.OpenAI.PromptCache == nil || *cfg.OpenAI.PromptCache {
		t.Fatalf("prompt_cache not loaded: %#v", cfg.OpenAI.PromptCache)
	}
	if cfg.OpenAI.PromptCacheEffective() {
		t.Fatal("explicit prompt_cache=false must win over the anthropic default")
	}
}

func TestPathGuardEffectiveDefaults(t *testing.T) {
	t.Parallel()
	var s SecurityConfig
	if !s.PathGuardEffective() {
		t.Fatal("path guard must default on")
	}
	if got := s.DeniedPathsEffective(); len(got) == 0 {
		t.Fatal("default deny list must be non-empty")
	}
	off := false
	if (SecurityConfig{PathGuard: &off}).PathGuardEffective() {
		t.Fatal("explicit path_guard=false must disable the guard")
	}
	// An explicit empty list keeps the guard on but denies nothing.
	empty := SecurityConfig{DeniedPaths: []string{}}
	if len(empty.DeniedPathsEffective()) != 0 {
		t.Fatal("an explicit empty deny list must be honored")
	}
	// A supplied list replaces the default entirely.
	custom := SecurityConfig{DeniedPaths: []string{"~/.vault/**"}}
	if got := custom.DeniedPathsEffective(); len(got) != 1 || got[0] != "~/.vault/**" {
		t.Fatalf("custom deny list = %v", got)
	}
}

func TestLoadIgnoresLegacyAuthPasswordField(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	initial := strings.Join([]string{
		"auth:",
		`  password: "legacy-password"`,
		"  session_duration_hours: 12",
		"server:",
		"  host: 127.0.0.1",
		"  port: 8080",
		"",
	}, "\n")
	if err := os.WriteFile(path, []byte(initial), 0644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Auth.SessionDurationHours != 12 {
		t.Fatalf("SessionDurationHours = %d, want 12", cfg.Auth.SessionDurationHours)
	}
}

func TestLoadResolvesAuthSessionFileRelativeToConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	write := func(body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatalf("write config: %v", err)
		}
	}

	write(strings.Join([]string{
		"auth:",
		"  session_duration_hours: 12",
		"server:",
		"  host: 127.0.0.1",
		"  port: 8080",
		"security:",
		"  auth_session_file: sessions/auth.json",
		"",
	}, "\n"))
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if want := filepath.Join(dir, "sessions", "auth.json"); cfg.Security.AuthSessionFile != want {
		t.Fatalf("relative AuthSessionFile = %q, want %q", cfg.Security.AuthSessionFile, want)
	}

	// An absolute path is preserved unchanged.
	abs := filepath.Join(dir, "elsewhere.json")
	write(strings.Join([]string{
		"auth:",
		"  session_duration_hours: 12",
		"server:",
		"  host: 127.0.0.1",
		"  port: 8080",
		"security:",
		"  auth_session_file: " + abs,
		"",
	}, "\n"))
	cfg, err = Load(path)
	if err != nil {
		t.Fatalf("Load absolute: %v", err)
	}
	if cfg.Security.AuthSessionFile != abs {
		t.Fatalf("absolute AuthSessionFile = %q, want %q", cfg.Security.AuthSessionFile, abs)
	}
}

func TestLoadResolvesOOBSessionFileRelativeToConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	write := func(body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatalf("write config: %v", err)
		}
	}

	write(strings.Join([]string{
		"auth:",
		"  session_duration_hours: 12",
		"server:",
		"  host: 127.0.0.1",
		"  port: 8080",
		"security:",
		"  oob_session_file: state/oob.json",
		"",
	}, "\n"))
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if want := filepath.Join(dir, "state", "oob.json"); cfg.Security.OOBSessionFile != want {
		t.Fatalf("relative OOBSessionFile = %q, want %q", cfg.Security.OOBSessionFile, want)
	}

	abs := filepath.Join(dir, "elsewhere-oob.json")
	write(strings.Join([]string{
		"auth:",
		"  session_duration_hours: 12",
		"server:",
		"  host: 127.0.0.1",
		"  port: 8080",
		"security:",
		"  oob_session_file: " + abs,
		"",
	}, "\n"))
	cfg, err = Load(path)
	if err != nil {
		t.Fatalf("Load absolute: %v", err)
	}
	if cfg.Security.OOBSessionFile != abs {
		t.Fatalf("absolute OOBSessionFile = %q, want %q", cfg.Security.OOBSessionFile, abs)
	}
}

func TestLoadResolvesAttackChainTemplatesDirRelativeToConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	write := func(body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatalf("write config: %v", err)
		}
	}

	write(strings.Join([]string{
		"auth:",
		"  session_duration_hours: 12",
		"server:",
		"  host: 127.0.0.1",
		"  port: 8080",
		"attack_chain:",
		"  templates_dir: chain-templates",
		"",
	}, "\n"))
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if want := filepath.Join(dir, "chain-templates"); cfg.AttackChain.TemplatesDir != want {
		t.Fatalf("relative TemplatesDir = %q, want %q", cfg.AttackChain.TemplatesDir, want)
	}

	abs := filepath.Join(dir, "elsewhere-templates")
	write(strings.Join([]string{
		"auth:",
		"  session_duration_hours: 12",
		"server:",
		"  host: 127.0.0.1",
		"  port: 8080",
		"attack_chain:",
		"  templates_dir: " + abs,
		"",
	}, "\n"))
	cfg, err = Load(path)
	if err != nil {
		t.Fatalf("Load absolute: %v", err)
	}
	if cfg.AttackChain.TemplatesDir != abs {
		t.Fatalf("absolute TemplatesDir = %q, want %q", cfg.AttackChain.TemplatesDir, abs)
	}
}

func TestLoadResolvesTaskTemplatesDirAndDefaultsOff(t *testing.T) {
	// The shipped example config keeps task templates off by default.
	shipped, err := Load(filepath.Join("..", "..", "config.example.yaml"))
	if err != nil {
		t.Fatalf("load shipped example config: %v", err)
	}
	if shipped.TaskTemplates.Enabled || shipped.TaskTemplates.Dir != "" {
		t.Fatalf("shipped task_templates = %+v, want disabled with no dir", shipped.TaskTemplates)
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	write := func(body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatalf("write config: %v", err)
		}
	}
	write(strings.Join([]string{
		"auth:",
		"  session_duration_hours: 12",
		"server:",
		"  host: 127.0.0.1",
		"  port: 8080",
		"task_templates:",
		"  enabled: true",
		"  dir: custom-templates",
		"",
	}, "\n"))
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.TaskTemplates.Enabled {
		t.Fatal("TaskTemplates.Enabled = false, want true")
	}
	if want := filepath.Join(dir, "custom-templates"); cfg.TaskTemplates.Dir != want {
		t.Fatalf("relative TaskTemplates.Dir = %q, want %q", cfg.TaskTemplates.Dir, want)
	}

	abs := filepath.Join(dir, "absolute-templates")
	write(strings.Join([]string{
		"auth:",
		"  session_duration_hours: 12",
		"server:",
		"  host: 127.0.0.1",
		"  port: 8080",
		"task_templates:",
		"  enabled: true",
		"  dir: " + abs,
		"",
	}, "\n"))
	cfg, err = Load(path)
	if err != nil {
		t.Fatalf("Load absolute: %v", err)
	}
	if cfg.TaskTemplates.Dir != abs {
		t.Fatalf("absolute TaskTemplates.Dir = %q, want %q", cfg.TaskTemplates.Dir, abs)
	}
}

func TestHitlEffectiveAuditBackend(t *testing.T) {
	if got := (HitlConfig{}).EffectiveAuditBackend(); got != HitlAuditBackendOpenAI {
		t.Fatalf("empty backend = %q, want openai", got)
	}
	if got := (HitlConfig{AuditBackend: "Jev"}).EffectiveAuditBackend(); got != HitlAuditBackendTypeSafe {
		t.Fatalf("jev alias = %q, want typesafe", got)
	}
	if got := (HitlConfig{AuditBackend: "claude"}).EffectiveAuditBackend(); got != HitlAuditBackendOpenAI {
		t.Fatalf("unknown backend = %q, want openai", got)
	}
}
func TestHitlTypeSafeConfigEffectiveDoesNotInheritMainKey(t *testing.T) {
	gotURL, gotKey, gotModel := (HitlConfig{
		AuditBackend: "typesafe",
		AuditModel:   OpenAIConfig{APIKey: "ts-key"},
	}).TypeSafeConfigEffective()
	if gotURL != TypeSafeDefaultBaseURL {
		t.Fatalf("base url = %q, want default", gotURL)
	}
	if gotKey != "ts-key" {
		t.Fatalf("api key = %q, want ts-key", gotKey)
	}
	if gotModel != TypeSafeDefaultModel {
		t.Fatalf("model = %q, want default", gotModel)
	}
}

func TestHitlAuditModelEffectiveFallsBackToMainConfig(t *testing.T) {
	main := OpenAIConfig{
		Provider: "openai",
		BaseURL:  "https://api.example.com/v1",
		APIKey:   "main-key",
		Model:    "large-model",
	}

	got := (HitlConfig{
		AuditModel: OpenAIConfig{Model: "small-reviewer"},
	}).AuditModelEffective(main)

	if got.Provider != main.Provider || got.BaseURL != main.BaseURL || got.APIKey != main.APIKey {
		t.Fatalf("expected provider/base_url/api_key to inherit main config, got %+v", got)
	}
	if got.Model != "small-reviewer" {
		t.Fatalf("expected audit model override, got %q", got.Model)
	}
}

func TestHitlDefaultConfigEffectiveValues(t *testing.T) {
	if got := (HitlConfig{}).EffectiveDefaultMode(); got != "off" {
		t.Fatalf("empty default mode = %q, want off", got)
	}
	if got := (HitlConfig{DefaultMode: "review-edit"}).EffectiveDefaultMode(); got != "off" {
		t.Fatalf("unknown default mode = %q, want off", got)
	}
	if got := (HitlConfig{DefaultMode: "review_edit"}).EffectiveDefaultMode(); got != "review_edit" {
		t.Fatalf("review_edit default mode = %q, want review_edit", got)
	}
	if got := (HitlConfig{}).EffectiveDefaultTimeoutSeconds(); got != 300 {
		t.Fatalf("empty default timeout = %d, want 300", got)
	}
	zero := 0
	if got := (HitlConfig{DefaultTimeoutSeconds: &zero}).EffectiveDefaultTimeoutSeconds(); got != 0 {
		t.Fatalf("zero default timeout = %d, want 0", got)
	}
	neg := -1
	if got := (HitlConfig{DefaultTimeoutSeconds: &neg}).EffectiveDefaultTimeoutSeconds(); got != 0 {
		t.Fatalf("negative default timeout = %d, want 0", got)
	}
}

func TestLoadUsesAIDefaultChannelAsRuntimeOpenAI(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	initial := strings.Join([]string{
		"ai:",
		"  default_channel: deepseek",
		"  channels:",
		"    qwen:",
		"      name: Qwen",
		"      provider: openai_compatible",
		"      base_url: https://dashscope.example/v1",
		"      api_key: qwen-key",
		"      model: qwen-max",
		"    deepseek:",
		"      name: DeepSeek",
		"      provider: openai_compatible",
		"      base_url: https://deepseek.example/v1",
		"      api_key: deepseek-key",
		"      model: deepseek-chat",
		"      max_total_tokens: 64000",
		"server:",
		"  host: 127.0.0.1",
		"  port: 8080",
		"",
	}, "\n")
	if err := os.WriteFile(path, []byte(initial), 0644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.OpenAI.Model != "deepseek-chat" || cfg.OpenAI.APIKey != "deepseek-key" || cfg.OpenAI.MaxTotalTokens != 64000 {
		t.Fatalf("runtime OpenAI config did not follow ai.default_channel: %+v", cfg.OpenAI)
	}
	oa, id, ok := cfg.ResolveAIChannel("qwen")
	if !ok || id != "qwen" || oa.Model != "qwen-max" || oa.APIKey != "qwen-key" {
		t.Fatalf("ResolveAIChannel(qwen) = (%+v, %q, %v)", oa, id, ok)
	}
}

func TestNormalizeAIProviderProfilesForOfficialDeepSeekEndpoint(t *testing.T) {
	cfg := &Config{
		OpenAI: OpenAIConfig{
			BaseURL: "https://api.deepseek.com/v1",
			Model:   "deepseek-chat",
			Reasoning: OpenAIReasoningConfig{
				Profile: "openai_compat",
			},
		},
		AI: AIConfig{
			Channels: map[string]AIChannelConfig{
				"official": {
					BaseURL: "api.deepseek.com/v1",
					Model:   "deepseek-chat",
					Reasoning: OpenAIReasoningConfig{
						Profile: "auto",
					},
				},
				"gateway": {
					BaseURL: "https://compatible.example.com/v1",
					Model:   "deepseek-chat",
					Reasoning: OpenAIReasoningConfig{
						Profile: "openai_compat",
					},
				},
			},
		},
	}

	cfg.NormalizeAIProviderProfiles()

	if cfg.OpenAI.Reasoning.Profile != "deepseek" {
		t.Fatalf("openai profile = %q, want deepseek", cfg.OpenAI.Reasoning.Profile)
	}
	if got := cfg.AI.Channels["official"].Reasoning.Profile; got != "deepseek" {
		t.Fatalf("official channel profile = %q, want deepseek", got)
	}
	if got := cfg.AI.Channels["gateway"].Reasoning.Profile; got != "openai_compat" {
		t.Fatalf("gateway profile should be preserved, got %q", got)
	}
}

func TestLoadNormalizesDefaultChannelForOfficialDeepSeekEndpoint(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	initial := strings.Join([]string{
		"ai:",
		"  default_channel: deepseek",
		"  channels:",
		"    deepseek:",
		"      name: DeepSeek",
		"      provider: openai_compatible",
		"      base_url: https://api.deepseek.com/v1",
		"      api_key: deepseek-key",
		"      model: deepseek-chat",
		"      reasoning:",
		"        profile: openai_compat",
		"server:",
		"  host: 127.0.0.1",
		"  port: 8080",
		"",
	}, "\n")
	if err := os.WriteFile(path, []byte(initial), 0644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.OpenAI.Reasoning.Profile != "deepseek" {
		t.Fatalf("runtime OpenAI profile = %q, want deepseek", cfg.OpenAI.Reasoning.Profile)
	}
	if got := cfg.AI.Channels["deepseek"].Reasoning.Profile; got != "deepseek" {
		t.Fatalf("channel profile = %q, want deepseek", got)
	}
}

func TestSummarizationUserIntentLedgerRunesEffective(t *testing.T) {
	var zero MultiAgentEinoMiddlewareConfig
	if got := zero.SummarizationUserIntentLedgerMaxRunesEffective(); got != DefaultSummarizationUserIntentLedgerMaxRunes {
		t.Fatalf("default ledger max runes = %d, want %d", got, DefaultSummarizationUserIntentLedgerMaxRunes)
	}
	if got := zero.SummarizationUserIntentLedgerEntryMaxRunesEffective(); got != DefaultSummarizationUserIntentLedgerEntryMaxRunes {
		t.Fatalf("default ledger entry max runes = %d, want %d", got, DefaultSummarizationUserIntentLedgerEntryMaxRunes)
	}

	custom := MultiAgentEinoMiddlewareConfig{
		SummarizationUserIntentLedgerMaxRunes:      12345,
		SummarizationUserIntentLedgerEntryMaxRunes: 2345,
	}
	if got := custom.SummarizationUserIntentLedgerMaxRunesEffective(); got != 12345 {
		t.Fatalf("custom ledger max runes = %d", got)
	}
	if got := custom.SummarizationUserIntentLedgerEntryMaxRunesEffective(); got != 2345 {
		t.Fatalf("custom ledger entry max runes = %d", got)
	}
}

func TestSummarizationOutputReserveTokensEffective(t *testing.T) {
	var zero MultiAgentEinoMiddlewareConfig
	if got := zero.SummarizationOutputReserveTokensEffective(); got != DefaultSummarizationOutputReserveTokens {
		t.Fatalf("default output reserve = %d, want %d", got, DefaultSummarizationOutputReserveTokens)
	}
	custom := MultiAgentEinoMiddlewareConfig{SummarizationOutputReserveTokens: 4096}
	if got := custom.SummarizationOutputReserveTokensEffective(); got != 4096 {
		t.Fatalf("custom output reserve = %d", got)
	}
}

func TestOpenAIOutputLimitValidation(t *testing.T) {
	if got := (OpenAIConfig{}).MaxCompletionTokensEffective(); got != DefaultMaxCompletionTokens {
		t.Fatalf("max completion default=%d", got)
	}
	if err := validateOpenAIOutputLimits(OpenAIConfig{MaxCompletionTokens: -1}); err == nil {
		t.Fatal("negative completion limit must fail")
	}
}

func TestLatestUserMessageRunesEffective(t *testing.T) {
	var zero MultiAgentEinoMiddlewareConfig
	if got := zero.LatestUserMessageMaxRunesEffective(); got != DefaultLatestUserMessageMaxRunes {
		t.Fatalf("default latest user max runes = %d, want %d", got, DefaultLatestUserMessageMaxRunes)
	}
	if got := zero.LatestUserMessageHeadRunesEffective(); got != DefaultLatestUserMessageHeadRunes {
		t.Fatalf("default latest user head runes = %d, want %d", got, DefaultLatestUserMessageHeadRunes)
	}
	if got := zero.LatestUserMessageTailRunesEffective(); got != DefaultLatestUserMessageTailRunes {
		t.Fatalf("default latest user tail runes = %d, want %d", got, DefaultLatestUserMessageTailRunes)
	}

	custom := MultiAgentEinoMiddlewareConfig{
		LatestUserMessageMaxRunes:  100,
		LatestUserMessageHeadRunes: 40,
		LatestUserMessageTailRunes: 60,
	}
	if got := custom.LatestUserMessageMaxRunesEffective(); got != 100 {
		t.Fatalf("custom latest user max runes = %d", got)
	}
	if got := custom.LatestUserMessageHeadRunesEffective(); got != 40 {
		t.Fatalf("custom latest user head runes = %d", got)
	}
	if got := custom.LatestUserMessageTailRunesEffective(); got != 60 {
		t.Fatalf("custom latest user tail runes = %d", got)
	}
}

func TestParseModelReference(t *testing.T) {
	cases := []struct {
		name           string
		provider       string
		model          string
		wantProvider   string
		wantModel      string
		wantFromPrefix bool
	}{
		{"plain model leaves provider empty", "", "gpt-4o", "", "gpt-4o", false},
		{"openai prefix selects dialect", "", "openai:gpt-4o", "openai", "gpt-4o", true},
		{"claude prefix selects dialect", "", "claude:claude-sonnet-4-5", "claude", "claude-sonnet-4-5", true},
		{"anthropic alias selects dialect", "", "anthropic:claude-3-5-haiku", "anthropic", "claude-3-5-haiku", true},
		{"openai_compatible prefix kept", "", "openai_compatible:gpt-4o-mini", "openai_compatible", "gpt-4o-mini", true},
		{"prefix is case-insensitive", "", "OpenAI:gpt-4o", "openai", "gpt-4o", true},
		{"colon in unknown model is untouched", "", "llama3:8b", "", "llama3:8b", false},
		{"explicit provider wins and model untouched", "claude", "openai:gpt-4o", "claude", "openai:gpt-4o", false},
		{"empty model id after prefix ignored", "", "openai:", "", "openai:", false},
		{"surrounding spaces trimmed", "  claude  ", "  claude-sonnet-4-5  ", "claude", "claude-sonnet-4-5", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ParseModelReference(tc.provider, tc.model)
			if got.Provider != tc.wantProvider || got.Model != tc.wantModel || got.ProviderFromPrefix != tc.wantFromPrefix {
				t.Fatalf("ParseModelReference(%q, %q) = %+v, want provider %q model %q fromPrefix %v",
					tc.provider, tc.model, got, tc.wantProvider, tc.wantModel, tc.wantFromPrefix)
			}
			// Idempotent: re-parsing the resolved pair changes nothing.
			again := ParseModelReference(got.Provider, got.Model)
			if again.Provider != got.Provider || again.Model != got.Model || again.ProviderFromPrefix {
				t.Fatalf("ParseModelReference not idempotent: %+v -> %+v", got, again)
			}
		})
	}
}

func TestModelReferencePrefix(t *testing.T) {
	cases := map[string]string{
		"openai:gpt-4o":          "openai",
		"CLAUDE:claude-3":        "claude",
		"gpt-4o":                 "",
		"llama3:8b":              "",
		"openai:":                "",
		"openai/gpt-oss":         "",
		"  anthropic:claude-3  ": "anthropic",
	}
	for model, want := range cases {
		if got := ModelReferencePrefix(model); got != want {
			t.Fatalf("ModelReferencePrefix(%q) = %q, want %q", model, got, want)
		}
	}
}

func TestProviderAPIKeyEnv(t *testing.T) {
	cases := map[string]string{
		"openai":            "OPENAI_API_KEY",
		"openai_compatible": "OPENAI_API_KEY",
		"claude":            "ANTHROPIC_API_KEY",
		"anthropic":         "ANTHROPIC_API_KEY",
		"deepseek":          "",
		"":                  "",
	}
	for provider, want := range cases {
		if got := ProviderAPIKeyEnv(provider); got != want {
			t.Fatalf("ProviderAPIKeyEnv(%q) = %q, want %q", provider, got, want)
		}
	}
}

func TestToOpenAIConfigAppliesModelReference(t *testing.T) {
	ch := AIChannelConfig{
		Provider: "",
		BaseURL:  "https://api.anthropic.com",
		Model:    "claude:claude-sonnet-4-5",
		APIKey:   "sk-ant-explicit",
	}
	oa := ch.ToOpenAIConfig()
	if oa.Provider != "claude" || oa.Model != "claude-sonnet-4-5" {
		t.Fatalf("ToOpenAIConfig dialect split = provider %q model %q", oa.Provider, oa.Model)
	}
	// An explicit api_key is never overridden by the environment.
	if oa.APIKey != "sk-ant-explicit" {
		t.Fatalf("explicit api key overwritten: %q", oa.APIKey)
	}
}

func TestToOpenAIConfigEnvCredentialFallback(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", "sk-ant-from-env")
	t.Setenv("OPENAI_API_KEY", "sk-openai-from-env")

	// The fallback only fires for a credential the model reference selected.
	claude := AIChannelConfig{Model: "claude:claude-sonnet-4-5"}.ToOpenAIConfig()
	if claude.Provider != "claude" || claude.APIKey != "sk-ant-from-env" {
		t.Fatalf("claude fallback = provider %q key %q", claude.Provider, claude.APIKey)
	}
	oai := AIChannelConfig{Model: "openai:gpt-4o"}.ToOpenAIConfig()
	if oai.Provider != "openai" || oai.APIKey != "sk-openai-from-env" {
		t.Fatalf("openai fallback = provider %q key %q", oai.Provider, oai.APIKey)
	}
	// No prefix: an ambient key must not be picked up implicitly.
	plain := AIChannelConfig{Provider: "claude", Model: "claude-sonnet-4-5"}.ToOpenAIConfig()
	if plain.APIKey != "" {
		t.Fatalf("ambient key leaked into an explicit provider: %q", plain.APIKey)
	}
}

func TestNormalizeAIProviderProfilesAppliesModelReference(t *testing.T) {
	cfg := &Config{
		OpenAI: OpenAIConfig{Model: "openai:gpt-4o"},
		AI: AIConfig{
			Channels: map[string]AIChannelConfig{
				"claude-main": {Model: "claude:claude-sonnet-4-5"},
				"explicit":    {Provider: "openai", Model: "openai:gpt-4o"},
				"plain":       {Provider: "openai_compatible", Model: "qwen3-max"},
			},
		},
	}

	cfg.NormalizeAIProviderProfiles()

	if cfg.OpenAI.Provider != "openai" || cfg.OpenAI.Model != "gpt-4o" {
		t.Fatalf("runtime openai = provider %q model %q", cfg.OpenAI.Provider, cfg.OpenAI.Model)
	}
	// Channel notation is preserved (not flattened) so it keeps selecting the
	// dialect at every resolve; the resolved channel still yields claude.
	if ch := cfg.AI.Channels["claude-main"]; ch.Provider != "" || ch.Model != "claude:claude-sonnet-4-5" {
		t.Fatalf("claude channel rewritten: provider %q model %q", ch.Provider, ch.Model)
	}
	if oa := cfg.AI.Channels["claude-main"].ToOpenAIConfig(); oa.Provider != "claude" || oa.Model != "claude-sonnet-4-5" {
		t.Fatalf("claude channel resolve = provider %q model %q", oa.Provider, oa.Model)
	}
	// Explicit provider: the prefix stays in the model (a doctor warning) and the
	// channel is not rewritten.
	if ch := cfg.AI.Channels["explicit"]; ch.Provider != "openai" || ch.Model != "openai:gpt-4o" {
		t.Fatalf("explicit channel rewritten: provider %q model %q", ch.Provider, ch.Model)
	}
	if ch := cfg.AI.Channels["plain"]; ch.Provider != "openai_compatible" || ch.Model != "qwen3-max" {
		t.Fatalf("plain channel changed: provider %q model %q", ch.Provider, ch.Model)
	}

	// Idempotent: a second pass changes nothing.
	cfg.NormalizeAIProviderProfiles()
	if cfg.OpenAI.Provider != "openai" || cfg.AI.Channels["claude-main"].Model != "claude:claude-sonnet-4-5" {
		t.Fatalf("second normalization pass drifted: %+v", cfg)
	}
}

func TestLoadResolvesKnowledgeBasePathRelativeToConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	absBase := filepath.Join(dir, "absolute-kb")
	data := "knowledge:\n  enabled: false\n  base_path: kb-docs\n"
	if err := os.WriteFile(path, []byte(data), 0644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got, want := cfg.Knowledge.BasePath, filepath.Join(dir, "kb-docs"); got != want {
		t.Fatalf("relative base_path = %q, want %q", got, want)
	}

	absData := "knowledge:\n  enabled: false\n  base_path: " + absBase + "\n"
	if err := os.WriteFile(path, []byte(absData), 0644); err != nil {
		t.Fatalf("write absolute config: %v", err)
	}
	cfg, err = Load(path)
	if err != nil {
		t.Fatalf("Load absolute: %v", err)
	}
	if got := cfg.Knowledge.BasePath; got != absBase {
		t.Fatalf("absolute base_path = %q, want %q", got, absBase)
	}
}

func TestLoadResolvesModelReferenceWithoutPersistingEnvCredential(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", "sk-ant-from-env")
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	initial := strings.Join([]string{
		"ai:",
		"  default_channel: claude-main",
		"  channels:",
		"    claude-main:",
		"      name: Claude",
		"      model: claude:claude-sonnet-4-5",
		"      base_url: https://api.anthropic.com",
		"server:",
		"  host: 127.0.0.1",
		"  port: 8080",
		"",
	}, "\n")
	if err := os.WriteFile(path, []byte(initial), 0644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	// The notation selects the dialect and, at request time, the credential.
	if cfg.OpenAI.Provider != "claude" || cfg.OpenAI.Model != "claude-sonnet-4-5" {
		t.Fatalf("runtime openai = provider %q model %q", cfg.OpenAI.Provider, cfg.OpenAI.Model)
	}
	if cfg.OpenAI.APIKey != "sk-ant-from-env" {
		t.Fatalf("runtime openai key = %q, want env fallback", cfg.OpenAI.APIKey)
	}
	// The stored channel keeps the notation and never absorbs the env secret.
	ch := cfg.AI.Channels["claude-main"]
	if ch.Model != "claude:claude-sonnet-4-5" {
		t.Fatalf("channel model = %q, want the notation preserved", ch.Model)
	}
	if ch.APIKey != "" {
		t.Fatalf("env credential was written back to the channel: %q", ch.APIKey)
	}
}

func TestLoadAppendsCORSAllowedOriginsEnv(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	yaml := "server:\n  host: 127.0.0.1\n  port: 8080\n  cors_allowed_origins:\n    - https://from-yaml.example\n"
	if err := os.WriteFile(path, []byte(yaml), 0644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	// Unset by default: the config file is authoritative.
	t.Setenv("KESTREL_CORS_ALLOWED_ORIGINS", "")
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(cfg.Server.CORSAllowedOrigins) != 1 || cfg.Server.CORSAllowedOrigins[0] != "https://from-yaml.example" {
		t.Fatalf("default origins = %#v, want only YAML entry", cfg.Server.CORSAllowedOrigins)
	}

	t.Setenv("KESTREL_CORS_ALLOWED_ORIGINS", " https://public.example , https://FROM-YAML.example,https://second.example ")
	cfg, err = Load(path)
	if err != nil {
		t.Fatalf("Load with env: %v", err)
	}
	want := []string{"https://from-yaml.example", "https://public.example", "https://second.example"}
	if len(cfg.Server.CORSAllowedOrigins) != len(want) {
		t.Fatalf("origins = %#v, want %#v", cfg.Server.CORSAllowedOrigins, want)
	}
	for i := range want {
		if cfg.Server.CORSAllowedOrigins[i] != want[i] {
			t.Fatalf("origins = %#v, want %#v", cfg.Server.CORSAllowedOrigins, want)
		}
	}
}
