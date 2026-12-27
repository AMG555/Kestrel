package doctor

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"kestrel/internal/config"
	"kestrel/internal/demoguard"
)

func TestRunDiagnostics(t *testing.T) {
	cfg := &config.Config{}
	cfg.Database.Path = t.TempDir() + "/test.db"
	cfg.Server.Host = "127.0.0.1"
	cfg.Server.Port = 64321
	cfg.Auth.JWTSecret = "very-long-secret-key-that-is-at-least-32-chars-long"

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	rep := RunDiagnostics(ctx, cfg)
	if rep == nil {
		t.Fatal("expected non-nil report")
	}
	if len(rep.Checks) < 6 {
		t.Fatalf("expected at least 6 checks, got %d", len(rep.Checks))
	}

	var buf bytes.Buffer
	PrintReport(&buf, rep)
	out := buf.String()
	if len(out) == 0 {
		t.Fatal("expected non-empty formatted report")
	}
	t.Logf("Doctor output:\n%s", out)
}

func TestCheckUnknownConfigKeys(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	clean := dir + "/clean.yaml"
	if err := os.WriteFile(clean, []byte("server:\n  host: 127.0.0.1\nsecurity:\n  enforce_command_guard: true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if res := checkUnknownConfigKeys(clean); res.Status != StatusOK {
		t.Fatalf("clean config reported as %s: %+v", res.Status, res)
	}

	bad := dir + "/bad.yaml"
	if err := os.WriteFile(bad, []byte("server:\n  host: 127.0.0.1\nsecurity:\n  enforce_command_guards: true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res := checkUnknownConfigKeys(bad)
	if res.Status != StatusWarn {
		t.Fatalf("typoed config reported as %s, want WARN: %+v", res.Status, res)
	}
	if !strings.Contains(res.Details, "security.enforce_command_guards") {
		t.Fatalf("details do not name the key: %q", res.Details)
	}
	if res.Remediation == "" {
		t.Fatal("a warning must carry remediation")
	}

	// A missing path is not an error (embeddable without a config file).
	if res := checkUnknownConfigKeys(""); res.Status != StatusOK {
		t.Fatalf("empty path reported as %s, want OK", res.Status)
	}
}

func TestCheckConfigSchema(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	clean := dir + "/clean.yaml"
	if err := os.WriteFile(clean, []byte("log:\n  level: info\nagent:\n  max_iterations: 20\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if res := checkConfigSchema(clean); res.Status != StatusOK {
		t.Fatalf("clean config reported as %s: %+v", res.Status, res)
	}

	bad := dir + "/bad.yaml"
	if err := os.WriteFile(bad, []byte("log:\n  level: verbose\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res := checkConfigSchema(bad)
	if res.Status != StatusWarn {
		t.Fatalf("invalid value reported as %s, want WARN: %+v", res.Status, res)
	}
	if !strings.Contains(res.Details, "log.level") {
		t.Fatalf("details do not name the key: %q", res.Details)
	}
	if res.Remediation == "" {
		t.Fatal("a warning must carry remediation")
	}

	// A missing path is not an error (embeddable without a config file).
	if res := checkConfigSchema(""); res.Status != StatusOK {
		t.Fatalf("empty path reported as %s, want OK", res.Status)
	}
}

func TestCheckPathGuard(t *testing.T) {
	t.Parallel()
	on := &config.Config{}
	if res := checkPathGuard(on); res.Status != StatusOK {
		t.Fatalf("default path guard reported as %s: %+v", res.Status, res)
	}

	off := false
	disabled := &config.Config{}
	disabled.Security.PathGuard = &off
	if res := checkPathGuard(disabled); res.Status != StatusWarn {
		t.Fatalf("disabled path guard reported as %s, want WARN", res.Status)
	}

	empty := &config.Config{}
	empty.Security.DeniedPaths = []string{}
	if res := checkPathGuard(empty); res.Status != StatusWarn {
		t.Fatalf("empty deny list reported as %s, want WARN", res.Status)
	}
}

func TestCheckTerminalPosture(t *testing.T) {
	t.Parallel()
	enabled := checkTerminalPosture(&config.Config{})
	if enabled.Status != StatusOK || !strings.Contains(enabled.Details, "terminal:execute") || !strings.Contains(enabled.Details, "terminal_disabled") {
		t.Fatalf("enabled posture = %+v", enabled)
	}
	disabledCfg := &config.Config{}
	disabledCfg.Security.TerminalDisabled = true
	disabled := checkTerminalPosture(disabledCfg)
	if disabled.Status != StatusOK || !strings.Contains(disabled.Details, "disabled by security.terminal_disabled") {
		t.Fatalf("disabled posture = %+v", disabled)
	}
	if disabled := checkTerminalPosture(nil); disabled.Status != StatusOK || !strings.Contains(disabled.Details, "enabled") {
		t.Fatalf("nil config posture = %+v", disabled)
	}
}

func TestCheckRunBudget(t *testing.T) {
	t.Parallel()

	// No ceiling: OK, inert.
	off := &config.Config{}
	if res := checkRunBudget(off); res.Status != StatusOK {
		t.Fatalf("no ceiling reported as %s: %+v", res.Status, res)
	}

	// A ceiling the rate table can price: OK.
	priced := &config.Config{}
	priced.OpenAI.Model = "gpt-4o-mini"
	priced.Pricing.MaxRunUSD = 5
	priced.Pricing.Rates = []config.ModelRate{{ModelPattern: "gpt-4o", InputPerMTok: 1, OutputPerMTok: 2}}
	if res := checkRunBudget(priced); res.Status != StatusOK {
		t.Fatalf("priced ceiling reported as %s: %+v", res.Status, res)
	}

	// A reserve is surfaced in the OK detail so an operator can see it.
	reserved := &config.Config{}
	reserved.OpenAI.Model = "gpt-4o-mini"
	reserved.Pricing.MaxRunUSD = 10
	reserved.Pricing.ReserveFraction = 0.25
	reserved.Pricing.Rates = []config.ModelRate{{ModelPattern: "gpt-4o", InputPerMTok: 1, OutputPerMTok: 2}}
	rr := checkRunBudget(reserved)
	if rr.Status != StatusOK {
		t.Fatalf("reserved ceiling reported as %s: %+v", rr.Status, rr)
	}
	if !strings.Contains(rr.Details, "sub-agents stop at") || !strings.Contains(rr.Details, "7.5000") {
		t.Fatalf("reserve should be reported in the detail: %q", rr.Details)
	}

	// A ceiling no rate can price: the cap would never stop a run, so warn.
	unpriced := &config.Config{}
	unpriced.OpenAI.Model = "gpt-4o-mini"
	unpriced.Pricing.MaxRunUSD = 5
	unpriced.Pricing.Rates = []config.ModelRate{{ModelPattern: "claude", InputPerMTok: 1, OutputPerMTok: 2}}
	res := checkRunBudget(unpriced)
	if res.Status != StatusWarn {
		t.Fatalf("unenforceable ceiling reported as %s, want WARN: %+v", res.Status, res)
	}
	if res.Remediation == "" {
		t.Fatal("a warning must carry remediation")
	}
}

func TestCheckModelReferences(t *testing.T) {
	t.Parallel()

	// No notation: inert OK.
	plain := &config.Config{}
	plain.OpenAI = config.OpenAIConfig{Provider: "openai_compatible", Model: "qwen3-max"}
	if res := checkModelReferences(plain); res.Status != StatusOK {
		t.Fatalf("plain models reported as %s: %+v", res.Status, res)
	}

	// A prefix that selects the dialect resolves: OK.
	resolved := &config.Config{}
	resolved.AI.Channels = map[string]config.AIChannelConfig{
		"claude-main": {Model: "claude:claude-sonnet-4-5"},
	}
	res := checkModelReferences(resolved)
	if res.Status != StatusOK || !strings.Contains(res.Details, "provider claude") {
		t.Fatalf("resolved reference = %+v", res)
	}

	// A prefix with an explicit provider is a misconfiguration: warn.
	conflict := &config.Config{}
	conflict.AI.Channels = map[string]config.AIChannelConfig{
		"bad": {Provider: "openai", Model: "claude:claude-sonnet-4-5"},
	}
	res = checkModelReferences(conflict)
	if res.Status != StatusWarn {
		t.Fatalf("conflicting reference reported as %s, want WARN: %+v", res.Status, res)
	}
	if res.Remediation == "" {
		t.Fatal("a warning must carry remediation")
	}
}

func TestCheckMITM(t *testing.T) {
	demoguard.SetGlobal(nil)
	off := &config.Config{}
	if res := checkMITM(off); res.Status != StatusOK || !strings.Contains(res.Details, "off") {
		t.Fatalf("disabled MITM = %+v", res)
	}

	enabled := &config.Config{}
	enabled.MITM.Enabled = true
	enabled.MITM.CADir = t.TempDir()
	enabled.MITM.AllowedHosts = []string{"example.com", "*.example.org"}
	if res := checkMITM(enabled); res.Status != StatusOK ||
		!strings.Contains(res.Details, "loopback") ||
		!strings.Contains(res.Details, "127.0.0.1:8888") ||
		!strings.Contains(res.Details, "2 allowed_hosts") {
		t.Fatalf("valid enabled MITM = %+v", res)
	}

	badBind := *enabled
	badBind.MITM.ListenAddr = "0.0.0.0:8888"
	if res := checkMITM(&badBind); res.Status != StatusFail || res.Remediation == "" {
		t.Fatalf("non-loopback MITM = %+v", res)
	}
	noGuard := *enabled
	noGuard.MITM.AllowedHosts = nil
	if res := checkMITM(&noGuard); res.Status != StatusFail {
		t.Fatalf("MITM without guard = %+v", res)
	}
	badScope := *enabled
	badScope.MITM.ScopeFile = t.TempDir() + "/missing-scope.yaml"
	if res := checkMITM(&badScope); res.Status != StatusFail || !strings.Contains(res.Details, "scope") {
		t.Fatalf("MITM with missing scope file = %+v", res)
	}

	demoguard.SetGlobal(demoguard.New(demoguard.Config{Enabled: true}))
	defer demoguard.SetGlobal(nil)
	if res := checkMITM(enabled); res.Status != StatusFail || !strings.Contains(res.Details, "hosted demo") {
		t.Fatalf("MITM in demo mode = %+v", res)
	}
}
