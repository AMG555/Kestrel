package doctor

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"go.uber.org/zap"
	"kestrel/internal/config"
	"kestrel/internal/configschema"
	"kestrel/internal/database"
	"kestrel/internal/demoguard"
	"kestrel/internal/hardened"
	"kestrel/internal/livebrowser"
	"kestrel/internal/mcp"
	"kestrel/internal/mcpinstall"
	"kestrel/internal/mitm"
	"kestrel/internal/netpace"
	"kestrel/internal/pathguard"
	"kestrel/internal/pricing"
	"kestrel/internal/processguard"
	"kestrel/internal/testingwindow"
	"kestrel/internal/toolchain"
	"kestrel/internal/toolsandbox"
	"kestrel/web"
)

// CheckStatus indicates severity level of a check.
type CheckStatus string

const (
	StatusOK   CheckStatus = "OK"
	StatusWarn CheckStatus = "WARN"
	StatusFail CheckStatus = "FAIL"
)

// CheckResult represents a single diagnostic check.
type CheckResult struct {
	Name        string      `json:"name"`
	Status      CheckStatus `json:"status"`
	Description string      `json:"description"`
	Details     string      `json:"details,omitempty"`
	Remediation string      `json:"remediation,omitempty"`
}

// Report contains all diagnostic check results.
type Report struct {
	Checks      []CheckResult `json:"checks"`
	HasErrors   bool          `json:"has_errors"`
	HasWarnings bool          `json:"has_warnings"`
	Timestamp   time.Time     `json:"timestamp"`
}

// doctorHardenedProbes is a seam for doctor tests; production uses the real
// kernel/runtime capability probes.
var doctorHardenedProbes = hardened.DefaultProbes

// RunDiagnostics executes system health checks against environment and configuration.
func RunDiagnostics(ctx context.Context, cfg *config.Config) *Report {
	return runDiagnostics(ctx, cfg, hardened.ScopePath(cfg, ""))
}

func runDiagnostics(ctx context.Context, cfg *config.Config, scopeFile string) *Report {
	rep := &Report{
		Timestamp: time.Now(),
	}

	// 1. Runtime environment
	rep.addCheck(checkRuntime())

	// 2. Embedded Web Assets
	rep.addCheck(checkWebAssets())

	// 3. SQLite Database Access
	rep.addCheck(checkDatabase(cfg))

	// 4. Server Port Availability
	rep.addCheck(checkPort(cfg))

	// 5. Process Isolation Backend
	rep.addCheck(checkProcessIsolation(ctx, cfg))

	// 6. Security & Session Secret
	rep.addCheck(checkSecurity(cfg))

	// 7. Pentesting Toolchain
	rep.addCheck(checkToolchain())
	rep.addCheck(checkRecipeToolchain(cfg))

	// 8. MCP client wiring and external MCP readiness
	rep.addCheck(checkMCPWiring())
	rep.addCheck(checkExternalMCP(cfg))

	// 9. Outbound politeness governor
	rep.addCheck(checkNetPace(cfg))

	// 10. Credential path guard
	rep.addCheck(checkPathGuard(cfg))

	// 10a. Web terminal posture
	rep.addCheck(checkTerminalPosture(cfg))

	// 10b. Engagement testing schedule
	rep.addCheck(checkTestingWindow(cfg))

	// 11. Per-run spend ceiling
	rep.addCheck(checkRunBudget(cfg))

	// 12. Model provider references
	rep.addCheck(checkModelReferences(cfg))

	// 12b. Per-worker model channel references
	rep.addCheck(checkWorkerModelChannels(cfg))

	// 13. Findings store
	rep.addCheck(checkFindingsStore(cfg))

	// 14. Per-run tool sandbox
	rep.addCheck(checkToolSandbox(cfg))

	// 14b. Hardened sandbox/egress profile
	rep.addCheck(checkHardenedProfile(ctx, cfg, scopeFile))

	// 15. Live browser backend
	rep.addCheck(checkLiveBrowser(cfg))

	// 16. Local MITM interception proxy
	rep.addCheck(checkMITM(cfg))

	return rep
}

// RunDiagnosticsWithConfig runs the standard diagnostics and additionally
// checks the config file itself for keys YAML silently ignored. It is used by
// the CLI, which knows the config file path; RunDiagnostics stays path-free for
// embedders that only hold a *Config.
func RunDiagnosticsWithConfig(ctx context.Context, cfg *config.Config, configPath string) *Report {
	return RunDiagnosticsWithConfigAndScope(ctx, cfg, configPath, hardened.ScopePath(cfg, ""))
}

// RunDiagnosticsWithConfigAndScope is RunDiagnosticsWithConfig with an explicit
// effective scope file (for example the command line -scope-file override).
func RunDiagnosticsWithConfigAndScope(ctx context.Context, cfg *config.Config, configPath, scopeFile string) *Report {
	rep := runDiagnostics(ctx, cfg, scopeFile)
	rep.addCheck(checkUnknownConfigKeys(configPath))
	rep.addCheck(checkConfigSchema(configPath))
	return rep
}

// checkConfigSchema validates the config file against Kestrel's JSON Schema and
// warns about values YAML accepts but the runtime would refuse or misread: a
// closed-vocabulary field set to a misspelling, or a number outside its allowed
// range. Unknown keys are a separate check (checkUnknownConfigKeys).
func checkConfigSchema(configPath string) CheckResult {
	const name = "Config Schema"
	p := strings.TrimSpace(configPath)
	if p == "" {
		return CheckResult{
			Name:        name,
			Status:      StatusOK,
			Description: "Config value schema",
			Details:     "no config file to check",
		}
	}
	violations, err := configschema.ValidateFile(p)
	if err != nil {
		return CheckResult{
			Name:        name,
			Status:      StatusWarn,
			Description: "Config value schema",
			Details:     fmt.Sprintf("could not validate %s: %v", p, err),
		}
	}
	if len(violations) == 0 {
		return CheckResult{
			Name:        name,
			Status:      StatusOK,
			Description: "Config value schema",
			Details:     "every value matches its type, vocabulary and range",
		}
	}
	shown := violations
	suffix := ""
	if len(shown) > 5 {
		suffix = fmt.Sprintf(" (+%d more)", len(shown)-5)
		shown = shown[:5]
	}
	parts := make([]string, 0, len(shown))
	for _, v := range shown {
		parts = append(parts, v.String())
	}
	return CheckResult{
		Name:        name,
		Status:      StatusWarn,
		Description: "Config value schema",
		Details:     fmt.Sprintf("%d value(s) violate the schema: %s%s", len(violations), strings.Join(parts, "; "), suffix),
		Remediation: "Correct these values: YAML loads them without error, but the runtime refuses or misreads them. Run 'kestrel config validate' for the full list.",
	}
}

// checkPathGuard reports whether the credential path guard is on and how many
// patterns it denies.
func checkPathGuard(cfg *config.Config) CheckResult {
	const name = "Credential Path Guard"
	if cfg != nil && !cfg.Security.PathGuardEffective() {
		return CheckResult{
			Name:        name,
			Status:      StatusWarn,
			Description: "Operator credential path deny list",
			Details:     "disabled (security.path_guard: false)",
			Remediation: "Leave the guard on unless the deployment has another control that stops an agent reading operator credentials.",
		}
	}
	patterns := []string(nil)
	if cfg != nil {
		patterns = cfg.Security.DeniedPathsEffective()
	}
	pol, err := pathguard.New(patterns)
	if err != nil {
		return CheckResult{Name: name, Status: StatusWarn, Description: "Operator credential path deny list", Details: err.Error()}
	}
	if !pol.Enabled() {
		return CheckResult{
			Name:        name,
			Status:      StatusWarn,
			Description: "Operator credential path deny list",
			Details:     "enabled but empty: nothing is denied",
			Remediation: "Add patterns to security.denied_paths, or remove the setting to use the default credential list.",
		}
	}
	return CheckResult{
		Name:        name,
		Status:      StatusOK,
		Description: "Operator credential path deny list",
		Details:     fmt.Sprintf("%d pattern(s): %s", len(pol.Rules()), strings.Join(pol.Rules(), ", ")),
	}
}

// checkTestingWindow reports the opt-in engagement testing schedule and whether
// target-interacting tools are currently permitted.
func checkTestingWindow(cfg *config.Config) CheckResult {
	return checkTestingWindowAt(cfg, time.Now().UTC())
}

func checkTestingWindowAt(cfg *config.Config, now time.Time) CheckResult {
	const name = "Testing Window"
	if cfg == nil || !cfg.Security.TestingWindow.Enabled {
		return CheckResult{
			Name:        name,
			Status:      StatusOK,
			Description: "Engagement testing schedule",
			Details:     "off (set security.testing_window.enabled: true to restrict target-interacting tools to authorized windows)",
		}
	}
	guard, err := testingwindow.New(cfg.Security.TestingWindow, func() time.Time { return now })
	if err != nil {
		return CheckResult{
			Name:        name,
			Status:      StatusFail,
			Description: "Engagement testing schedule",
			Details:     fmt.Sprintf("invalid configuration: %v", err),
			Remediation: "Fix security.testing_window: timestamps require explicit RFC 3339 offsets, start must precede end, and at least one authorized window is required when enabled.",
		}
	}
	d := guard.Check()
	details := fmt.Sprintf("enabled; %d authorized and %d blackout window(s); %s", d.Authorized, d.BlackoutList, d.Reason)
	if d.Allowed {
		return CheckResult{
			Name:        name,
			Status:      StatusOK,
			Description: "Engagement testing schedule",
			Details:     details,
		}
	}
	remediation := "Target-interacting agent tools and automatic verification are refused until the schedule opens. Adjust security.testing_window only if the engagement authorization allows changing the window."
	return CheckResult{
		Name:        name,
		Status:      StatusWarn,
		Description: "Engagement testing schedule",
		Details:     details,
		Remediation: remediation,
	}
}

// checkRunBudget reports the per-run spend ceiling. A configured ceiling is only
// enforceable for models that match a rate in the pricing table, so a ceiling
// that no rate can price is reported as a warning (the cap would never stop a
// run).
func checkRunBudget(cfg *config.Config) CheckResult {
	const name = "Run Spend Ceiling"
	if cfg == nil {
		return CheckResult{Name: name, Status: StatusOK, Description: "Per-run spend ceiling", Details: "off (no config)"}
	}
	policy := cfg.Pricing.RunBudgetPolicy()
	if !policy.Enabled() {
		return CheckResult{
			Name:        name,
			Status:      StatusOK,
			Description: "Per-run spend ceiling",
			Details:     "off (set pricing.max_run_usd to stop a run once its priced spend reaches the cap)",
		}
	}
	table := pricing.FromConfig(cfg.Pricing)
	model := strings.TrimSpace(cfg.OpenAI.Model)
	_, priced := table.Cost(model, 0, 0, 0)
	if model == "" || !priced {
		subject := model
		if subject == "" {
			subject = "(no openai.model configured)"
		}
		return CheckResult{
			Name:        name,
			Status:      StatusWarn,
			Description: "Per-run spend ceiling",
			Details:     fmt.Sprintf("pricing.max_run_usd=%.4f %s is configured but %s has no matching rate, so the ceiling can never stop a run", policy.LimitUSD, policy.Currency, subject),
			Remediation: "Add a pricing.rates entry whose model pattern matches the model in use, or unset pricing.max_run_usd.",
		}
	}
	details := fmt.Sprintf("%.4f %s per run (warn at %.0f%%); enforced against pricing.rates", policy.LimitUSD, policy.Currency, policy.WarnFraction*100)
	if policy.ReserveFraction > 0 {
		details += fmt.Sprintf("; sub-agents stop at %.4f %s, holding the last %.0f%% for the root agent", policy.LimitUSD*(1-policy.ReserveFraction), policy.Currency, policy.ReserveFraction*100)
	}
	return CheckResult{
		Name:        name,
		Status:      StatusOK,
		Description: "Per-run spend ceiling",
		Details:     details,
	}
}

// checkToolSandbox reports the ephemeral per-run tool sandbox. It is honest
// about what the host can actually enforce: a requested read-only confinement
// that the kernel cannot provide, or a requested uid/gid remap the process is
// not privileged for, is called out rather than reported as active.
func checkToolSandbox(cfg *config.Config) CheckResult {
	const name = "Tool Sandbox"
	if cfg == nil || !sandboxEnabled(cfg.Security.Sandbox.Mode) {
		return CheckResult{
			Name:        name,
			Status:      StatusOK,
			Description: "Ephemeral per-run tool sandbox",
			Details:     "off (set security.sandbox.mode to auto or required to confine tool writes to an ephemeral per-run directory)",
		}
	}
	sb := cfg.Security.Sandbox
	mode := strings.ToLower(strings.TrimSpace(sb.Mode))
	if strings.ToLower(strings.TrimSpace(sb.Backend)) == "container" {
		details := fmt.Sprintf("mode %s; backend container; image %q", mode, sb.Container.Image)
		unmet := false
		runtimeName, probeErr := toolsandbox.ProbeContainerRuntime(hardened.SandboxPolicy(sb))
		if probeErr != nil {
			details += "; " + probeErr.Error()
			unmet = true
			if mode == "required" {
				details += " (required mode fails start-up and refuses commands outside a managed task)"
			} else {
				details += " (auto degrades to the host-process sandbox)"
			}
		} else {
			details += fmt.Sprintf("; runtime %s available and image present locally", runtimeName)
		}
		details += "; enforces --network none, read-only root, cap-drop ALL, no-new-privileges, resource limits and scrubbed env"
		if sb.DenyNetwork {
			details += "; deny_network requested (inherently enforced by --network none)"
		}
		status := StatusOK
		if unmet {
			status = StatusWarn
		}
		return CheckResult{Name: name, Status: status, Description: "Per-run container tool sandbox", Details: details}
	}
	readOnly := sb.ReadOnly == nil || *sb.ReadOnly
	remap := sb.UID > 0 || sb.GID > 0
	details := fmt.Sprintf("mode %s", mode)
	unmet := false
	if readOnly {
		if toolsandbox.Supported() {
			details += "; read-only confinement available (landlock)"
		} else {
			details += "; read-only confinement requested but unavailable on this host"
			unmet = true
		}
	} else {
		details += "; filesystem confinement disabled (read_only: false)"
	}
	if sb.DenyNetwork {
		if toolsandbox.NetworkDenySupported() {
			details += "; network denial available (seccomp: no sockets or io_uring)"
		} else {
			details += "; network denial requested but unavailable on this host (seccomp on Linux amd64/arm64)"
			unmet = true
			if mode == "required" {
				details += " (required mode fails start-up)"
			} else {
				details += " (auto leaves tool subprocess networking allowed)"
			}
		}
	}
	if remap {
		if toolsandbox.RemapPermitted() {
			details += fmt.Sprintf("; uid/gid remap to %d:%d available", sb.UID, sb.GID)
		} else {
			details += fmt.Sprintf("; uid/gid remap to %d:%d requested but needs privilege", sb.UID, sb.GID)
			unmet = true
		}
	}
	status := StatusOK
	if unmet {
		status = StatusWarn
	}
	return CheckResult{Name: name, Status: status, Description: "Ephemeral per-run tool sandbox", Details: details}
}

// checkHardenedProfile reports the opt-in hardened sandbox/egress profile
// honestly: disabled is informational, while an enabled profile whose
// prerequisites are unmet is an error because start-up would fail closed.
func checkHardenedProfile(ctx context.Context, cfg *config.Config, scopeFile string) CheckResult {
	const name = "Hardened Profile"
	if cfg == nil || !hardened.Enabled(cfg) {
		return CheckResult{
			Name:        name,
			Status:      StatusOK,
			Description: "Fail-closed hardened sandbox/egress profile",
			Details:     "off (set security.hardened.enabled: true to require process isolation, filesystem/network tool confinement and a fail-closed egress scope)",
		}
	}
	probes := doctorHardenedProbes()
	checkCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	res := hardened.Evaluate(checkCtx, cfg, scopeFile, probes)
	if res.OK() {
		details := fmt.Sprintf("enabled; process isolation required (%s); sandbox required (%s); scope %s (fail_closed=true, block_cloud_metadata=true); loopback governed by scope rules rather than a guard exemption",
			res.ProcessBackend, res.SandboxDetails, res.ScopeFile)
		return CheckResult{
			Name:        name,
			Status:      StatusOK,
			Description: "Fail-closed hardened sandbox/egress profile",
			Details:     details,
		}
	}
	msgs := make([]string, 0, len(res.Issues))
	seenRem := make(map[string]bool)
	var rem []string
	for _, issue := range res.Issues {
		msgs = append(msgs, "["+issue.Area+"] "+issue.Message)
		if issue.Remediation != "" && !seenRem[issue.Remediation] {
			seenRem[issue.Remediation] = true
			rem = append(rem, issue.Remediation)
		}
	}
	return CheckResult{
		Name:        name,
		Status:      StatusFail,
		Description: "Fail-closed hardened sandbox/egress profile",
		Details:     fmt.Sprintf("enabled but prerequisites are unmet: %s", strings.Join(msgs, "; ")),
		Remediation: strings.Join(rem, " "),
	}
}

// sandboxEnabled reports whether a sandbox mode string turns the sandbox on,
// case-insensitively, matching the way the sandbox normalizes it.
func sandboxEnabled(mode string) bool {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "auto", "required":
		return true
	default:
		return false
	}
}

// checkFindingsStore reports which findings store backends are active. The
// durable SQLite store is always the source of truth; the hot backend is an
// optional, in-process accelerator that never changes an answer, so enabling it
// is reported as informational rather than a change to the durability contract.
func checkFindingsStore(cfg *config.Config) CheckResult {
	const name = "Findings Store"
	if cfg == nil || !cfg.Findings.Cache {
		return CheckResult{
			Name:        name,
			Status:      StatusOK,
			Description: "Findings store backends",
			Details:     "durable SQLite only (set findings.cache: true to serve repeated reads from an in-process hot backend)",
		}
	}
	details := "durable SQLite + in-process hot backend (repeated reads served from memory; every write goes to SQLite)"
	if cfg.Findings.CacheMaxEntries > 0 {
		details += fmt.Sprintf("; hot backend bounded at %d entries", cfg.Findings.CacheMaxEntries)
	}
	return CheckResult{
		Name:        name,
		Status:      StatusOK,
		Description: "Findings store backends",
		Details:     details,
	}
}

// checkNetPace reports the outbound politeness profile and, when one is active,
// whether it resolves to a known profile. An unknown value is treated as off at
// runtime, so it is reported as a warning (the operator asked for pacing the
// platform is not applying).
func checkNetPace(cfg *config.Config) CheckResult {
	profileName := ""
	if cfg != nil {
		profileName = cfg.Security.EgressNoiseProfileEffective()
	}
	if profileName == "" || profileName == "off" {
		return CheckResult{
			Name:        "Outbound Noise Governor",
			Status:      StatusOK,
			Description: "Target politeness pacing",
			Details:     "off (strict passthrough; set security.egress_noise_profile to quiet, balanced or aggressive)",
		}
	}
	profile, ok := netpace.ProfileByName(profileName)
	if !ok {
		return CheckResult{
			Name:        "Outbound Noise Governor",
			Status:      StatusWarn,
			Description: "Target politeness pacing",
			Details:     fmt.Sprintf("unknown security.egress_noise_profile %q; pacing is disabled (valid: off, quiet, balanced, aggressive)", profileName),
			Remediation: "Set security.egress_noise_profile to one of: off, quiet, balanced, aggressive",
		}
	}
	return CheckResult{
		Name:        "Outbound Noise Governor",
		Status:      StatusOK,
		Description: "Target politeness pacing",
		Details: fmt.Sprintf("profile %q (rps=%.1f burst=%d max_per_host=%d max_global=%d jitter=%.2f); model providers and alert bots are exempt",
			profile.Name, profile.RPS, profile.Burst, profile.MaxPerHost, profile.MaxGlobal, profile.Jitter),
	}
}

// checkLiveBrowser reports whether the operator-visible live browser has a
// backend to run. It is informational when the feature is off and a warning —
// not a failure — when it is on with nothing to launch, because the rest of the
// platform works without it.
func checkLiveBrowser(cfg *config.Config) CheckResult {
	const name = "Live Browser"
	if cfg == nil || !cfg.Browser.Enabled {
		return CheckResult{
			Name:        name,
			Status:      StatusOK,
			Description: "Operator-visible browser sessions",
			Details:     "off (set browser.enabled: true to let the agent open a page the console streams and an operator can take over)",
		}
	}
	if cfg.Browser.RemoteURL != "" {
		return CheckResult{
			Name:        name,
			Status:      StatusOK,
			Description: "Operator-visible browser sessions",
			Details:     "attaches to remote DevTools endpoint " + cfg.Browser.RemoteURL,
		}
	}
	binary := livebrowser.LocateBinary(cfg.Browser.Binary)
	if binary == "" {
		return CheckResult{
			Name:        name,
			Status:      StatusWarn,
			Description: "Operator-visible browser sessions",
			Details:     "enabled but no browser binary found",
			Remediation: "Install chromium (or set browser.binary / KESTREL_BROWSER_BINARY), or set browser.remote_url to an existing DevTools endpoint",
		}
	}
	return CheckResult{
		Name:        name,
		Status:      StatusOK,
		Description: "Operator-visible browser sessions",
		Details: fmt.Sprintf("%s (headless=%t viewport=%dx%d max_sessions=%d allow_private=%t)",
			binary, cfg.Browser.EffectiveHeadless(), cfg.Browser.EffectiveWidth(), cfg.Browser.EffectiveHeight(),
			cfg.Browser.EffectiveMaxSessions(), cfg.Browser.AllowPrivate),
	}
}

// checkMITM reports whether the opt-in local interception proxy is configured
// safely. It is off by default; when enabled it must have a loopback bind, an
// allowlist and/or readable scope file, and bounded settings, and it is always
// refused in hosted demo mode. The check never generates or reads CA key
// material.
func checkMITM(cfg *config.Config) CheckResult {
	const name = "Local MITM Proxy"
	if cfg == nil || !cfg.MITM.Enabled {
		return CheckResult{
			Name:        name,
			Status:      StatusOK,
			Description: "Local loopback-only HTTPS interception proxy",
			Details:     "off (set mitm.enabled: true with allowed_hosts or scope_file for a local, scope-guarded interception proxy)",
		}
	}
	if demoguard.Global().Enabled() {
		return CheckResult{
			Name:        name,
			Status:      StatusFail,
			Description: "Local loopback-only HTTPS interception proxy",
			Details:     "enabled but refuses to start in hosted demo mode",
			Remediation: "Set mitm.enabled: false; arbitrary proxy interception is not a hosted demo capability",
		}
	}
	effective := cfg.MITM.ToMitmConfig()
	if err := mitm.ValidateConfig(effective); err != nil {
		return CheckResult{
			Name:        name,
			Status:      StatusFail,
			Description: "Local loopback-only HTTPS interception proxy",
			Details:     "invalid configuration: " + err.Error(),
			Remediation: "Set a loopback listen_addr, allowed_hosts and/or scope_file, and keep bounds within the documented range",
		}
	}
	if _, err := mitm.NewGuard(effective, nil); err != nil {
		return CheckResult{
			Name:        name,
			Status:      StatusFail,
			Description: "Local loopback-only HTTPS interception proxy",
			Details:     "guard configuration is not usable: " + err.Error(),
			Remediation: "Fix allowed_hosts or the scope_file path/content; the guard must load fail-closed",
		}
	}
	norm := effective.Normalize()
	if info, err := os.Lstat(norm.CADir); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return CheckResult{
				Name:        name,
				Status:      StatusFail,
				Description: "Local loopback-only HTTPS interception proxy",
				Details:     fmt.Sprintf("ca_dir %s is not a plain directory", norm.CADir),
				Remediation: "Point mitm.ca_dir at a private directory owned by the Kestrel process",
			}
		}
	}
	guard := fmt.Sprintf("%d allowed_hosts pattern(s)", len(cfg.MITM.AllowedHosts))
	if scope := strings.TrimSpace(cfg.MITM.ScopeFile); scope != "" {
		guard += " plus scope_file " + scope
	}
	details := fmt.Sprintf("loopback %s; %s; allow_private=%t; max_body_bytes=%d; max_connections=%d; CA dir %s (key stored 0600, never exposed); cloud metadata always blocked; captured exchanges recorded with source mitm",
		norm.ListenAddr, guard, norm.AllowPrivate, norm.MaxBodyBytes, norm.MaxConnections, norm.CADir)
	if norm.AllowPrivate {
		details += "; local lab mode permits private/loopback destinations"
	}
	return CheckResult{
		Name:        name,
		Status:      StatusOK,
		Description: "Local loopback-only HTTPS interception proxy",
		Details:     details,
	}
}

// checkModelReferences reports how configured model references resolve. A
// "<provider>:<model-id>" model field selects the provider dialect; when the
// provider is also set explicitly the prefix is not stripped and would be sent
// to the API as part of the model id, which is a common misconfiguration, so it
// is surfaced as a warning.
func checkModelReferences(cfg *config.Config) CheckResult {
	const name = "Model References"
	if cfg == nil {
		return CheckResult{Name: name, Status: StatusOK, Description: "Provider/model dialect resolution", Details: "off (no config)"}
	}
	type pair struct {
		label    string
		provider string
		model    string
		apiKey   string
	}
	pairs := []pair{{label: "openai", provider: cfg.OpenAI.Provider, model: cfg.OpenAI.Model, apiKey: cfg.OpenAI.APIKey}}
	for id, ch := range cfg.AI.Channels {
		pairs = append(pairs, pair{label: "ai.channels." + id, provider: ch.Provider, model: ch.Model, apiKey: ch.APIKey})
	}

	var conflicts, resolved []string
	for _, p := range pairs {
		model := strings.TrimSpace(p.model)
		prefix := config.ModelReferencePrefix(model)
		if prefix == "" {
			continue
		}
		if strings.TrimSpace(p.provider) != "" {
			conflicts = append(conflicts, fmt.Sprintf("%s (model %q, provider %q)", p.label, model, p.provider))
			continue
		}
		ref := config.ParseModelReference("", model)
		line := fmt.Sprintf("%s -> provider %s, model %s", p.label, ref.Provider, ref.Model)
		if strings.TrimSpace(p.apiKey) == "" {
			if env := config.ProviderAPIKeyEnv(ref.Provider); env != "" {
				state := "unset"
				if strings.TrimSpace(os.Getenv(env)) != "" {
					state = "set"
				}
				line += fmt.Sprintf(" (api_key from $%s: %s)", env, state)
			}
		}
		resolved = append(resolved, line)
	}

	if len(conflicts) > 0 {
		return CheckResult{
			Name:        name,
			Status:      StatusWarn,
			Description: "Provider/model dialect resolution",
			Details:     "model id carries a provider prefix that an explicit provider overrides, so the prefix is sent to the API: " + strings.Join(conflicts, "; "),
			Remediation: "Drop the \"<provider>:\" prefix from model, or clear the channel provider so the prefix selects the dialect.",
		}
	}
	if len(resolved) > 0 {
		return CheckResult{
			Name:        name,
			Status:      StatusOK,
			Description: "Provider/model dialect resolution",
			Details:     "resolved: " + strings.Join(resolved, "; "),
		}
	}
	return CheckResult{
		Name:        name,
		Status:      StatusOK,
		Description: "Provider/model dialect resolution",
		Details:     "no <provider>:<model-id> references (provider and model are set separately)",
	}
}

// checkWorkerModelChannels reports worker model channel references that do not
// resolve to an ai.channels entry. Run start fails closed on these references,
// so surfacing them here during preflight is easier to act on than a failed
// run. Explicit Markdown agent channel references are checked when the file is
// loaded by the runtime, not here.
func checkWorkerModelChannels(cfg *config.Config) CheckResult {
	const name = "Worker Model Channels"
	if cfg == nil {
		return CheckResult{Name: name, Status: StatusOK, Description: "Per-worker model channel references", Details: "off (no config)"}
	}
	type ref struct {
		label   string
		channel string
	}
	var refs []ref
	for _, id := range config.NormalizeAIChannelIDList(cfg.MultiAgent.WorkerModelRotationChannels) {
		refs = append(refs, ref{label: "multi_agent.worker_model_rotation_channels", channel: id})
	}
	for _, sub := range cfg.MultiAgent.SubAgents {
		if ch := strings.TrimSpace(sub.Channel); ch != "" {
			refs = append(refs, ref{
				label:   fmt.Sprintf("multi_agent.sub_agents[%s].channel", strings.TrimSpace(sub.ID)),
				channel: strings.TrimSpace(ch),
			})
		}
	}
	if len(refs) == 0 {
		return CheckResult{Name: name, Status: StatusOK, Description: "Per-worker model channel references", Details: "off (no per-worker channel references)"}
	}
	var missing, resolved []string
	for _, r := range refs {
		_, id, ok := cfg.AI.ResolveChannel(r.channel)
		if !ok {
			missing = append(missing, fmt.Sprintf("%s -> %q", r.label, r.channel))
			continue
		}
		resolved = append(resolved, id)
	}
	if len(missing) > 0 {
		return CheckResult{
			Name:        name,
			Status:      StatusWarn,
			Description: "Per-worker model channel references",
			Details:     "unknown AI channel reference(s): " + strings.Join(missing, "; "),
			Remediation: "Define each referenced channel under ai.channels, or correct the channel ID. Runs fail closed while any worker channel reference is unknown.",
		}
	}
	return CheckResult{
		Name:        name,
		Status:      StatusOK,
		Description: "Per-worker model channel references",
		Details:     fmt.Sprintf("%d worker channel reference(s) resolved", len(resolved)),
	}
}

// checkUnknownConfigKeys warns about config keys that YAML silently ignored.
// YAML drops any key it does not recognize, so a typo or a key nested one level
// too deep turns a guard into a no-op with no error — this surfaces it.
func checkUnknownConfigKeys(configPath string) CheckResult {
	const name = "Config Keys"
	p := strings.TrimSpace(configPath)
	if p == "" {
		return CheckResult{
			Name:        name,
			Status:      StatusOK,
			Description: "Configuration keys",
			Details:     "no config file to check",
		}
	}
	unknown, err := config.UnknownKeys(p)
	if err != nil {
		return CheckResult{
			Name:        name,
			Status:      StatusWarn,
			Description: "Configuration keys",
			Details:     fmt.Sprintf("could not parse %s for the unknown-key check: %v", p, err),
		}
	}
	if len(unknown) == 0 {
		return CheckResult{
			Name:        name,
			Status:      StatusOK,
			Description: "Configuration keys",
			Details:     "every key maps to a known field",
		}
	}
	return CheckResult{
		Name:        name,
		Status:      StatusWarn,
		Description: "Configuration keys",
		Details:     fmt.Sprintf("%d key(s) are not recognized and were ignored: %s", len(unknown), strings.Join(unknown, ", ")),
		Remediation: "Correct or remove these keys: YAML ignores an unknown key, so the setting silently does nothing.",
	}
}

func (r *Report) addCheck(res CheckResult) {
	r.Checks = append(r.Checks, res)
	if res.Status == StatusFail {
		r.HasErrors = true
	} else if res.Status == StatusWarn {
		r.HasWarnings = true
	}
}

func checkRuntime() CheckResult {
	return CheckResult{
		Name:        "Runtime Environment",
		Status:      StatusOK,
		Description: "Go runtime and host architecture",
		Details:     fmt.Sprintf("%s %s/%s (%d CPUs)", runtime.Version(), runtime.GOOS, runtime.GOARCH, runtime.NumCPU()),
	}
}

func checkWebAssets() CheckResult {
	_, subFS, err := web.ServerFS()
	if err != nil {
		return CheckResult{
			Name:        "Embedded Web UI",
			Status:      StatusFail,
			Description: "Single-binary embedded SPA assets",
			Details:     fmt.Sprintf("Failed to load embedded filesystem: %v", err),
			Remediation: "Ensure web/dist is built and embedded via go:embed in web/embed.go",
		}
	}

	f, err := subFS.Open("index.html")
	if err != nil {
		return CheckResult{
			Name:        "Embedded Web UI",
			Status:      StatusFail,
			Description: "Single-binary embedded SPA assets",
			Details:     "web/dist/index.html is missing in embedded binary",
			Remediation: "Run 'npm run build' inside web/ and recompile binary",
		}
	}
	defer f.Close()

	stat, _ := f.Stat()
	size := int64(0)
	if stat != nil {
		size = stat.Size()
	}

	return CheckResult{
		Name:        "Embedded Web UI",
		Status:      StatusOK,
		Description: "Single-binary embedded SPA assets",
		Details:     fmt.Sprintf("index.html present (%d bytes embedded)", size),
	}
}

func checkDatabase(cfg *config.Config) CheckResult {
	dbPath := "data/conversations.db"
	if cfg != nil && strings.TrimSpace(cfg.Database.Path) != "" {
		dbPath = strings.TrimSpace(cfg.Database.Path)
	}

	dir := filepath.Dir(dbPath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return CheckResult{
			Name:        "Database Directory",
			Status:      StatusFail,
			Description: "SQLite data storage path",
			Details:     fmt.Sprintf("Cannot create directory %s: %v", dir, err),
			Remediation: "Check disk permissions and ensure process has write access to path",
		}
	}

	// Verify writable directory
	testFile := filepath.Join(dir, fmt.Sprintf(".doctor_test_%d", time.Now().UnixNano()))
	if err := os.WriteFile(testFile, []byte("ok"), 0600); err != nil {
		return CheckResult{
			Name:        "Database Permissions",
			Status:      StatusFail,
			Description: "SQLite storage write permission",
			Details:     fmt.Sprintf("Failed writing to directory %s: %v", dir, err),
			Remediation: "Grant write permissions to directory " + dir,
		}
	}
	_ = os.Remove(testFile)

	// Test SQLite open and table check
	db, err := database.NewDB(dbPath, zap.NewNop())
	if err != nil {
		remediation := "Check file permissions or SQLite journal/lock status"
		if strings.Contains(err.Error(), "CGO_ENABLED=0") {
			remediation = "Recompile Kestrel with CGO_ENABLED=1 to enable SQLite database engine"
		}
		return CheckResult{
			Name:        "Database Initialization",
			Status:      StatusFail,
			Description: "SQLite database connectivity",
			Details:     fmt.Sprintf("Failed opening database at %s: %v", dbPath, err),
			Remediation: remediation,
		}
	}
	defer db.Close()

	return CheckResult{
		Name:        "Database Connectivity",
		Status:      StatusOK,
		Description: "SQLite database storage",
		Details:     fmt.Sprintf("Active and writable at %s", dbPath),
	}
}

func checkPort(cfg *config.Config) CheckResult {
	host := "0.0.0.0"
	port := 8080
	if cfg != nil {
		if cfg.Server.Host != "" {
			host = cfg.Server.Host
		}
		if cfg.Server.Port > 0 {
			port = cfg.Server.Port
		}
	}

	addr := fmt.Sprintf("%s:%d", host, port)
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return CheckResult{
			Name:        "Server Port",
			Status:      StatusWarn,
			Description: fmt.Sprintf("TCP Port %d availability", port),
			Details:     fmt.Sprintf("Address %s is currently in use: %v", addr, err),
			Remediation: "If Kestrel is already running, this is expected; otherwise choose another port in config.yaml",
		}
	}
	_ = l.Close()

	return CheckResult{
		Name:        "Server Port",
		Status:      StatusOK,
		Description: fmt.Sprintf("TCP Port %d availability", port),
		Details:     fmt.Sprintf("Available to bind on %s", addr),
	}
}

func checkProcessIsolation(ctx context.Context, cfg *config.Config) CheckResult {
	checkCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	opts := processguard.Options{}
	if cfg != nil {
		opts = hardened.ProcessIsolationOptions(cfg.Security.ProcessIsolation)
	}
	backend, err := processguard.CheckWithOptions(checkCtx, opts)
	if err != nil {
		return CheckResult{
			Name:        "Process Isolation",
			Status:      StatusWarn,
			Description: "OS-level task confinement",
			Details:     fmt.Sprintf("Kernel containment check failed: %v", err),
			Remediation: "On Linux, enable cgroup v2; on Windows ensure process containment is permitted",
		}
	}

	details := fmt.Sprintf("Enforced via %s backend", backend)
	if cfg != nil {
		mode := strings.TrimSpace(cfg.Security.ProcessIsolation.Mode)
		if mode == "" {
			mode = "auto"
		}
		details += fmt.Sprintf(" (configured mode %s", mode)
		if root := strings.TrimSpace(cfg.Security.ProcessIsolation.CgroupRoot); root != "" {
			details += fmt.Sprintf(", cgroup_root %s", root)
		}
		details += ")"
	}
	return CheckResult{
		Name:        "Process Isolation",
		Status:      StatusOK,
		Description: "OS-level task confinement",
		Details:     details,
	}
}

func checkSecurity(cfg *config.Config) CheckResult {
	jwtSecret := ""
	if cfg != nil {
		jwtSecret = strings.TrimSpace(cfg.Auth.JWTSecret)
	}

	if jwtSecret == "" {
		return CheckResult{
			Name:        "Session Secret",
			Status:      StatusWarn,
			Description: "RFC 7519 JWT signing key",
			Details:     "No auth.jwt_secret configured in config.yaml (using ephemeral fallback)",
			Remediation: "Set 'auth.jwt_secret' in config.yaml or set $JWT_SECRET environment variable",
		}
	}

	if len(jwtSecret) < 32 {
		return CheckResult{
			Name:        "Session Secret",
			Status:      StatusWarn,
			Description: "RFC 7519 JWT signing key",
			Details:     fmt.Sprintf("Configured JWT secret is short (%d characters; minimum 32 recommended)", len(jwtSecret)),
			Remediation: "Generate a 256-bit cryptographically secure string for auth.jwt_secret",
		}
	}

	return CheckResult{
		Name:        "Session Secret",
		Status:      StatusOK,
		Description: "RFC 7519 JWT signing key",
		Details:     "Configured with strong secret key",
	}
}

func checkToolchain() CheckResult {
	tools := []string{"nmap", "masscan", "sqlmap", "nuclei", "nikto", "curl"}
	var found []string
	var missing []string

	for _, tool := range tools {
		if path, err := exec.LookPath(tool); err == nil {
			found = append(found, filepath.Base(path))
		} else {
			missing = append(missing, tool)
		}
	}

	if len(missing) == len(tools) {
		return CheckResult{
			Name:        "External Pentest Tools",
			Status:      StatusWarn,
			Description: "System PATH penetration testing utilities",
			Details:     "No external tools detected in PATH; built-in probes and configured tool recipes remain available (Kestrel does not bundle a scanner suite)",
			Remediation: "Optional: install nmap, sqlmap, nuclei in PATH (or configure external MCP servers) to extend agent tool capabilities",
		}
	}

	details := fmt.Sprintf("Found: %s", strings.Join(found, ", "))
	if len(missing) > 0 {
		details += fmt.Sprintf(" (Missing: %s)", strings.Join(missing, ", "))
	}

	return CheckResult{
		Name:        "External Pentest Tools",
		Status:      StatusOK,
		Description: "System PATH penetration testing utilities",
		Details:     details,
	}
}

// checkRecipeToolchain reports whether the enabled tool recipes in the
// configured tool set have their external binaries and Python modules
// available. Missing dependencies are a warning with per-recipe remediation,
// never a failure: Kestrel's native probes still work without them.
func checkRecipeToolchain(cfg *config.Config) CheckResult {
	const name = "Recipe Toolchain"
	if cfg == nil || len(cfg.Security.Tools) == 0 {
		return CheckResult{
			Name:        name,
			Status:      StatusOK,
			Description: "External dependencies of configured tool recipes",
			Details:     "no tool recipes configured (native Go probes only; not a bundled scanner suite)",
		}
	}
	recipes := toolchain.FromConfigTools(cfg.Security.Tools)
	report := toolchain.Inspect(context.Background(), recipes, toolchain.Prober{})
	if report.Enabled == 0 {
		return CheckResult{
			Name:        name,
			Status:      StatusOK,
			Description: "External dependencies of configured tool recipes",
			Details:     fmt.Sprintf("%d recipe(s) configured, none enabled", report.Total),
		}
	}
	if report.Missing == 0 {
		return CheckResult{
			Name:        name,
			Status:      StatusOK,
			Description: "External dependencies of configured tool recipes",
			Details:     fmt.Sprintf("%d enabled recipe(s) ready (%d disabled/internal skipped)", report.Ready, report.Skipped),
		}
	}
	var missingRecipes []string
	parts := make([]string, 0, 5)
	for _, r := range report.Recipes {
		if !r.Enabled || r.Available || r.Skipped {
			continue
		}
		missingRecipes = append(missingRecipes, r.Name)
		if len(parts) >= 5 {
			continue
		}
		reqs := make([]string, 0, len(r.Missing))
		for _, req := range r.Missing {
			if req.Kind == toolchain.RequirementPythonModule {
				reqs = append(reqs, req.Name+" (python)")
			} else {
				reqs = append(reqs, req.Name)
			}
		}
		detail := r.Name
		if len(reqs) > 0 {
			detail += " (" + strings.Join(reqs, ", ") + ")"
		} else if r.Reason != "" {
			detail += " (" + r.Reason + ")"
		}
		parts = append(parts, detail)
	}
	details := fmt.Sprintf("%d of %d enabled recipe(s) missing dependencies: %s", report.Missing, report.Enabled, strings.Join(parts, "; "))
	if len(missingRecipes) > 5 {
		details += fmt.Sprintf(" (+%d more)", len(missingRecipes)-5)
	}
	remediation := "Run `kestrel toolchain check` for per-recipe fixes"
	if profile := toolchain.SuggestProfileForRecipes(missingRecipes); profile != "" {
		remediation += fmt.Sprintf(" and `kestrel toolchain setup -profile %s -apply` to install that curated profile", profile)
	}
	return CheckResult{
		Name:        name,
		Status:      StatusWarn,
		Description: "External dependencies of configured tool recipes",
		Details:     details,
		Remediation: remediation,
	}
}

// checkExternalMCP reports external MCP federation readiness without starting
// servers or dialing remote endpoints. It distinguishes "configured but
// disabled" from "enabled but missing local prerequisites" and states plainly
// that built-in tools are not a bundled scanner suite.
func checkExternalMCP(cfg *config.Config) CheckResult {
	const name = "External MCP Readiness"
	description := "Configured external MCP servers and local prerequisites"
	var servers map[string]config.ExternalMCPServerConfig
	if cfg != nil {
		servers = cfg.ExternalMCP.Servers
	}
	readiness := mcp.InspectExternalMCPReadiness(servers)
	if readiness.Total == 0 {
		return CheckResult{
			Name:        name,
			Status:      StatusOK,
			Description: description,
			Details:     "no external MCP servers configured; enabled tools are built-in agents/probes (not a bundled scanner suite). Configure external_mcp.servers to federate extra tools.",
		}
	}
	if readiness.Enabled == 0 {
		return CheckResult{
			Name:        name,
			Status:      StatusOK,
			Description: description,
			Details:     fmt.Sprintf("%d external MCP server(s) configured, all disabled; external MCP tools are unavailable until enabled and connected", readiness.Disabled),
		}
	}
	if len(readiness.Issues) > 0 {
		parts := make([]string, 0, 5)
		for i, issue := range readiness.Issues {
			if i >= 5 {
				break
			}
			parts = append(parts, fmt.Sprintf("%s: %s", issue.Server, issue.Message))
		}
		details := fmt.Sprintf("%d enabled of %d configured; %d prerequisite issue(s): %s", readiness.Enabled, readiness.Total, len(readiness.Issues), strings.Join(parts, "; "))
		if len(readiness.Issues) > 5 {
			details += fmt.Sprintf(" (+%d more)", len(readiness.Issues)-5)
		}
		remediations := make([]string, 0, 5)
		for _, issue := range readiness.Issues {
			if issue.Remediation != "" {
				remediations = append(remediations, issue.Remediation)
			}
			if len(remediations) >= 5 {
				break
			}
		}
		return CheckResult{
			Name:        name,
			Status:      StatusWarn,
			Description: description,
			Details:     details,
			Remediation: strings.Join(remediations, "; "),
		}
	}
	names := make([]string, 0, len(servers))
	for serverName, srv := range servers {
		if srv.Disabled || !srv.ExternalMCPEnable {
			continue
		}
		names = append(names, serverName)
	}
	sort.Strings(names)
	return CheckResult{
		Name:        name,
		Status:      StatusOK,
		Description: description,
		Details:     fmt.Sprintf("%d enabled of %d configured (%s); local prerequisites present; tools become callable after connection and mcp:external:execute authorization", readiness.Enabled, readiness.Total, strings.Join(names, ", ")),
	}
}

// checkTerminalPosture surfaces the operator Web terminal's high-privilege
// posture: arbitrary shell execution as the Kestrel process user, gated by the
// admin-only terminal:execute permission and audited. It is reported as OK
// because the surface is explicit, but operators who do not need it can remove
// it with security.terminal_disabled: true.
func checkTerminalPosture(cfg *config.Config) CheckResult {
	const name = "Web Terminal Posture"
	if cfg != nil && cfg.Security.TerminalDisabled {
		return CheckResult{
			Name:        name,
			Status:      StatusOK,
			Description: "Operator Web terminal availability",
			Details:     "disabled by security.terminal_disabled: true; /terminal/run, /terminal/exec, /terminal/run/stream and /terminal/ws refuse requests",
		}
	}
	return CheckResult{
		Name:        name,
		Status:      StatusOK,
		Description: "Operator Web terminal availability",
		Details:     "enabled for admin-only terminal:execute sessions; commands run as the Kestrel process user, WebSocket handshakes check same-host or configured origins, and terminal sessions are audited (set security.terminal_disabled: true if not needed)",
	}
}

// checkMCPWiring reports whether Kestrel's stdio MCP server is wired into any
// known MCP client's configuration. Missing wiring is a warning, not an error:
// the web UI works without it, and `kestrel mcp install` is the fix.
func checkMCPWiring() CheckResult {
	name := "MCP Client Wiring"
	projectDir, _ := os.Getwd()
	homeDir, _ := os.UserHomeDir()

	var wired []string
	checked := 0
	for _, c := range mcpinstall.Clients() {
		path, err := c.Path(projectDir, homeDir)
		if err != nil {
			continue
		}
		checked++
		doc, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		if _, ok, err := mcpinstall.GetServer(doc, "kestrel"); err == nil && ok {
			wired = append(wired, c.ID)
		}
	}

	if len(wired) > 0 {
		return CheckResult{
			Name:        name,
			Status:      StatusOK,
			Description: "MCP client configuration",
			Details:     fmt.Sprintf("Kestrel wired into: %s", strings.Join(wired, ", ")),
		}
	}
	return CheckResult{
		Name:        name,
		Status:      StatusWarn,
		Description: "MCP client configuration",
		Details:     fmt.Sprintf("Kestrel MCP server not found in any of %d known client configs", checked),
		Remediation: "Run 'kestrel mcp install -client <claude-code|claude-desktop|cursor>' to wire it in",
	}
}

// PrintReport writes human-readable diagnostic status to w.
func PrintReport(w io.Writer, rep *Report) {
	fmt.Fprintln(w, "=== Kestrel Diagnostic Doctor ===")
	fmt.Fprintf(w, "Timestamp: %s\n\n", rep.Timestamp.Format(time.RFC1123))

	for _, check := range rep.Checks {
		tag := "[ OK ]"
		switch check.Status {
		case StatusWarn:
			tag = "[WARN]"
		case StatusFail:
			tag = "[FAIL]"
		}

		fmt.Fprintf(w, "%-6s  %-24s : %s\n", tag, check.Name, check.Details)
		if check.Remediation != "" && check.Status != StatusOK {
			fmt.Fprintf(w, "        -> Remediation: %s\n", check.Remediation)
		}
	}

	fmt.Fprintln(w, "-----------------------------------------------------------------")
	if rep.HasErrors {
		fmt.Fprintln(w, "Result: FAIL - One or more critical checks failed.")
	} else if rep.HasWarnings {
		fmt.Fprintln(w, "Result: PASS (with warnings) - System is ready to run.")
	} else {
		fmt.Fprintln(w, "Result: PASS - All system checks passed cleanly.")
	}
	fmt.Fprintln(w, "")
}
