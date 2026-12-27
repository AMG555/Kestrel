// Package preflight implements a cheapest-first, validate-only preflight.
//
// Its job is to prove that a run *can* proceed before anything is spent: the
// configuration parses, the datastore opens, a model credential is present, the
// expected tools are on PATH, and every declared target is reachable and is not
// a link-local address or a cloud instance-metadata endpoint. It never contacts
// a language model and never issues an exploit; a FAIL here means "do not
// start", which is exactly the correction that prevents an expensive run from
// discovering a missing key or an out-of-scope target only after the bill.
package preflight

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"go.uber.org/zap"

	"kestrel/internal/apispec"
	"kestrel/internal/authorization"
	"kestrel/internal/config"
	"kestrel/internal/database"
	"kestrel/internal/hardened"
	"kestrel/internal/testingwindow"
	"kestrel/internal/toolchain"
	"kestrel/internal/toolguard"
)

// Status is the outcome of a single preflight check.
type Status string

const (
	// StatusOK means the check passed.
	StatusOK Status = "ok"
	// StatusWarn means the check found something to fix but the run may proceed.
	StatusWarn Status = "warn"
	// StatusFail means the run must not start.
	StatusFail Status = "fail"
)

// Check is one preflight result.
type Check struct {
	Name        string `json:"name"`
	Category    string `json:"category"`
	Status      Status `json:"status"`
	Details     string `json:"details,omitempty"`
	Remediation string `json:"remediation,omitempty"`
}

// Report aggregates every preflight check.
type Report struct {
	Checks      []Check   `json:"checks"`
	OK          bool      `json:"ok"`
	HasWarnings bool      `json:"has_warnings"`
	Targets     int       `json:"targets"`
	CheckedAt   time.Time `json:"checked_at"`
}

func (r *Report) add(c Check) {
	r.Checks = append(r.Checks, c)
	switch c.Status {
	case StatusFail:
		r.OK = false
	case StatusWarn:
		r.HasWarnings = true
	}
}

// Options configures a preflight run. Every field is optional; an omitted field
// simply skips its check rather than inventing a result.
type Options struct {
	// Config, when set, drives the config, credential and scope checks.
	Config *config.Config
	// DBPath overrides Config.Database.Path for the datastore check.
	DBPath string
	// Targets are the declared engagement targets to validate and reach.
	Targets []string
	// SpecFiles are API specifications (OpenAPI 3.x / Swagger 2.0 / Postman
	// Collection v2.1) whose
	// declared base URLs join the target list. Ingesting the declared surface
	// is how a run is authorized against what the API says it exposes rather
	// than a hand-typed list that drifts from it.
	SpecFiles []string
	// Scope, when set, is evaluated in addition to the mandatory link-local /
	// metadata block; targets outside it FAIL.
	Scope *toolguard.ScopeFilePolicy
	// HardenedScopeFile is the effective scope file path used by the hardened
	// profile check when security.hardened.enabled is true. When empty, the
	// configured security.scope_file is used.
	HardenedScopeFile string
	// HardenedProbes overrides the hardened profile's host capability probes
	// (tests and embedders); nil uses the real kernel/runtime probes.
	HardenedProbes *hardened.Probes
	// RequiredPrograms are executables expected on PATH (missing => warn).
	RequiredPrograms []string
	// AllowLinkLocal permits link-local targets (e.g. a local lab). Cloud
	// metadata endpoints stay blocked regardless.
	AllowLinkLocal bool
	// Timeout bounds each reachability probe. Defaults to 5s.
	Timeout time.Duration
	// Authorization, when set, checks that the engagement is currently
	// authorized for the requested targets before the run is allowed to start.
	Authorization *AuthorizationOptions
}

// AuthorizationOptions asks preflight to prove the engagement is authorized.
type AuthorizationOptions struct {
	// Log is the parsed append-only authorization log. Nil means "no
	// authorization evidence was supplied".
	Log *authorization.Log
	// ScopeDigest is the SHA-256 of the scope document in force. When the
	// receipt pinned a different digest, the check fails: the work drifted from
	// what was authorized.
	ScopeDigest string
	// Required makes a missing authorization a blocking failure instead of a
	// warning.
	Required bool
}

// KnownPrograms is a conservative default toolchain expectation. Absence is a
// warning, never a failure: Kestrel's own tooling is sufficient for many runs.
var KnownPrograms = []string{"nmap", "nuclei"}

// Run executes the preflight and returns a report. It never returns nil.
func Run(ctx context.Context, opts Options) *Report {
	rep := &Report{OK: true, CheckedAt: time.Now().UTC()}
	if opts.Timeout <= 0 {
		opts.Timeout = 5 * time.Second
	}

	rep.add(checkConfig(opts.Config))
	rep.add(checkHardened(ctx, opts))
	rep.add(checkTestingWindow(opts.Config))
	rep.add(checkCredential(opts.Config))

	if opts.Config != nil {
		rep.add(checkDatabase(opts))
	} else {
		rep.add(Check{
			Name: "Datastore", Category: "data", Status: StatusWarn,
			Details:     "no configuration loaded; datastore not checked",
			Remediation: "Run with -config pointing at a valid config.yaml",
		})
	}

	programs := opts.RequiredPrograms
	if programs == nil {
		programs = KnownPrograms
	}
	rep.add(checkToolchain(programs))
	if opts.Config != nil {
		rep.add(checkRecipeToolchain(opts.Config))
	}

	// Ingest the declared API surface before anything is authorized or probed:
	// a specification's base URLs are targets too, so they reach, scope and
	// authorize exactly like a hand-typed one. A spec that cannot be read or
	// that declares no absolute base URL is a failure, because ingesting it and
	// then testing an empty (or smaller) surface is the silent-under-scoping
	// mistake this check exists to prevent.
	specTargets, specChecks := checkAPISpecs(opts.SpecFiles)
	for _, c := range specChecks {
		rep.add(c)
	}
	opts.Targets = mergeTargets(specTargets, opts.Targets)

	rep.add(checkAuthorization(opts))

	for _, target := range opts.Targets {
		target = strings.TrimSpace(target)
		if target == "" {
			continue
		}
		rep.Targets++
		rep.add(checkTarget(ctx, target, opts))
	}

	return rep
}

// checkAuthorization proves that the engagement is currently authorized for the
// targets about to be touched. It is the legal counterpart to the scope check:
// scope says where the work may go, the authorization receipt says who allowed
// it and over which exact scope text. A supplied log that does not authorize the
// run is a failure — the operator asked for the check — while an absent log is a
// warning unless authorization was declared required.
func checkAuthorization(opts Options) Check {
	ao := opts.Authorization
	if ao == nil || ao.Log == nil {
		if ao != nil && ao.Required {
			return Check{
				Name: "Authorization", Category: "legal", Status: StatusFail,
				Details:     "authorization is required but no authorization receipt was supplied",
				Remediation: "Record one with `kestrel authorize record -authorized-by <person> -target <host> -scope-file <scope.yaml>`",
			}
		}
		return Check{
			Name: "Authorization", Category: "legal", Status: StatusWarn,
			Details:     "no authorization receipt supplied; permission to test was not independently recorded",
			Remediation: "Add -authorization-receipts <log> (record one with `kestrel authorize record`)",
		}
	}

	var targets []string
	for _, t := range opts.Targets {
		if s := strings.TrimSpace(t); s != "" {
			targets = append(targets, s)
		}
	}

	var v authorization.Verdict
	if len(targets) == 0 {
		v = authorization.CheckAny(ao.Log, ao.ScopeDigest, time.Now())
	} else {
		v = authorization.Check(ao.Log, authorization.Request{
			Targets:     targets,
			ScopeDigest: ao.ScopeDigest,
			Now:         time.Now(),
		})
	}
	if v.OK {
		details := fmt.Sprintf("authorized by %s (receipt %s", v.AuthorizedBy, shortReceipt(v.ReceiptID))
		if v.ExpiresAt != "" {
			details += ", expires " + v.ExpiresAt
		}
		details += ")"
		if !v.ScopePinned {
			details += "; the receipt does not pin a scope digest"
		}
		return Check{Name: "Authorization", Category: "legal", Status: StatusOK, Details: details}
	}

	return Check{
		Name: "Authorization", Category: "legal", Status: StatusFail,
		Details:     "not authorized: " + v.Reason,
		Remediation: "Record a matching authorization (kestrel authorize record ...) or correct -scope-file / the target list",
	}
}

func shortReceipt(id string) string {
	id = strings.TrimSpace(id)
	if len(id) > 16 {
		return id[:16] + "…"
	}
	return id
}

func checkConfig(cfg *config.Config) Check {
	if cfg == nil {
		return Check{
			Name: "Configuration", Category: "config", Status: StatusFail,
			Details:     "no configuration was loaded",
			Remediation: "Pass -config <path> or create config.yaml (see config.example.yaml)",
		}
	}
	return Check{
		Name: "Configuration", Category: "config", Status: StatusOK,
		Details: "configuration loaded and parsed",
	}
}

// checkTestingWindow validates the opt-in engagement testing schedule and fails
// the preflight while the schedule is closed, so an operator or CI job does not
// start a live run outside the authorized window. Disabled is inert/OK.
func checkTestingWindow(cfg *config.Config) Check {
	return checkTestingWindowAt(cfg, time.Now().UTC())
}

func checkTestingWindowAt(cfg *config.Config, now time.Time) Check {
	const name = "Testing Window"
	if cfg == nil || !cfg.Security.TestingWindow.Enabled {
		return Check{
			Name: name, Category: "security", Status: StatusOK,
			Details: "off (set security.testing_window.enabled: true to restrict target-interacting tools to authorized windows)",
		}
	}
	guard, err := testingwindow.New(cfg.Security.TestingWindow, func() time.Time { return now })
	if err != nil {
		return Check{
			Name: name, Category: "security", Status: StatusFail,
			Details:     fmt.Sprintf("invalid configuration: %v", err),
			Remediation: "Fix security.testing_window: use explicit-offset RFC 3339 timestamps, start before end, and at least one authorized window when enabled.",
		}
	}
	d := guard.Check()
	details := fmt.Sprintf("enabled; %d authorized and %d blackout window(s); %s", d.Authorized, d.BlackoutList, d.Reason)
	if d.Allowed {
		return Check{Name: name, Category: "security", Status: StatusOK, Details: details}
	}
	return Check{
		Name: name, Category: "security", Status: StatusFail,
		Details:     details,
		Remediation: "Wait for the next authorized testing window, or change security.testing_window only if the engagement authorization permits it.",
	}
}

// checkCredential verifies a model credential is configured without calling the
// provider. A missing credential is a warning because some targets can be
// assessed by the deterministic tool path alone.
// checkHardened validates the opt-in hardened sandbox/egress profile. Disabled
// profile is reported as OK/off; enabled profile FAILS the preflight unless
// every prerequisite is configured and enforceable on this host.
func checkHardened(ctx context.Context, opts Options) Check {
	const name = "Hardened Profile"
	cfg := opts.Config
	if cfg == nil || !hardened.Enabled(cfg) {
		return Check{
			Name: name, Category: "security", Status: StatusOK,
			Details: "off (set security.hardened.enabled: true to require process isolation, filesystem/network tool confinement and a fail-closed egress scope)",
		}
	}
	probes := hardened.DefaultProbes()
	if opts.HardenedProbes != nil {
		probes = *opts.HardenedProbes
	}
	checkCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	res := hardened.Evaluate(checkCtx, cfg, opts.HardenedScopeFile, probes)
	if res.OK() {
		details := fmt.Sprintf("enabled; process isolation required (%s); sandbox required (%s); scope %s (fail_closed=true, block_cloud_metadata=true)", res.ProcessBackend, res.SandboxDetails, res.ScopeFile)
		return Check{Name: name, Category: "security", Status: StatusOK, Details: details}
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
	return Check{
		Name: name, Category: "security", Status: StatusFail,
		Details:     strings.Join(msgs, "; "),
		Remediation: strings.Join(rem, " "),
	}
}

func checkCredential(cfg *config.Config) Check {
	if cfg == nil {
		return Check{Name: "Model Credential", Category: "llm", Status: StatusWarn, Details: "configuration not loaded; credential not checked"}
	}

	var configured []string
	for name, ch := range cfg.AI.Channels {
		if strings.TrimSpace(ch.APIKey) != "" || strings.TrimSpace(ch.BaseURL) != "" {
			configured = append(configured, name)
		}
	}
	if strings.TrimSpace(cfg.OpenAI.APIKey) != "" || strings.TrimSpace(cfg.OpenAI.BaseURL) != "" {
		configured = append(configured, "openai (top-level)")
	}

	if len(configured) == 0 {
		return Check{
			Name: "Model Credential", Category: "llm", Status: StatusWarn,
			Details:     "no model channel has an api_key or base_url configured",
			Remediation: "Set ai.channels.<name>.api_key (or openai.api_key); required for LLM-driven modes",
		}
	}
	return Check{
		Name: "Model Credential", Category: "llm", Status: StatusOK,
		Details: fmt.Sprintf("%d channel(s) configured: %s", len(configured), strings.Join(configured, ", ")),
	}
}

func checkDatabase(opts Options) Check {
	dbPath := strings.TrimSpace(opts.DBPath)
	if dbPath == "" && opts.Config != nil {
		dbPath = strings.TrimSpace(opts.Config.Database.Path)
	}
	if dbPath == "" {
		dbPath = "data/conversations.db"
	}

	db, err := database.NewDB(dbPath, zap.NewNop())
	if err != nil {
		return Check{
			Name: "Datastore", Category: "data", Status: StatusFail,
			Details:     fmt.Sprintf("cannot open %s: %v", dbPath, err),
			Remediation: "Ensure the path is writable and not locked by another process",
		}
	}
	defer db.Close()
	return Check{Name: "Datastore", Category: "data", Status: StatusOK, Details: fmt.Sprintf("opened %s", dbPath)}
}

func checkToolchain(programs []string) Check {
	var missing []string
	for _, p := range programs {
		if strings.TrimSpace(p) == "" {
			continue
		}
		if _, err := exec.LookPath(p); err != nil {
			missing = append(missing, p)
		}
	}
	if len(missing) == 0 {
		return Check{Name: "Toolchain", Category: "tools", Status: StatusOK, Details: fmt.Sprintf("found on PATH: %s", strings.Join(programs, ", "))}
	}
	return Check{
		Name: "Toolchain", Category: "tools", Status: StatusWarn,
		Details:     fmt.Sprintf("not on PATH: %s", strings.Join(missing, ", ")),
		Remediation: "Install the missing external tools or ignore if the run does not need them",
	}
}

// checkRecipeToolchain reports whether enabled tool recipes have their
// external binaries and Python modules available. It is advisory (WARN) and
// names the missing dependencies and the curated profile that covers them.
func checkRecipeToolchain(cfg *config.Config) Check {
	if cfg == nil || len(cfg.Security.Tools) == 0 {
		return Check{
			Name: "Recipe Toolchain", Category: "tools", Status: StatusOK,
			Details: "no tool recipes configured; native probes only",
		}
	}
	recipes := toolchain.FromConfigTools(cfg.Security.Tools)
	report := toolchain.Inspect(context.Background(), recipes, toolchain.Prober{})
	if report.Enabled == 0 {
		return Check{
			Name: "Recipe Toolchain", Category: "tools", Status: StatusOK,
			Details: fmt.Sprintf("%d recipe(s) configured, none enabled", report.Total),
		}
	}
	if report.Missing == 0 {
		return Check{
			Name: "Recipe Toolchain", Category: "tools", Status: StatusOK,
			Details: fmt.Sprintf("%d enabled recipe(s) ready", report.Ready),
		}
	}
	var missing []string
	parts := make([]string, 0, 5)
	for _, r := range report.Recipes {
		if !r.Enabled || r.Available || r.Skipped {
			continue
		}
		missing = append(missing, r.Name)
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
	if len(missing) > 5 {
		details += fmt.Sprintf(" (+%d more)", len(missing)-5)
	}
	remediation := "Run `kestrel toolchain check` for per-recipe fixes, or ignore if the run does not need these recipes"
	if profile := toolchain.SuggestProfileForRecipes(missing); profile != "" {
		remediation += fmt.Sprintf("; curated profile `%s` can install them with `kestrel toolchain setup -profile %s -apply`", profile, profile)
	}
	return Check{
		Name: "Recipe Toolchain", Category: "tools", Status: StatusWarn,
		Details:     details,
		Remediation: remediation,
	}
}

// checkAPISpecs reads every declared API specification and returns the absolute
// base URLs it declares together with a check per file. A file that cannot be
// read, is not an API specification, or declares no absolute base URL is a
// failure: the operator asked for the declared surface to be ingested, so
// quietly testing nothing would be worse than refusing. A specification that
// declares some absolute URLs and some it cannot resolve yields a warning that
// names the unresolved ones, so a partial surface is never mistaken for the
// whole one.
func checkAPISpecs(files []string) (declared []string, checks []Check) {
	seen := make(map[string]struct{})
	for _, file := range files {
		file = strings.TrimSpace(file)
		if file == "" {
			continue
		}
		name := "API spec " + filepath.Base(file)
		spec, err := apispec.Load(file)
		if err != nil {
			checks = append(checks, Check{
				Name: name, Category: "target", Status: StatusFail,
				Details:     err.Error(),
				Remediation: "Point -api-spec at a readable OpenAPI 3.x, Swagger 2.0 or Postman Collection v2.1 document",
			})
			continue
		}
		if len(spec.BaseURLs) == 0 {
			checks = append(checks, Check{
				Name: name, Category: "target", Status: StatusFail,
				Details:     fmt.Sprintf("declares no absolute base URL (%s); refusing to treat the declared surface as empty", strings.Join(spec.Unresolved, ", ")),
				Remediation: "Give the document an absolute server URL (an OpenAPI server entry, a Swagger host, or a resolvable Postman collection variable/request URL), or add the target with -preflight-target",
			})
			continue
		}

		label := describeSpec(spec)
		if len(spec.Unresolved) > 0 {
			checks = append(checks, Check{
				Name: name, Category: "target", Status: StatusWarn,
				Details:     fmt.Sprintf("%s; %d declared base URL(s) could not be resolved and will not be tested: %s", label, len(spec.Unresolved), strings.Join(spec.Unresolved, ", ")),
				Remediation: "Add the unresolvable base URLs with -preflight-target so the whole declared surface is covered",
			})
		} else {
			checks = append(checks, Check{Name: name, Category: "target", Status: StatusOK, Details: label})
		}

		for _, u := range spec.BaseURLs {
			if _, ok := seen[u]; ok {
				continue
			}
			seen[u] = struct{}{}
			declared = append(declared, u)
		}
	}
	return declared, checks
}

// describeSpec summarizes a specification for a check line.
func describeSpec(spec *apispec.Spec) string {
	var b strings.Builder
	if spec.Title != "" {
		b.WriteString(spec.Title)
		if spec.Version != "" {
			b.WriteString(" " + spec.Version)
		}
		b.WriteString(": ")
	}
	fmt.Fprintf(&b, "%d declared base URL(s): %s", len(spec.BaseURLs), strings.Join(spec.BaseURLs, ", "))
	return b.String()
}

// mergeTargets returns the primary targets followed by any of the extras not
// already present, preserving order and trimming blanks.
func mergeTargets(primary, extras []string) []string {
	seen := make(map[string]struct{}, len(primary)+len(extras))
	out := make([]string, 0, len(primary)+len(extras))
	for _, list := range [][]string{primary, extras} {
		for _, t := range list {
			t = strings.TrimSpace(t)
			if t == "" {
				continue
			}
			if _, ok := seen[t]; ok {
				continue
			}
			seen[t] = struct{}{}
			out = append(out, t)
		}
	}
	return out
}

// checkTarget validates scope and reachability for one target. Order is
// deliberate: scope and the mandatory metadata block run *before* any network
// I/O so a forbidden destination is never even dialled.
func checkTarget(ctx context.Context, target string, opts Options) Check {
	host := toolguard.ExtractHost(target)
	if host == "" {
		return Check{Name: "Target " + target, Category: "target", Status: StatusFail, Details: "could not parse a host from the target", Remediation: "Use a URL, host:port, or bare hostname"}
	}

	if toolguard.IsCloudMetadataEndpoint(host) {
		return Check{
			Name: "Target " + target, Category: "target", Status: StatusFail,
			Details:     fmt.Sprintf("%s is a cloud instance-metadata (IMDS) endpoint", host),
			Remediation: "Metadata endpoints are never in scope; remove this target",
		}
	}

	if ip := net.ParseIP(host); ip != nil && isLinkLocal(ip) && !opts.AllowLinkLocal {
		return Check{
			Name: "Target " + target, Category: "target", Status: StatusFail,
			Details:     fmt.Sprintf("%s is link-local", ip),
			Remediation: "Pass -preflight-allow-link-local only for an intentional local lab",
		}
	}

	if opts.Scope != nil {
		allowed, reason := opts.Scope.EvaluateDestination(ctx, host, nil)
		if !allowed {
			return Check{
				Name: "Target " + target, Category: "target", Status: StatusFail,
				Details:     reason,
				Remediation: "Add the target to in_scope or correct the scope file",
			}
		}
	} else if res := toolguard.ValidateTargetScope(target, toolguard.ProjectScope{}); !res.Allowed {
		return Check{Name: "Target " + target, Category: "target", Status: StatusFail, Details: res.Reason, Remediation: "Remove the forbidden target"}
	}

	// Resolve first so every address is checked against the link-local / IMDS
	// block before we connect (defends against DNS rebinding to metadata).
	addrs, err := resolveHost(ctx, host)
	if err != nil {
		return Check{
			Name: "Target " + target, Category: "target", Status: StatusFail,
			Details:     fmt.Sprintf("cannot resolve %s: %v", host, err),
			Remediation: "Confirm DNS/VPN reachability for the target",
		}
	}
	for _, ip := range addrs {
		if toolguard.IsCloudMetadataEndpoint(ip.String()) {
			return Check{Name: "Target " + target, Category: "target", Status: StatusFail, Details: fmt.Sprintf("%s resolves to a metadata endpoint (%s)", host, ip), Remediation: "Metadata endpoints are never in scope"}
		}
		if isLinkLocal(ip) && !opts.AllowLinkLocal {
			return Check{Name: "Target " + target, Category: "target", Status: StatusFail, Details: fmt.Sprintf("%s resolves to link-local %s", host, ip), Remediation: "Pass -preflight-allow-link-local only for an intentional local lab"}
		}
	}

	addr := net.JoinHostPort(host, defaultPort(target))
	dialer := net.Dialer{Timeout: opts.Timeout}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return Check{
			Name: "Target " + target, Category: "target", Status: StatusFail,
			Details:     fmt.Sprintf("tcp %s unreachable: %v", addr, err),
			Remediation: "Confirm the service is up and the network path is open before starting a run",
		}
	}
	_ = conn.Close()
	return Check{Name: "Target " + target, Category: "target", Status: StatusOK, Details: fmt.Sprintf("tcp %s reachable", addr)}
}

// resolveHost resolves a host to its IPs, passing IP literals straight through.
func resolveHost(ctx context.Context, host string) ([]net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}
	return net.DefaultResolver.LookupIP(ctx, "ip", host)
}

// isLinkLocal reports whether an IP is in a link-local range (IPv4 169.254/16,
// IPv6 fe80::/10) — the address range that hosts metadata services and other
// host-only endpoints unreachable from the intended scope.
func isLinkLocal(ip net.IP) bool {
	return ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast()
}

// defaultPort picks a sensible probe port from the target's scheme.
func defaultPort(target string) string {
	target = strings.TrimSpace(target)
	if u, err := url.Parse(target); err == nil && u.Scheme != "" && strings.Contains(target, "://") {
		if u.Port() != "" {
			return u.Port()
		}
		if strings.EqualFold(u.Scheme, "https") {
			return "443"
		}
		return "80"
	}
	// Bare host:port (no scheme) — split on the last colon.
	if i := strings.LastIndex(target, ":"); i >= 0 && !strings.Contains(target, "]") {
		port := target[i+1:]
		if port != "" && isNumeric(port) {
			return port
		}
	}
	if strings.HasPrefix(strings.ToLower(target), "https://") {
		return "443"
	}
	return "80"
}

func isNumeric(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return len(s) > 0
}
