package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"kestrel/internal/clierr"
	"kestrel/internal/toolchain"
)

// toolchainCommandOptions carries a parsed `kestrel toolchain` invocation.
type toolchainCommandOptions struct {
	Action   string
	Args     []string
	ToolsDir string
	Profile  string
	Apply    bool
	JSON     bool
	Timeout  time.Duration

	// Test seams; nil uses the real host probes and runner.
	LookPath     func(string) (string, error)
	PythonModule func(context.Context, string) (bool, error)
	Host         *toolchain.Host
	Runner       toolchain.Runner
}

// runToolchainCommand implements `kestrel toolchain <list|check|plan|setup>`.
// list/check/plan are read-only: list and plan never touch the network, and
// check only inspects PATH and Python module availability. setup refuses to
// run unless -apply is given, which is the explicit opt-in for installation.
func runToolchainCommand(w io.Writer, opts toolchainCommandOptions) error {
	action := strings.ToLower(strings.TrimSpace(opts.Action))
	if action == "" {
		action = "list"
	}
	switch action {
	case "list", "ls":
		return runToolchainListCommand(w, opts)
	case "check", "status":
		return runToolchainCheckCommand(w, opts)
	case "plan":
		return runToolchainPlanCommand(w, opts)
	case "setup", "install":
		return runToolchainSetupCommand(w, opts)
	default:
		return clierr.New(clierr.CodeUsage, fmt.Sprintf("unknown toolchain action %q (want: list, check, plan, setup)", opts.Action))
	}
}

func runToolchainListCommand(w io.Writer, opts toolchainCommandOptions) error {
	profiles := toolchain.Profiles()
	// `toolchain list <profile>` shows one profile's full metadata.
	if len(opts.Args) > 0 && opts.Args[0] != "profiles" {
		p, err := toolchain.LookupProfile(opts.Args[0])
		if err != nil {
			return clierr.New(clierr.CodeUsage, err.Error())
		}
		if opts.JSON {
			return writeToolchainJSON(w, p)
		}
		printProfile(w, p)
		return nil
	}
	if opts.JSON {
		return writeToolchainJSON(w, map[string]interface{}{"profiles": profiles})
	}
	fmt.Fprintln(w, "Curated toolchain profiles (opt-in; nothing is installed without `toolchain setup -profile <id> -apply`):")
	for _, p := range profiles {
		fmt.Fprintf(w, "\n%s — %s\n", p.ID, p.Name)
		fmt.Fprintf(w, "  %s\n", p.Description)
		fmt.Fprintf(w, "  recipes: %s\n", strings.Join(p.Recipes, ", "))
		fmt.Fprintf(w, "  install via: %s\n", profileManagers(p))
		for _, caveat := range p.Caveats {
			fmt.Fprintf(w, "  caveat: %s\n", caveat)
		}
	}
	return nil
}

func printProfile(w io.Writer, p toolchain.Profile) {
	fmt.Fprintf(w, "Profile %s — %s\n", p.ID, p.Name)
	fmt.Fprintf(w, "%s\n", p.Description)
	fmt.Fprintf(w, "recipes: %s\n", strings.Join(p.Recipes, ", "))
	fmt.Fprintln(w, "licenses:")
	keys := make([]string, 0, len(p.Licenses))
	for k := range p.Licenses {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(w, "  %s: %s\n", k, p.Licenses[k])
	}
	fmt.Fprintf(w, "install steps: %s\n", profileManagers(p))
	for _, caveat := range p.Caveats {
		fmt.Fprintf(w, "caveat: %s\n", caveat)
	}
	for _, manual := range p.Manual {
		fmt.Fprintf(w, "manual: %s\n", manual)
	}
}

func profileManagers(p toolchain.Profile) string {
	seen := make(map[string]bool)
	var managers []string
	for _, step := range p.Steps {
		if !seen[step.Manager] {
			seen[step.Manager] = true
			managers = append(managers, step.Manager)
		}
	}
	return strings.Join(managers, ", ")
}

func runToolchainCheckCommand(w io.Writer, opts toolchainCommandOptions) error {
	dir := resolveToolchainToolsDir(opts.ToolsDir)
	recipes, err := toolchain.LoadDir(dir)
	if err != nil {
		return clierr.Wrap(clierr.CodeConfig, err)
	}

	var profile *toolchain.Profile
	if strings.TrimSpace(opts.Profile) != "" {
		p, err := toolchain.LookupProfile(opts.Profile)
		if err != nil {
			return clierr.New(clierr.CodeUsage, err.Error())
		}
		profile = &p
	}

	names := make(map[string]bool)
	if len(opts.Args) > 0 {
		for _, arg := range opts.Args {
			names[strings.ToLower(strings.TrimSpace(arg))] = true
		}
	}
	filtered := make([]toolchain.Recipe, 0, len(recipes))
	present := make(map[string]bool)
	for _, r := range recipes {
		key := strings.ToLower(r.Name)
		if len(names) > 0 && !names[key] {
			continue
		}
		if profile != nil && !containsStringFold(profile.Recipes, r.Name) {
			continue
		}
		filtered = append(filtered, r)
		present[key] = true
	}
	if len(names) > 0 {
		var unknown []string
		for key := range names {
			if !present[key] {
				unknown = append(unknown, key)
			}
		}
		if len(unknown) > 0 {
			sort.Strings(unknown)
			return clierr.New(clierr.CodeUsage, "unknown recipe(s): "+strings.Join(unknown, ", "))
		}
	}

	prober := toolchain.Prober{
		LookPath:     opts.LookPath,
		PythonModule: opts.PythonModule,
	}
	report := toolchain.Inspect(context.Background(), filtered, prober)
	report.ToolsDir = dir
	// A profile names tools that may be absent from a custom tools directory;
	// report those explicitly rather than silently under-checking the profile.
	if profile != nil {
		for _, want := range profile.Recipes {
			if !containsRecipeFold(filtered, want) {
				report.Total++
				report.Enabled++
				report.Missing++
				report.Recipes = append(report.Recipes, toolchain.RecipeStatus{
					Name:      want,
					Enabled:   true,
					Missing:   nil,
					Reason:    "recipe not found in tools directory",
					Available: false,
				})
			}
		}
	}

	if opts.JSON {
		return writeToolchainJSON(w, report)
	}
	fmt.Fprintf(w, "Toolchain check: %s\n", dir)
	fmt.Fprintf(w, "%d recipes (%d enabled, %d ready, %d missing, %d skipped)\n",
		report.Total, report.Enabled, report.Ready, report.Missing, report.Skipped)
	var missing []toolchain.RecipeStatus
	for _, r := range report.Recipes {
		if r.Enabled && !r.Available && !r.Skipped {
			missing = append(missing, r)
		}
	}
	if len(missing) > 0 {
		fmt.Fprintln(w, "\nMissing dependencies:")
		for _, r := range missing {
			var parts []string
			for _, req := range r.Missing {
				if req.Kind == toolchain.RequirementPythonModule {
					parts = append(parts, req.Name+" (python)")
				} else {
					parts = append(parts, req.Name)
				}
			}
			if len(parts) == 0 {
				fmt.Fprintf(w, "  - %s: %s\n", r.Name, r.Reason)
				continue
			}
			line := fmt.Sprintf("  - %s: %s", r.Name, strings.Join(parts, ", "))
			if r.Remediation != "" {
				line += "\n      fix: " + r.Remediation
			}
			fmt.Fprintln(w, line)
		}
	}
	var ready []string
	var skipped []string
	for _, r := range report.Recipes {
		switch {
		case r.Available:
			ready = append(ready, r.Name)
		case r.Skipped:
			skipped = append(skipped, r.Name)
		}
	}
	if len(ready) > 0 {
		fmt.Fprintf(w, "\nReady: %s\n", strings.Join(ready, ", "))
	}
	if len(skipped) > 0 {
		fmt.Fprintf(w, "\nSkipped: %s\n", strings.Join(skipped, ", "))
	}
	return nil
}

func runToolchainPlanCommand(w io.Writer, opts toolchainCommandOptions) error {
	profileID := strings.TrimSpace(opts.Profile)
	if profileID == "" && len(opts.Args) > 0 {
		profileID = opts.Args[0]
	}
	profile, err := toolchain.LookupProfile(profileID)
	if err != nil {
		return clierr.New(clierr.CodeUsage, err.Error())
	}
	host := toolchain.DetectHost(opts.LookPath)
	if opts.Host != nil {
		host = *opts.Host
	}
	plan := toolchain.BuildPlan(profile, host)
	if opts.JSON {
		return writeToolchainJSON(w, plan)
	}
	printToolchainPlan(w, plan)
	return nil
}

func runToolchainSetupCommand(w io.Writer, opts toolchainCommandOptions) error {
	profileID := strings.TrimSpace(opts.Profile)
	if profileID == "" && len(opts.Args) > 0 {
		profileID = opts.Args[0]
	}
	profile, err := toolchain.LookupProfile(profileID)
	if err != nil {
		return clierr.New(clierr.CodeUsage, err.Error())
	}
	host := toolchain.DetectHost(opts.LookPath)
	if opts.Host != nil {
		host = *opts.Host
	}
	plan := toolchain.BuildPlan(profile, host)
	if !opts.Apply {
		if !opts.JSON {
			printToolchainPlan(w, plan)
		}
		return clierr.New(clierr.CodeUsage, "toolchain setup is opt-in and did not run; review the plan and re-run with -apply to execute the installation commands")
	}
	if len(plan.Steps) == 0 {
		return clierr.New(clierr.CodeConfig, "profile "+profile.ID+" has no installation steps")
	}
	anyAvailable := false
	for _, step := range plan.Steps {
		if step.Available {
			anyAvailable = true
			break
		}
	}
	if !anyAvailable {
		return clierr.New(clierr.CodeConfig, "no supported package manager is available for profile "+profile.ID+" on this host (run `kestrel toolchain plan` for details)")
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	results := toolchain.Apply(context.Background(), plan, opts.Runner, timeout)
	var failed *toolchain.StepResult
	for i := range results {
		if results[i].Executed && !results[i].OK {
			failed = &results[i]
			break
		}
	}
	if opts.JSON {
		if err := writeToolchainJSON(w, map[string]interface{}{
			"profile": profile.ID,
			"plan":    plan,
			"results": results,
		}); err != nil {
			return err
		}
	} else {
		fmt.Fprintf(w, "Toolchain setup: %s — %s\n", profile.ID, profile.Name)
		for _, res := range results {
			switch {
			case res.Skipped:
				fmt.Fprintf(w, "  [skip] %s: %s\n", res.Manager, res.Error)
			case res.OK:
				fmt.Fprintf(w, "  [ok]   %s\n", res.Command)
			default:
				fmt.Fprintf(w, "  [fail] %s: %s\n", res.Command, res.Error)
			}
		}
	}
	if failed != nil {
		return clierr.Wrap(clierr.CodeRuntime, fmt.Errorf("toolchain setup step failed (%s): %s", failed.Command, failed.Error))
	}
	return nil
}

func printToolchainPlan(w io.Writer, plan toolchain.Plan) {
	fmt.Fprintf(w, "Toolchain plan: %s — %s\n", plan.Profile, plan.Name)
	fmt.Fprintf(w, "%s\n", plan.Description)
	fmt.Fprintf(w, "recipes: %s\n", strings.Join(plan.Recipes, ", "))
	fmt.Fprintln(w, "licenses:")
	keys := make([]string, 0, len(plan.Licenses))
	for k := range plan.Licenses {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(w, "  %s: %s\n", k, plan.Licenses[k])
	}
	fmt.Fprintln(w, "steps:")
	for _, step := range plan.Steps {
		if step.Available {
			fmt.Fprintf(w, "  [available] %s\n", step.Display())
		} else {
			fmt.Fprintf(w, "  [unavailable] %s: %s\n", step.Manager, step.Reason)
		}
	}
	for _, caveat := range plan.Caveats {
		fmt.Fprintf(w, "caveat: %s\n", caveat)
	}
	for _, manual := range plan.Manual {
		fmt.Fprintf(w, "manual: %s\n", manual)
	}
	fmt.Fprintln(w, "Nothing has been executed. Re-run `kestrel toolchain setup -profile "+plan.Profile+" -apply` to install.")
}

func writeToolchainJSON(w io.Writer, value interface{}) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(value)
}

func containsStringFold(list []string, want string) bool {
	for _, item := range list {
		if strings.EqualFold(strings.TrimSpace(item), strings.TrimSpace(want)) {
			return true
		}
	}
	return false
}

func containsRecipeFold(recipes []toolchain.Recipe, want string) bool {
	for _, r := range recipes {
		if strings.EqualFold(strings.TrimSpace(r.Name), strings.TrimSpace(want)) {
			return true
		}
	}
	return false
}

// resolveToolchainToolsDir picks an explicit directory, then the current
// working directory's tools/, then config/tools/ beside the binary/config.
func resolveToolchainToolsDir(explicit string) string {
	if strings.TrimSpace(explicit) != "" {
		return strings.TrimSpace(explicit)
	}
	for _, candidate := range []string{"tools", filepath.Join("config", "tools")} {
		if info, err := os.Stat(candidate); err == nil && info.IsDir() {
			return candidate
		}
	}
	return "tools"
}
