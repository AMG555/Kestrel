package toolchain

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Requirement kinds.
const (
	RequirementBinary       = "binary"
	RequirementPythonModule = "python_module"
)

// Requirement is one dependency a recipe needs to run.
type Requirement struct {
	Kind    string `json:"kind"`
	Name    string `json:"name"`
	Package string `json:"package,omitempty"`
}

// Prober carries injectable dependency probes. Zero fields use the host.
type Prober struct {
	LookPath func(string) (string, error)
	// PythonModule reports whether a Python top-level module is importable.
	PythonModule func(ctx context.Context, module string) (bool, error)
}

// RecipeStatus is the inspection result for one recipe.
type RecipeStatus struct {
	Name        string        `json:"name"`
	Source      string        `json:"source,omitempty"`
	Command     string        `json:"command,omitempty"`
	Description string        `json:"description,omitempty"`
	Enabled     bool          `json:"enabled"`
	Internal    bool          `json:"internal,omitempty"`
	Required    []Requirement `json:"required,omitempty"`
	Missing     []Requirement `json:"missing,omitempty"`
	Available   bool          `json:"available"`
	Skipped     bool          `json:"skipped,omitempty"`
	Reason      string        `json:"reason,omitempty"`
	Remediation string        `json:"remediation,omitempty"`
}

// Report aggregates recipe dependency inspection.
type Report struct {
	ToolsDir string         `json:"tools_dir,omitempty"`
	Total    int            `json:"total"`
	Enabled  int            `json:"enabled"`
	Ready    int            `json:"ready"`
	Missing  int            `json:"missing"`
	Skipped  int            `json:"skipped"`
	Recipes  []RecipeStatus `json:"recipes"`
}

// MissingBinaries returns the unique missing binary names in deterministic
// order.
func (r Report) MissingBinaries() []string {
	return uniqueMissing(r, RequirementBinary)
}

// MissingPythonModules returns the unique missing Python import names in
// deterministic order.
func (r Report) MissingPythonModules() []string {
	return uniqueMissing(r, RequirementPythonModule)
}

// MissingPythonPackages returns the pip distribution names for missing Python
// modules in deterministic order.
func (r Report) MissingPythonPackages() []string {
	seen := make(map[string]bool)
	var out []string
	for _, recipe := range r.Recipes {
		for _, req := range recipe.Missing {
			if req.Kind != RequirementPythonModule {
				continue
			}
			pkg := req.Package
			if pkg == "" {
				pkg = req.Name
			}
			if !seen[pkg] {
				seen[pkg] = true
				out = append(out, pkg)
			}
		}
	}
	sort.Strings(out)
	return out
}

func uniqueMissing(r Report, kind string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, recipe := range r.Recipes {
		for _, req := range recipe.Missing {
			if req.Kind == kind && !seen[req.Name] {
				seen[req.Name] = true
				out = append(out, req.Name)
			}
		}
	}
	sort.Strings(out)
	return out
}

// Inspect resolves dependencies for every recipe. Disabled and internal
// recipes are reported as skipped without probing; probe results are cached
// per call so each binary and Python module is checked at most once.
func Inspect(ctx context.Context, recipes []Recipe, p Prober) Report {
	if p.LookPath == nil {
		p.LookPath = exec.LookPath
	}
	if p.PythonModule == nil {
		p.PythonModule = defaultPythonModuleProbe
	}

	binaryCache := make(map[string]bool)
	pythonCache := make(map[string]bool)
	lookupBinary := func(cmd string) bool {
		cmd = strings.TrimSpace(cmd)
		if cmd == "" {
			return false
		}
		if ok, seen := binaryCache[cmd]; seen {
			return ok
		}
		_, err := p.LookPath(cmd)
		ok := err == nil
		// For an absolute/relative path such as /bin/bash, also try the
		// command as given; LookPath handles both, so no base fallback here.
		binaryCache[cmd] = ok
		return ok
	}
	probePython := func(module string) bool {
		if ok, seen := pythonCache[module]; seen {
			return ok
		}
		ok, err := p.PythonModule(ctx, module)
		if err != nil {
			ok = false
		}
		pythonCache[module] = ok
		return ok
	}

	profilesByRecipe := profilesForRecipeMap()

	report := Report{
		Total:   len(recipes),
		Recipes: make([]RecipeStatus, 0, len(recipes)),
	}
	ordered := append([]Recipe(nil), recipes...)
	sort.SliceStable(ordered, func(i, j int) bool { return ordered[i].Name < ordered[j].Name })

	for _, recipe := range ordered {
		status := RecipeStatus{
			Name:        recipe.Name,
			Source:      recipe.Source,
			Command:     recipe.Command,
			Description: recipe.Description,
			Enabled:     recipe.Enabled,
			Internal:    recipe.Internal,
		}
		if !recipe.Enabled {
			status.Skipped = true
			status.Reason = "disabled"
			report.Skipped++
			report.Recipes = append(report.Recipes, status)
			continue
		}
		if recipe.Internal || strings.HasPrefix(strings.TrimSpace(recipe.Command), "internal:") {
			status.Skipped = true
			status.Internal = true
			status.Reason = "internal recipe (no external dependency)"
			report.Skipped++
			report.Recipes = append(report.Recipes, status)
			continue
		}
		report.Enabled++

		base := filepath.Base(strings.TrimSpace(recipe.Command))
		required := []Requirement{{Kind: RequirementBinary, Name: base}}
		binaryOK := lookupBinary(recipe.Command)
		if isPythonCommand(base) {
			for _, module := range PythonImports(recipe.Args) {
				required = append(required, Requirement{
					Kind:    RequirementPythonModule,
					Name:    module,
					Package: pythonDistribution(module),
				})
			}
		}
		status.Required = required

		missing := make([]Requirement, 0)
		if !binaryOK {
			missing = append(missing, required[0])
		}
		for _, req := range required {
			if req.Kind != RequirementPythonModule {
				continue
			}
			if !binaryOK || !probePython(req.Name) {
				missing = append(missing, req)
			}
		}

		if len(missing) == 0 {
			status.Available = true
			report.Ready++
		} else {
			status.Missing = missing
			status.Remediation = remediationFor(recipe.Name, missing, profilesByRecipe[recipe.Name])
			report.Missing++
		}
		report.Recipes = append(report.Recipes, status)
	}
	return report
}

func isPythonCommand(base string) bool {
	return base == "python3" || base == "python"
}

func remediationFor(recipe string, missing []Requirement, profileIDs []string) string {
	parts := make([]string, 0, 2)
	binaries := make([]string, 0)
	packages := make([]string, 0)
	seenPkg := make(map[string]bool)
	for _, req := range missing {
		switch req.Kind {
		case RequirementBinary:
			if req.Name != "" {
				binaries = append(binaries, req.Name)
			}
		case RequirementPythonModule:
			pkg := req.Package
			if pkg == "" {
				pkg = req.Name
			}
			if pkg != "" && !seenPkg[pkg] {
				seenPkg[pkg] = true
				packages = append(packages, pkg)
			}
		}
	}
	if len(binaries) > 0 {
		parts = append(parts, "install "+strings.Join(binaries, ", ")+" on PATH")
	}
	if len(packages) > 0 {
		sort.Strings(packages)
		parts = append(parts, "python3 -m pip install "+strings.Join(packages, " "))
	}
	if len(profileIDs) > 0 {
		parts = append(parts, fmt.Sprintf("or run `kestrel toolchain setup -profile %s -apply`", profileIDs[0]))
	} else {
		parts = append(parts, fmt.Sprintf("then run `kestrel toolchain check` and `kestrel toolchain list` for curated profiles (%s)", recipe))
	}
	return strings.Join(parts, "; ")
}

// pythonDistribution maps an import name to its pip distribution name where
// they differ.
func pythonDistribution(module string) string {
	switch module {
	case "yaml":
		return "pyyaml"
	case "charset_normalizer":
		return "charset-normalizer"
	case "Crypto":
		return "pycryptodome"
	case "jwt":
		return "PyJWT"
	case "OpenSSL":
		return "pyOpenSSL"
	case "bs4":
		return "beautifulsoup4"
	case "PIL":
		return "Pillow"
	case "dateutil":
		return "python-dateutil"
	case "magic":
		return "python-magic"
	case "dns":
		return "dnspython"
	case "whois":
		return "python-whois"
	case "cv2":
		return "opencv-python"
	default:
		return module
	}
}

// defaultPythonModuleProbe runs python3 with a bounded timeout to check whether
// a top-level module is importable. Missing modules return (false, nil).
func defaultPythonModuleProbe(ctx context.Context, module string) (bool, error) {
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	const script = `import importlib.util, sys
try:
    spec = importlib.util.find_spec(sys.argv[1])
except Exception:
    sys.exit(2)
sys.exit(0 if spec is not None else 1)`
	cmd := exec.CommandContext(cctx, "python3", "-c", script, module)
	out, err := cmd.CombinedOutput()
	if err == nil {
		return true, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		switch exitErr.ExitCode() {
		case 1:
			return false, nil
		case 2:
			return false, fmt.Errorf("python module probe failed for %s: %s", module, strings.TrimSpace(string(out)))
		}
	}
	if cctx.Err() != nil {
		return false, fmt.Errorf("python module probe for %s timed out: %w", module, cctx.Err())
	}
	return false, fmt.Errorf("python module probe for %s failed: %w", module, err)
}
