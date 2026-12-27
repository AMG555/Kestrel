package toolchain

import (
	"fmt"
	"sort"
	"strings"
)

// ProfileStep is one package-manager installation group in a curated profile.
type ProfileStep struct {
	// Manager is one of apt, dnf, apk, brew, pip, go.
	Manager  string   `json:"manager"`
	Packages []string `json:"packages"`
	// Root indicates the command needs root (unless already root or prefixed
	// with sudo). pip and go install into the user environment and do not.
	Root bool `json:"root,omitempty"`
}

// Profile is a curated, opt-in set of tool recipes with explicit license and
// installation metadata. Nothing is installed unless an operator runs the
// setup command with -apply.
type Profile struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Recipes     []string `json:"recipes"`
	// Licenses maps every recipe and install package in the profile to its
	// upstream license expression. Operators should review these before
	// installing or redistributing tools.
	Licenses map[string]string `json:"licenses"`
	Steps    []ProfileStep     `json:"steps"`
	// Manual lists tools whose upstream distribution is not covered by one of
	// the package-manager steps above; the plan prints these as manual hints.
	Manual []string `json:"manual,omitempty"`
	// Caveats states operational limits of the profile honestly.
	Caveats []string `json:"caveats,omitempty"`
}

var profiles = []Profile{
	{
		ID:          "web",
		Name:        "Web baseline",
		Description: "Core web discovery and conservative XSS/reflection scanning with the Python interactsh helper.",
		Recipes:     []string{"nmap", "nuclei", "ffuf", "katana", "dalfox", "interactsh"},
		Licenses: map[string]string{
			"nmap":                               "NPSL (GPLv2-based)",
			"nuclei":                             "MIT",
			"ffuf":                               "MIT",
			"katana":                             "MIT",
			"dalfox":                             "MIT",
			"interactsh":                         "MIT",
			"requests":                           "Apache-2.0",
			"cryptography":                       "Apache-2.0 OR BSD-3-Clause",
			"github.com/projectdiscovery/nuclei": "MIT",
			"github.com/ffuf/ffuf":               "MIT",
			"github.com/projectdiscovery/katana": "MIT",
			"github.com/hahwul/dalfox":           "MIT",
		},
		Steps: []ProfileStep{
			{Manager: "apt", Packages: []string{"nmap"}, Root: true},
			{Manager: "dnf", Packages: []string{"nmap"}, Root: true},
			{Manager: "apk", Packages: []string{"nmap"}, Root: true},
			{Manager: "brew", Packages: []string{"nmap"}},
			{Manager: "pip", Packages: []string{"requests", "cryptography"}},
			{Manager: "go", Packages: []string{
				"github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
				"github.com/ffuf/ffuf/v2@latest",
				"github.com/projectdiscovery/katana/cmd/katana@latest",
				"github.com/hahwul/dalfox/v2@latest",
			}},
		},
		Caveats: []string{
			"Go tools install to GOBIN (usually ~/go/bin); ensure that directory is on PATH.",
			"Installation reaches the network only when setup is run with -apply.",
			"Only use scanners against targets you are authorized to test.",
		},
	},
	{
		ID:          "network",
		Name:        "Network mapping",
		Description: "Host discovery, port scanning and local network inventory utilities.",
		Recipes:     []string{"nmap", "masscan", "arp-scan", "nbtscan"},
		Licenses: map[string]string{
			"nmap":     "NPSL (GPLv2-based)",
			"masscan":  "AGPL-3.0",
			"arp-scan": "GPL-3.0",
			"nbtscan":  "GPL-2.0",
		},
		Steps: []ProfileStep{
			{Manager: "apt", Packages: []string{"nmap", "masscan", "arp-scan", "nbtscan"}, Root: true},
			{Manager: "dnf", Packages: []string{"nmap", "masscan", "nbtscan"}, Root: true},
			{Manager: "apk", Packages: []string{"nmap", "arp-scan"}, Root: true},
			{Manager: "brew", Packages: []string{"nmap", "masscan", "arp-scan", "nbtscan"}},
		},
		Caveats: []string{
			"Raw packet scans may require elevated privileges.",
			"Only scan networks and hosts you are authorized to test.",
		},
	},
	{
		ID:          "http-helpers",
		Name:        "Python HTTP helpers",
		Description: "Python libraries and helper recipes used by the HTTP, OOB and search tool recipes.",
		Recipes:     []string{"interactsh", "http-framework-test", "dnslog", "arjun", "dirsearch"},
		Licenses: map[string]string{
			"interactsh":          "MIT",
			"http-framework-test": "Project-provided recipe script",
			"dnslog":              "Project-provided recipe script",
			"requests":            "Apache-2.0",
			"urllib3":             "MIT",
			"httpx":               "BSD-3-Clause",
			"httpx[http2]":        "BSD-3-Clause",
			"h2":                  "MIT",
			"chardet":             "LGPL-2.1",
			"charset-normalizer":  "MIT",
			"cryptography":        "Apache-2.0 OR BSD-3-Clause",
			"arjun":               "GPL-3.0",
			"dirsearch":           "GPL-2.0",
		},
		Steps: []ProfileStep{
			{Manager: "pip", Packages: []string{
				"requests", "urllib3", "httpx[http2]", "h2", "chardet",
				"charset-normalizer", "cryptography", "arjun", "dirsearch",
			}},
		},
		Caveats: []string{
			"Python helper recipes expect the modules in the interpreter used by the server (or its configured venv).",
			"On PEP 668 externally-managed systems, install inside a virtual environment or use the distribution packages.",
		},
	},
}

// Profiles returns a copy of the curated profiles in deterministic order.
func Profiles() []Profile {
	out := make([]Profile, 0, len(profiles))
	for _, p := range profiles {
		cp := p
		cp.Recipes = append([]string(nil), p.Recipes...)
		cp.Steps = append([]ProfileStep(nil), p.Steps...)
		for i := range cp.Steps {
			cp.Steps[i].Packages = append([]string(nil), p.Steps[i].Packages...)
		}
		cp.Manual = append([]string(nil), p.Manual...)
		cp.Caveats = append([]string(nil), p.Caveats...)
		cp.Licenses = make(map[string]string, len(p.Licenses))
		for k, v := range p.Licenses {
			cp.Licenses[k] = v
		}
		out = append(out, cp)
	}
	return out
}

// LookupProfile finds a profile by id (case-insensitive).
func LookupProfile(id string) (Profile, error) {
	want := strings.ToLower(strings.TrimSpace(id))
	if want == "" {
		return Profile{}, fmt.Errorf("profile id is required (run `kestrel toolchain list` to see profiles)")
	}
	for _, p := range profiles {
		if strings.ToLower(p.ID) != want {
			continue
		}
		cp := p
		cp.Recipes = append([]string(nil), p.Recipes...)
		cp.Steps = append([]ProfileStep(nil), p.Steps...)
		for i := range cp.Steps {
			cp.Steps[i].Packages = append([]string(nil), p.Steps[i].Packages...)
		}
		cp.Manual = append([]string(nil), p.Manual...)
		cp.Caveats = append([]string(nil), p.Caveats...)
		cp.Licenses = make(map[string]string, len(p.Licenses))
		for k, v := range p.Licenses {
			cp.Licenses[k] = v
		}
		return cp, nil
	}
	ids := make([]string, 0, len(profiles))
	for _, p := range profiles {
		ids = append(ids, p.ID)
	}
	sort.Strings(ids)
	return Profile{}, fmt.Errorf("unknown toolchain profile %q (want: %s)", id, strings.Join(ids, ", "))
}

// SuggestProfileForRecipes returns the curated profile that covers the most of
// the supplied recipe names (ties resolved by profile order). Empty when none
// match.
func SuggestProfileForRecipes(recipes []string) string {
	want := make(map[string]bool, len(recipes))
	for _, r := range recipes {
		want[strings.ToLower(strings.TrimSpace(r))] = true
	}
	bestID, bestCount := "", 0
	for _, p := range profiles {
		count := 0
		for _, r := range p.Recipes {
			if want[strings.ToLower(r)] {
				count++
			}
		}
		if count > bestCount {
			bestID, bestCount = p.ID, count
		}
	}
	return bestID
}

func profilesForRecipeMap() map[string][]string {
	out := make(map[string][]string)
	for _, p := range profiles {
		for _, recipe := range p.Recipes {
			out[recipe] = append(out[recipe], p.ID)
		}
	}
	for k := range out {
		sort.Strings(out[k])
	}
	return out
}
