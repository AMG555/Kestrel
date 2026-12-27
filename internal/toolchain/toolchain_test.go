package toolchain

import (
	"context"
	"strings"
	"testing"
)

func TestExtractImportsFiltersStdlibAndSubprocessWrappers(t *testing.T) {
	source := `
import sys
import os, requests as req
from cryptography.hazmat.primitives import hashes
from typing import Dict, List
from . import local
import urllib3
`
	got := extractImports(source)
	want := []string{"cryptography", "requests", "urllib3"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("imports = %v, want %v", got, want)
	}

	// A recipe that only shells out via subprocess imports stdlib only.
	wrapper := "import json\nimport shlex\nimport subprocess\nfrom typing import Any\n"
	if got := extractImports(wrapper); len(got) != 0 {
		t.Fatalf("stdlib-only wrapper produced third-party requirements: %v", got)
	}
}

func TestInspectSkipsDisabledInternalAndChecksPythonModules(t *testing.T) {
	recipes := []Recipe{
		{Name: "internal", Command: "internal:query", Enabled: true, Internal: true},
		{Name: "off", Command: "off", Enabled: false},
		{Name: "nmap", Command: "nmap", Enabled: true},
		{Name: "interactsh", Command: "python3", Enabled: true, Args: []string{"-c", "import requests\nfrom cryptography.hazmat import x\n"}},
		{Name: "wrapper", Command: "python3", Enabled: true, Args: []string{"-c", "import subprocess\n"}},
	}
	probed := []string{}
	report := Inspect(context.Background(), recipes, Prober{
		LookPath: func(cmd string) (string, error) {
			switch cmd {
			case "python3", "wrapper":
				return "/usr/bin/" + cmd, nil
			default:
				return "", &notFoundError{cmd: cmd}
			}
		},
		PythonModule: func(_ context.Context, module string) (bool, error) {
			probed = append(probed, module)
			return module == "requests", nil
		},
	})
	if report.Total != 5 || report.Skipped != 2 || report.Enabled != 3 {
		t.Fatalf("unexpected report counts: %+v", report)
	}
	if strings.Join(probed, ",") != "cryptography,requests" {
		t.Fatalf("python modules probed = %v, want cryptography,requests", probed)
	}
	statuses := map[string]RecipeStatus{}
	for _, r := range report.Recipes {
		statuses[r.Name] = r
	}
	if !statuses["wrapper"].Available {
		t.Fatalf("stdlib-only python wrapper should be available: %+v", statuses["wrapper"])
	}
	if statuses["nmap"].Available {
		t.Fatalf("missing nmap should not be available")
	}
	if statuses["nmap"].Remediation == "" || !strings.Contains(statuses["nmap"].Remediation, "nmap") {
		t.Fatalf("nmap remediation is not actionable: %q", statuses["nmap"].Remediation)
	}
	if statuses["interactsh"].Available {
		t.Fatalf("interactsh should be missing cryptography")
	}
	if !strings.Contains(statuses["interactsh"].Remediation, "pip install cryptography") {
		t.Fatalf("interactsh remediation does not name pip package: %q", statuses["interactsh"].Remediation)
	}
	if got := report.MissingPythonPackages(); len(got) != 1 || got[0] != "cryptography" {
		t.Fatalf("missing python packages = %v, want [cryptography]", got)
	}
}

func TestLoadDirParsesShippedRecipes(t *testing.T) {
	recipes, err := LoadDir("../../tools")
	if err != nil {
		t.Fatal(err)
	}
	if len(recipes) < 50 {
		t.Fatalf("loaded %d recipes, expected the shipped set", len(recipes))
	}
	var internal, disabled int
	for _, r := range recipes {
		if r.Internal {
			internal++
		}
		if !r.Enabled {
			disabled++
		}
	}
	if internal != 1 {
		t.Fatalf("internal recipes = %d, want 1 (query-execution-result)", internal)
	}
	if disabled == 0 {
		t.Fatal("expected some disabled recipes in the shipped set")
	}
	report := Inspect(context.Background(), recipes, Prober{
		LookPath:     func(string) (string, error) { return "", &notFoundError{cmd: "missing"} },
		PythonModule: func(context.Context, string) (bool, error) { return false, nil },
	})
	if report.Enabled == 0 || report.Ready != 0 || report.Missing != report.Enabled {
		t.Fatalf("unexpected all-missing report counts: %+v", report)
	}
	// Internal recipe must not be treated as an external dependency.
	for _, r := range report.Recipes {
		if r.Name == "query-execution-result" && (!r.Skipped || !r.Internal) {
			t.Fatalf("internal recipe was not skipped: %+v", r)
		}
	}
}

func TestProfilesReferenceShippedRecipesAndHaveLicenses(t *testing.T) {
	recipes, err := LoadDir("../../tools")
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]bool{}
	for _, r := range recipes {
		byName[r.Name] = true
	}
	for _, p := range Profiles() {
		if p.ID == "" || p.Name == "" || len(p.Recipes) == 0 || len(p.Steps) == 0 {
			t.Fatalf("incomplete profile: %+v", p)
		}
		for _, name := range p.Recipes {
			if !byName[name] {
				t.Errorf("profile %s references unknown recipe %q", p.ID, name)
			}
			if strings.TrimSpace(p.Licenses[name]) == "" {
				t.Errorf("profile %s has no license metadata for recipe %q", p.ID, name)
			}
		}
		for _, step := range p.Steps {
			for _, pkg := range step.Packages {
				if step.Manager == ManagerGo {
					continue // go module paths map to the tool's package license
				}
				if strings.TrimSpace(p.Licenses[pkg]) == "" {
					t.Errorf("profile %s has no license metadata for package %q", p.ID, pkg)
				}
			}
		}
	}
}

func TestBuildPlanAndApplyAreBoundedAndOptIn(t *testing.T) {
	profile, err := LookupProfile("web")
	if err != nil {
		t.Fatal(err)
	}
	host := Host{Managers: map[string]bool{ManagerAPT: true, ManagerPip: true, ManagerGo: true}, Root: false, Sudo: true}
	plan := BuildPlan(profile, host)
	if len(plan.Steps) == 0 {
		t.Fatal("empty plan")
	}
	available := 0
	for _, step := range plan.Steps {
		switch step.Manager {
		case ManagerAPT, ManagerPip, ManagerGo:
			if !step.Available {
				t.Fatalf("step unexpectedly unavailable: %+v", step)
			}
			available++
		default:
			if step.Available || step.Reason == "" {
				t.Fatalf("unavailable manager should be reported with a reason: %+v", step)
			}
		}
		if step.Manager == ManagerAPT {
			if step.Command[0] != "sudo" || step.Command[1] != "apt-get" {
				t.Fatalf("apt command not wrapped with sudo: %v", step.Command)
			}
		}
	}
	if available == 0 {
		t.Fatal("no available steps in web plan")
	}

	hostNoSudo := Host{Managers: map[string]bool{ManagerAPT: true, ManagerPip: true}, Root: false}
	noSudoPlan := BuildPlan(profile, hostNoSudo)
	for _, step := range noSudoPlan.Steps {
		if step.Manager == ManagerAPT && step.Available {
			t.Fatalf("root apt step should be unavailable without sudo/root: %+v", step)
		}
	}

	var ran [][]string
	results := Apply(context.Background(), plan, func(_ context.Context, name string, args ...string) (string, string, error) {
		ran = append(ran, append([]string{name}, args...))
		return "ok", "", nil
	}, 5)
	if len(ran) != available {
		t.Fatalf("ran %d commands, want %d", len(ran), available)
	}
	for _, res := range results {
		if res.Skipped {
			continue
		}
		if !res.OK || !res.Executed {
			t.Fatalf("step did not succeed: %+v", res)
		}
	}
}

type notFoundError struct{ cmd string }

func (e *notFoundError) Error() string { return e.cmd + ": executable file not found in $PATH" }
