package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kestrel/internal/clierr"
	"kestrel/internal/toolchain"
)

func writeToolRecipes(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestToolchainCommandListAndPlan(t *testing.T) {
	var out bytes.Buffer
	if err := runToolchainCommand(&out, toolchainCommandOptions{Action: "list", JSON: true}); err != nil {
		t.Fatal(err)
	}
	var payload struct {
		Profiles []toolchain.Profile `json:"profiles"`
	}
	if err := json.Unmarshal(out.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if len(payload.Profiles) == 0 {
		t.Fatal("no curated profiles listed")
	}
	for _, p := range payload.Profiles {
		if len(p.Recipes) == 0 || len(p.Licenses) == 0 || len(p.Steps) == 0 {
			t.Fatalf("profile missing metadata: %+v", p)
		}
	}

	out.Reset()
	host := toolchain.Host{Managers: map[string]bool{toolchain.ManagerAPT: true, toolchain.ManagerGo: true}, Root: false, Sudo: true}
	if err := runToolchainCommand(&out, toolchainCommandOptions{Action: "plan", Profile: "web", Host: &host, JSON: true}); err != nil {
		t.Fatal(err)
	}
	var plan toolchain.Plan
	if err := json.Unmarshal(out.Bytes(), &plan); err != nil {
		t.Fatal(err)
	}
	if plan.Profile != "web" {
		t.Fatalf("plan profile = %q, want web", plan.Profile)
	}
	foundSudoApt := false
	foundGo := false
	for _, step := range plan.Steps {
		if step.Manager == toolchain.ManagerAPT && step.Available {
			foundSudoApt = strings.HasPrefix(step.Display(), "sudo apt-get install")
		}
		if step.Manager == toolchain.ManagerGo && step.Available {
			foundGo = true
		}
	}
	if !foundSudoApt || !foundGo {
		t.Fatalf("plan missing expected commands: %+v", plan.Steps)
	}
}

func TestToolchainCommandCheckReportsActionableMissing(t *testing.T) {
	dir := writeToolRecipes(t, map[string]string{
		"nmap.yaml":     "name: nmap\ncommand: nmap\nenabled: true\n",
		"off.yaml":      "name: off\ncommand: off\ndisabled_placeholder: x\nenabled: false\n",
		"python.yaml":   "name: helper\ncommand: python3\nargs: [\"-c\", \"import os, requests\\n\"]\nenabled: true\n",
		"internal.yaml": "name: query\ncommand: internal:query_execution_result\nenabled: true\n",
		"stdlib.yaml":   "name: wrapper\ncommand: python3\nargs: [\"-c\", \"import json, subprocess\\n\"]\nenabled: true\n",
	})
	opts := toolchainCommandOptions{
		Action:   "check",
		ToolsDir: dir,
		JSON:     true,
		LookPath: func(cmd string) (string, error) {
			if cmd == "python3" {
				return "/usr/bin/python3", nil
			}
			return "", errors.New("not found: " + cmd)
		},
		PythonModule: func(_ context.Context, module string) (bool, error) {
			return false, nil
		},
	}
	var out bytes.Buffer
	if err := runToolchainCommand(&out, opts); err != nil {
		t.Fatal(err)
	}
	var report toolchain.Report
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.Total != 5 || report.Skipped != 2 || report.Enabled != 3 {
		t.Fatalf("unexpected report counts: %+v", report)
	}
	byName := map[string]toolchain.RecipeStatus{}
	for _, r := range report.Recipes {
		byName[r.Name] = r
	}
	if byName["nmap"].Available || !strings.Contains(byName["nmap"].Remediation, "nmap") {
		t.Fatalf("missing binary not actionable: %+v", byName["nmap"])
	}
	if byName["helper"].Available || !strings.Contains(byName["helper"].Remediation, "requests") {
		t.Fatalf("missing python module not actionable: %+v", byName["helper"])
	}
	if !byName["wrapper"].Available {
		t.Fatalf("stdlib-only helper should be ready: %+v", byName["wrapper"])
	}
	if !byName["query"].Skipped || !byName["query"].Internal {
		t.Fatalf("internal recipe should be skipped: %+v", byName["query"])
	}

	// Human output names the missing dependency and fix command.
	out.Reset()
	opts.JSON = false
	if err := runToolchainCommand(&out, opts); err != nil {
		t.Fatal(err)
	}
	human := out.String()
	if !strings.Contains(human, "nmap") || !strings.Contains(human, "requests (python)") || !strings.Contains(human, "fix:") {
		t.Fatalf("human check output is not actionable:\n%s", human)
	}
}

func TestToolchainCommandCheckUnknownRecipeAndDirectoryFail(t *testing.T) {
	dir := writeToolRecipes(t, map[string]string{"nmap.yaml": "name: nmap\ncommand: nmap\nenabled: true\n"})
	err := runToolchainCommand(&bytes.Buffer{}, toolchainCommandOptions{
		Action:   "check",
		ToolsDir: dir,
		Args:     []string{"does-not-exist"},
		LookPath: func(string) (string, error) { return "", errors.New("missing") },
	})
	if err == nil || clierr.CodeOf(err) != clierr.CodeUsage {
		t.Fatalf("unknown recipe error = %v, want usage error", err)
	}
	err = runToolchainCommand(&bytes.Buffer{}, toolchainCommandOptions{
		Action:   "check",
		ToolsDir: filepath.Join(dir, "missing"),
	})
	if err == nil || clierr.CodeOf(err) != clierr.CodeConfig {
		t.Fatalf("missing tools dir error = %v, want config error", err)
	}
}

func TestToolchainCommandSetupIsOptInAndBounded(t *testing.T) {
	host := toolchain.Host{Managers: map[string]bool{toolchain.ManagerPip: true}, Root: true}
	ran := 0
	runner := func(_ context.Context, name string, args ...string) (string, string, error) {
		ran++
		return "installed", "", nil
	}
	var out bytes.Buffer
	err := runToolchainCommand(&out, toolchainCommandOptions{
		Action:  "setup",
		Profile: "http-helpers",
		Host:    &host,
		Runner:  runner,
	})
	if err == nil || clierr.CodeOf(err) != clierr.CodeUsage {
		t.Fatalf("setup without -apply = %v, want usage error", err)
	}
	if ran != 0 {
		t.Fatalf("setup executed %d commands without -apply", ran)
	}
	if !strings.Contains(out.String(), "http-helpers") || !strings.Contains(out.String(), "python3 -m pip install") {
		t.Fatalf("setup without -apply should print the plan:\n%s", out.String())
	}

	out.Reset()
	err = runToolchainCommand(&out, toolchainCommandOptions{
		Action:  "setup",
		Profile: "http-helpers",
		Host:    &host,
		Apply:   true,
		Runner:  runner,
		Timeout: time.Second,
		JSON:    true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if ran != 1 {
		t.Fatalf("ran %d commands on apply, want 1 pip step", ran)
	}
	var payload struct {
		Profile string                 `json:"profile"`
		Results []toolchain.StepResult `json:"results"`
	}
	if err := json.Unmarshal(out.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Profile != "http-helpers" || len(payload.Results) != 1 || !payload.Results[0].OK {
		t.Fatalf("unexpected setup results: %+v", payload)
	}

	// A failing step stops execution and returns an error.
	calls := 0
	err = runToolchainCommand(&bytes.Buffer{}, toolchainCommandOptions{
		Action:  "setup",
		Profile: "web",
		Host:    &host,
		Apply:   true,
		Runner: func(context.Context, string, ...string) (string, string, error) {
			calls++
			return "", "boom", errors.New("exit status 1")
		},
	})
	if err == nil {
		t.Fatal("failing setup step returned nil error")
	}
	if calls != 1 {
		t.Fatalf("failing setup continued after first failure: %d calls", calls)
	}
}

func TestToolchainCommandListShowProfile(t *testing.T) {
	var out bytes.Buffer
	if err := runToolchainCommand(&out, toolchainCommandOptions{Action: "list", Args: []string{"web"}}); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	if !strings.Contains(text, "Profile web") || !strings.Contains(text, "MIT") || !strings.Contains(text, "licenses:") {
		t.Fatalf("profile detail missing metadata:\n%s", text)
	}
}

func TestToolchainCommandCheckProfileReportsAbsentRecipes(t *testing.T) {
	dir := writeToolRecipes(t, map[string]string{
		"nmap.yaml": "name: nmap\ncommand: kestrel-test-missing-nmap\nenabled: true\n",
	})
	var out bytes.Buffer
	err := runToolchainCommand(&out, toolchainCommandOptions{
		Action:   "check",
		ToolsDir: dir,
		Profile:  "web",
		JSON:     true,
		LookPath: func(string) (string, error) { return "", errors.New("missing") },
	})
	if err != nil {
		t.Fatal(err)
	}
	var report toolchain.Report
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	profile, err := toolchain.LookupProfile("web")
	if err != nil {
		t.Fatal(err)
	}
	if report.Total != len(profile.Recipes) || report.Enabled != len(profile.Recipes) || report.Missing != len(profile.Recipes) {
		t.Fatalf("profile report counts = %+v, want %d recipes all missing", report, len(profile.Recipes))
	}
	foundAbsent := false
	for _, r := range report.Recipes {
		if r.Name == "nuclei" && !r.Available && strings.Contains(r.Reason, "not found in tools directory") {
			foundAbsent = true
		}
	}
	if !foundAbsent {
		t.Fatalf("absent profile recipe was not reported: %+v", report.Recipes)
	}
}
