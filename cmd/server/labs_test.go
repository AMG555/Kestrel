package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kestrel/internal/clierr"
	"kestrel/internal/config"
	"kestrel/internal/labs"
	"kestrel/internal/preflight"
	"kestrel/internal/toolguard"
)

// fakeRunner records the compose orchestration without a container runtime.
type fakeRunner struct {
	ups, downs  int
	lastProject string
	lastCompose []byte
	err         error
}

func (f *fakeRunner) Up(_ context.Context, project string, compose []byte) error {
	f.ups++
	f.lastProject = project
	f.lastCompose = compose
	return f.err
}

func (f *fakeRunner) Down(_ context.Context, project string, compose []byte) error {
	f.downs++
	f.lastProject = project
	f.lastCompose = compose
	return f.err
}

// stubLabsSeams replaces the command's runtime, readiness and preflight seams
// for one test and restores them afterwards. The seams are package globals, so
// these tests are not parallel.
func stubLabsSeams(t *testing.T, r labs.Runner, wait func(context.Context, string, time.Duration, time.Duration, *http.Client) error, pf func(context.Context, *config.Config, string, *toolguard.ScopeFilePolicy) *preflight.Report) {
	t.Helper()
	origRunner, origWait, origPF := labsRunner, labsWaitReady, labsPreflight
	t.Cleanup(func() { labsRunner, labsWaitReady, labsPreflight = origRunner, origWait, origPF })
	labsRunner = func() labs.Runner { return r }
	if wait != nil {
		labsWaitReady = wait
	}
	if pf != nil {
		labsPreflight = pf
	}
}

func TestLabsUpWritesFilesAndStartsTheLab(t *testing.T) {
	r := &fakeRunner{}
	stubLabsSeams(t, r, func(context.Context, string, time.Duration, time.Duration, *http.Client) error { return nil }, nil)

	dir := t.TempDir()
	var out bytes.Buffer
	if err := runLabsUp(context.Background(), &out, labsCommandOptions{Name: "juice-shop", Dir: dir}); err != nil {
		t.Fatalf("runLabsUp: %v", err)
	}
	if r.ups != 1 {
		t.Fatalf("runner.Up called %d times, want 1", r.ups)
	}
	if r.lastProject != "kestrel-lab-juice-shop" {
		t.Fatalf("project = %q, want kestrel-lab-juice-shop", r.lastProject)
	}
	// The compose handed to the runtime must be the file on disk.
	onDisk, err := os.ReadFile(filepath.Join(dir, "juice-shop", "docker-compose.yaml"))
	if err != nil {
		t.Fatalf("compose file was not written: %v", err)
	}
	if string(onDisk) != string(r.lastCompose) {
		t.Fatal("the runtime was not given the written compose document")
	}
	if _, err := os.Stat(filepath.Join(dir, "juice-shop", "scope.yaml")); err != nil {
		t.Fatalf("scope file was not written: %v", err)
	}
	if !strings.Contains(out.String(), "http://127.0.0.1:3000") {
		t.Fatalf("output did not name the target:\n%s", out.String())
	}
}

func TestLabsUpReportsRuntimeFailure(t *testing.T) {
	r := &fakeRunner{err: errors.New("docker exploded")}
	stubLabsSeams(t, r, nil, nil)
	err := runLabsUp(context.Background(), &bytes.Buffer{}, labsCommandOptions{Name: "juice-shop", Dir: t.TempDir()})
	if err == nil || clierr.CodeOf(err) != clierr.CodeRuntime {
		t.Fatalf("runLabsUp with a failing runtime = %v, want a runtime error", err)
	}
}

func TestLabsScanRunsPreflightAgainstTheLabScope(t *testing.T) {
	var gotTarget string
	var gotScope *toolguard.ScopeFilePolicy
	stubLabsSeams(t, &fakeRunner{},
		func(context.Context, string, time.Duration, time.Duration, *http.Client) error { return nil },
		func(_ context.Context, _ *config.Config, target string, scope *toolguard.ScopeFilePolicy) *preflight.Report {
			gotTarget = target
			gotScope = scope
			return &preflight.Report{OK: true, Checks: []preflight.Check{{Name: "Targets", Category: "target", Status: preflight.StatusOK}}}
		})

	dir := t.TempDir()
	var out bytes.Buffer
	if err := runLabsScan(context.Background(), &out, labsCommandOptions{Name: "juice-shop", Dir: dir}, nil); err != nil {
		t.Fatalf("runLabsScan: %v", err)
	}
	if gotTarget != "http://127.0.0.1:3000" {
		t.Fatalf("preflight target = %q, want the lab target", gotTarget)
	}
	if gotScope == nil {
		t.Fatal("preflight was not given the lab's enforced scope")
	}
	// The scope must be a real, loadable document, not a placeholder.
	if _, err := toolguard.LoadScopeFile(filepath.Join(dir, "juice-shop", "scope.yaml")); err != nil {
		t.Fatalf("lab scope did not load: %v", err)
	}
	if !strings.Contains(out.String(), "scope.yaml") {
		t.Fatalf("output did not name the scope file:\n%s", out.String())
	}
}

func TestLabsScanRefusesAStoppedLab(t *testing.T) {
	stubLabsSeams(t, &fakeRunner{},
		func(context.Context, string, time.Duration, time.Duration, *http.Client) error {
			return errors.New("connection refused")
		}, nil)
	err := runLabsScan(context.Background(), &bytes.Buffer{}, labsCommandOptions{Name: "juice-shop", Dir: t.TempDir()}, nil)
	if err == nil || clierr.CodeOf(err) != clierr.CodePreflightFailed {
		t.Fatalf("scan of a stopped lab = %v, want a preflight failure", err)
	}
	if !strings.Contains(err.Error(), "kestrel labs up juice-shop") {
		t.Fatalf("error should tell the operator how to start the lab: %v", err)
	}
}

func TestLabsScanFailsClosedOnABlockingPreflight(t *testing.T) {
	stubLabsSeams(t, &fakeRunner{},
		func(context.Context, string, time.Duration, time.Duration, *http.Client) error { return nil },
		func(context.Context, *config.Config, string, *toolguard.ScopeFilePolicy) *preflight.Report {
			return &preflight.Report{Checks: []preflight.Check{{Name: "Targets", Category: "target", Status: preflight.StatusFail, Details: "unreachable"}}}
		})
	err := runLabsScan(context.Background(), &bytes.Buffer{}, labsCommandOptions{Name: "juice-shop", Dir: t.TempDir()}, nil)
	if err == nil || clierr.CodeOf(err) != clierr.CodePreflightFailed {
		t.Fatalf("scan with a blocking preflight = %v, want a preflight failure", err)
	}
}

func TestLabsDownTearsDownTheLab(t *testing.T) {
	r := &fakeRunner{}
	stubLabsSeams(t, r, nil, nil)
	var out bytes.Buffer
	if err := runLabsDown(context.Background(), &out, labsCommandOptions{Name: "dvwa", Dir: t.TempDir()}); err != nil {
		t.Fatalf("runLabsDown: %v", err)
	}
	if r.downs != 1 || r.lastProject != "kestrel-lab-dvwa" {
		t.Fatalf("runner.Down = %d calls project %q, want one for kestrel-lab-dvwa", r.downs, r.lastProject)
	}
}

func TestLabsListAndLookup(t *testing.T) {
	var list bytes.Buffer
	if err := runLabsList(&list, labsCommandOptions{JSON: true}); err != nil {
		t.Fatalf("runLabsList: %v", err)
	}
	var profiles []labs.Profile
	if err := json.Unmarshal(list.Bytes(), &profiles); err != nil {
		t.Fatalf("list JSON: %v", err)
	}
	if len(profiles) == 0 {
		t.Fatal("the listed catalog must not be empty")
	}

	var one bytes.Buffer
	if err := runLabsList(&one, labsCommandOptions{Name: "WebGoat", JSON: true}); err != nil {
		t.Fatalf("runLabsList one: %v", err)
	}
	var p labs.Profile
	if err := json.Unmarshal(one.Bytes(), &p); err != nil {
		t.Fatalf("detail JSON: %v", err)
	}
	if p.Name != "webgoat" {
		t.Fatalf("lookup returned %q, want webgoat", p.Name)
	}
}

func TestLabsCommandRejectsUnknownActionAndLab(t *testing.T) {
	if err := runLabsCommand(&bytes.Buffer{}, labsCommandOptions{Action: "frobnicate"}, nil); err == nil || clierr.CodeOf(err) != clierr.CodeUsage {
		t.Fatalf("unknown action = %v, want a usage error", err)
	}
	if err := runLabsCommand(&bytes.Buffer{}, labsCommandOptions{Action: "up", Name: "nope"}, nil); err == nil || clierr.CodeOf(err) != clierr.CodeUsage {
		t.Fatalf("unknown lab = %v, want a usage error", err)
	}
	if err := runLabsCommand(&bytes.Buffer{}, labsCommandOptions{Action: "up"}, nil); err == nil || clierr.CodeOf(err) != clierr.CodeUsage {
		t.Fatalf("missing lab name = %v, want a usage error", err)
	}
}
