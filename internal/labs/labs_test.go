package labs

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"kestrel/internal/toolguard"
)

func TestCatalogIsValidAndSorted(t *testing.T) {
	t.Parallel()
	all := Catalog()
	if len(all) == 0 {
		t.Fatal("the lab catalog must not be empty")
	}
	for i, p := range all {
		if err := p.Validate(); err != nil {
			t.Errorf("catalog entry %q is invalid: %v", p.Name, err)
		}
		if i > 0 && all[i-1].Name >= p.Name {
			t.Errorf("catalog is not sorted: %q before %q", all[i-1].Name, p.Name)
		}
	}
	if len(Names()) != len(all) {
		t.Fatalf("Names() = %v, want one per catalog entry", Names())
	}
}

func TestLookupNormalizesName(t *testing.T) {
	t.Parallel()
	p, ok := Lookup("  Juice-Shop ")
	if !ok || p.Name != "juice-shop" {
		t.Fatalf("Lookup = %+v ok=%v, want juice-shop", p, ok)
	}
	if _, ok := Lookup("nope"); ok {
		t.Fatal("an unknown lab must not resolve")
	}
}

func TestComposeDocumentBindsLoopbackOnly(t *testing.T) {
	t.Parallel()
	p, _ := Lookup("juice-shop")
	doc, err := p.ComposeDocument()
	if err != nil {
		t.Fatal(err)
	}
	// The generated port mapping must pin the host side to loopback: a
	// deliberately vulnerable app must never be published on the network.
	if !strings.Contains(string(doc), "127.0.0.1:3000:3000") {
		t.Fatalf("compose does not bind loopback:\n%s", doc)
	}
	if strings.Contains(string(doc), "0.0.0.0") {
		t.Fatalf("compose must not publish on all interfaces:\n%s", doc)
	}
	if !strings.Contains(string(doc), "bkimminich/juice-shop:latest") {
		t.Fatalf("compose is missing the image:\n%s", doc)
	}

	again, err := p.ComposeDocument()
	if err != nil {
		t.Fatal(err)
	}
	if string(doc) != string(again) {
		t.Fatal("compose rendering must be deterministic")
	}
}

func TestScopeDocumentIsRealAndFailClosed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, name := range Names() {
		p, _ := Lookup(name)
		doc, err := p.ScopeDocument()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		path := filepath.Join(t.TempDir(), "scope.yaml")
		if err := os.WriteFile(path, doc, 0o644); err != nil {
			t.Fatal(err)
		}
		policy, err := toolguard.LoadScopeFile(path)
		if err != nil {
			t.Fatalf("%s scope does not load: %v", name, err)
		}
		host := toolguard.ExtractHost(p.TargetURL())
		if ok, reason := policy.EvaluateDestination(ctx, host, nil); !ok {
			t.Errorf("%s: its own target %q is not in scope: %s", name, host, reason)
		}
		// An unrelated host must be out of scope under the fail-closed policy.
		if ok, _ := policy.EvaluateDestination(ctx, "evil.example.com", nil); ok {
			t.Errorf("%s: an unrelated host was treated as in scope", name)
		}
	}
}

func TestWaitReadySucceedsAndTimesOut(t *testing.T) {
	t.Parallel()

	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if atomic.AddInt32(&hits, 1) < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	if err := WaitReady(context.Background(), srv.URL, 5*time.Millisecond, 2*time.Second, srv.Client()); err != nil {
		t.Fatalf("WaitReady = %v, want success once the server answers", err)
	}

	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer down.Close()
	err := WaitReady(context.Background(), down.URL, 5*time.Millisecond, 40*time.Millisecond, down.Client())
	if err == nil || !strings.Contains(err.Error(), "not ready") {
		t.Fatalf("WaitReady on a failing server = %v, want a not-ready error", err)
	}
}

func TestWaitReadyHonoursCancellation(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := WaitReady(ctx, srv.URL, 5*time.Millisecond, time.Second, srv.Client()); err == nil {
		t.Fatal("a canceled wait must return an error")
	}
}

func TestComposeRunnerDrivesTheRuntime(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("the fake runtime is a shell script")
	}
	dir := t.TempDir()
	argFile := filepath.Join(dir, "args.txt")
	stdinFile := filepath.Join(dir, "stdin.txt")
	script := filepath.Join(dir, "docker")
	body := "#!/bin/sh\nprintf '%s\\n' \"$@\" > " + argFile + "\ncat > " + stdinFile + "\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}

	r := ComposeRunner{Binary: script}
	compose := []byte("services: {}\n")
	if err := r.Up(context.Background(), "kestrel-lab-test", compose); err != nil {
		t.Fatalf("Up: %v", err)
	}
	args, _ := os.ReadFile(argFile)
	for _, want := range []string{"compose", "-p", "kestrel-lab-test", "-f", "-", "up", "-d"} {
		if !strings.Contains(string(args), want) {
			t.Fatalf("runtime args %q missing %q", args, want)
		}
	}
	if got, _ := os.ReadFile(stdinFile); string(got) != string(compose) {
		t.Fatalf("compose was not passed on stdin: %q", got)
	}

	if err := r.Down(context.Background(), "kestrel-lab-test", compose); err != nil {
		t.Fatalf("Down: %v", err)
	}
	args, _ = os.ReadFile(argFile)
	if !strings.Contains(string(args), "down") || !strings.Contains(string(args), "-v") {
		t.Fatalf("down args = %q, want down -v", args)
	}
}

func TestComposeRunnerReportsFailure(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("the fake runtime is a shell script")
	}
	script := filepath.Join(t.TempDir(), "docker")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nexit 3\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := (ComposeRunner{Binary: script}).Up(context.Background(), "p", []byte("x")); err == nil {
		t.Fatal("a failing runtime must surface an error")
	}
}
