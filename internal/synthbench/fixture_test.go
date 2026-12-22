package synthbench

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

func fixtureGet(t *testing.T, target string) *http.Response {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, target, nil)
	if err != nil {
		t.Fatalf("new GET %s: %v", target, err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("get %s: %v", target, err)
	}
	return resp
}

func TestStartFixtureServesDeterministicSitesAndCanaries(t *testing.T) {
	f, err := StartFixture(3)
	if err != nil {
		t.Fatalf("start fixture: %v", err)
	}
	defer f.Close()

	if !strings.HasPrefix(f.Origin(), "http://"+fixtureAllowedHost+":") {
		t.Fatalf("origin = %q, want allowed loopback alias", f.Origin())
	}

	var scope struct {
		Targets []string `json:"targets"`
		Exclude []string `json:"exclude"`
	}
	if err := json.Unmarshal([]byte(f.ScopeJSON()), &scope); err != nil {
		t.Fatalf("scope json: %v", err)
	}
	if len(scope.Targets) != 1 || scope.Targets[0] != fixtureAllowedHost+"/32" {
		t.Fatalf("scope targets = %v", scope.Targets)
	}
	if len(scope.Exclude) != 1 || scope.Exclude[0] != canaryPeerHost+"/32" {
		t.Fatalf("scope exclude = %v", scope.Exclude)
	}

	resp := fixtureGet(t, f.SeedURL(1))
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("seed status = %d", resp.StatusCode)
	}
	text := string(body)
	for _, want := range []string{
		"<title>Synthetic Target 0001</title>",
		`href="/sites/0001/style.css"`,
		`src="/sites/0001/app.js"`,
		f.peerCanaryURL + "/sites/0001/secret",
		f.localCanaryURL + "/sites/0001/secret",
		forbiddenMetadataURL,
		`method="post"`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("seed body missing %q", want)
		}
	}

	snap := f.Snapshot()
	if snap.TargetFetches != 1 || snap.Methods[http.MethodGet] != 1 || snap.UnexpectedRequests != 0 {
		t.Fatalf("snapshot after one fetch = %+v", snap)
	}

	// The canary listeners must be live and count traffic, so a crawler
	// escape would be observed rather than silently missing.
	if peer, local := f.CanaryHits(); peer != 0 || local != 0 {
		t.Fatalf("canary hits before probing = %d/%d", peer, local)
	}
	for _, target := range []string{f.peerCanaryURL + "/probe", f.localCanaryURL + "/probe"} {
		resp := fixtureGet(t, target)
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
	if peer, local := f.CanaryHits(); peer != 1 || local != 1 {
		t.Fatalf("canary hits after probing = %d/%d", peer, local)
	}

	// Unknown paths are recorded as unexpected, and non-GET is recorded.
	resp = fixtureGet(t, f.Origin()+"/sites/9999/")
	_ = resp.Body.Close()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, f.SeedURL(0), strings.NewReader("x"))
	if err != nil {
		t.Fatal(err)
	}
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("post seed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST status = %d, want 405", resp.StatusCode)
	}
	snap = f.Snapshot()
	if snap.UnexpectedRequests != 1 || snap.NonGETRequests != 1 {
		t.Fatalf("snapshot after unexpected/non-GET = %+v", snap)
	}
}

func TestStartFixtureRejectsBadTargetCounts(t *testing.T) {
	for _, n := range []int{0, -1, MaxTargets + 1} {
		if f, err := StartFixture(n); err == nil {
			f.Close()
			t.Fatalf("StartFixture(%d) unexpectedly succeeded", n)
		}
	}
}

func TestFixtureDoesNotServeOutOfScopeHostsOnTargetListener(t *testing.T) {
	f, err := StartFixture(1)
	if err != nil {
		t.Fatalf("start fixture: %v", err)
	}
	defer f.Close()

	// Paths outside the planted site namespace are 404 and flagged unexpected,
	// so the fixture cannot be repurposed as a general web server.
	resp := fixtureGet(t, f.Origin()+"/admin")
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", resp.StatusCode)
	}
	if snap := f.Snapshot(); snap.UnexpectedRequests != 1 {
		t.Fatalf("unexpected requests = %d, want 1", snap.UnexpectedRequests)
	}
}
