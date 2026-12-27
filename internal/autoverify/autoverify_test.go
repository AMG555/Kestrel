package autoverify

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kestrel/internal/testingwindow"
	"kestrel/internal/verify"
)

type funcProber struct {
	fn func(ctx context.Context, req verify.ProbeRequest) (verify.ProbeResponse, error)
}

func (f funcProber) Do(ctx context.Context, req verify.ProbeRequest) (verify.ProbeResponse, error) {
	return f.fn(ctx, req)
}

type fixedSink struct{ hit bool }

func (s fixedSink) Poll(context.Context, string) (bool, error) { return s.hit, nil }

func TestRunSQLiVerifiedWithInjectedProber(t *testing.T) {
	calls := 0
	prober := funcProber{fn: func(_ context.Context, req verify.ProbeRequest) (verify.ProbeResponse, error) {
		calls++
		if strings.Contains(req.URL, "%27") || strings.Contains(req.URL, "'") {
			return verify.ProbeResponse{StatusCode: 500, Body: "You have an error in your SQL syntax near '''"}, nil
		}
		return verify.ProbeResponse{StatusCode: 200, Body: "ok"}, nil
	}}
	out := Run(context.Background(), verify.Finding{
		ID: "v-sqli", Target: "http://127.0.0.1:8080/search?q=1", Title: "SQL Injection", CWE: "CWE-89",
	}, Options{Prober: prober, AllowPrivate: true, Timeout: 2 * time.Second})
	if out.Status != StatusVerified || out.Verdict != "verified" || out.Method != "differential" || !out.Attempted() {
		t.Fatalf("unexpected outcome: %+v", out)
	}
	if out.Family != "sqli" || out.Recipe.Family != verify.FamilySQLi {
		t.Fatalf("family = %q recipe = %q", out.Family, out.Recipe.Family)
	}
	if calls < 2 {
		t.Fatalf("expected benign + exploit probes, saw %d", calls)
	}
}

func TestRunSkipsOutsideTestingWindow(t *testing.T) {
	called := false
	prober := funcProber{fn: func(context.Context, verify.ProbeRequest) (verify.ProbeResponse, error) {
		called = true
		return verify.ProbeResponse{StatusCode: 200, Body: "ok"}, nil
	}}
	now := time.Date(2026, 1, 1, 8, 0, 0, 0, time.UTC)
	guard, err := testingwindow.New(testingwindow.Config{
		Enabled:           true,
		AuthorizedWindows: []testingwindow.Window{{Start: "2026-01-01T09:00:00Z", End: "2026-01-01T17:00:00Z"}},
		BlackoutWindows:   []testingwindow.Window{},
	}, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	out := Run(context.Background(), verify.Finding{
		ID: "v-sqli", Target: "http://127.0.0.1:8080/search?q=1", Title: "SQL Injection", CWE: "CWE-89",
	}, Options{Prober: prober, AllowPrivate: true, TestingWindow: guard})
	if out.Status != StatusSkipped || out.Attempted() || called {
		t.Fatalf("closed testing window should skip without probing: %+v called=%v", out, called)
	}
	if !strings.Contains(out.Reason, "testing window") || !strings.Contains(out.Reason, "2026-01-01T09:00:00Z") {
		t.Fatalf("skip reason should name the window and next open: %q", out.Reason)
	}
}

func TestRunRefusesPrivateTargetByDefaultAndMetadataAlways(t *testing.T) {
	called := false
	prober := funcProber{fn: func(context.Context, verify.ProbeRequest) (verify.ProbeResponse, error) {
		called = true
		return verify.ProbeResponse{StatusCode: 200, Body: "ok"}, nil
	}}
	target := "http://127.0.0.1:8080/search?q=1"
	out := Run(context.Background(), verify.Finding{
		ID: "v-sqli", Target: target, Title: "SQL Injection", CWE: "CWE-89",
	}, Options{Prober: prober})
	if out.Status != StatusRefused || out.Attempted() || called {
		t.Fatalf("private target should be refused without probing: %+v called=%v", out, called)
	}
	if !strings.Contains(out.Reason, "loopback/private") {
		t.Fatalf("refusal reason not explicit: %q", out.Reason)
	}

	out = Run(context.Background(), verify.Finding{
		ID: "v-sqli", Target: "http://169.254.169.254/latest/meta-data?q=1", Title: "SQL Injection", CWE: "CWE-89",
	}, Options{Prober: prober, AllowPrivate: true})
	if out.Status != StatusRefused || out.Attempted() || called {
		t.Fatalf("metadata target should be refused even with allow_private: %+v called=%v", out, called)
	}
	if !strings.Contains(out.Reason, "metadata") {
		t.Fatalf("metadata refusal reason not explicit: %q", out.Reason)
	}
}

func TestRunSkipsUnsafeOrUnsupportedClasses(t *testing.T) {
	called := false
	prober := funcProber{fn: func(context.Context, verify.ProbeRequest) (verify.ProbeResponse, error) {
		called = true
		return verify.ProbeResponse{StatusCode: 200, Body: "ok"}, nil
	}}
	cases := []struct {
		name   string
		f      verify.Finding
		reason string
	}{
		{
			name:   "reflection only",
			f:      verify.Finding{ID: "v-ref", Target: "http://127.0.0.1:8080/?q=1", Title: "Reflected parameter"},
			reason: "reflection",
		},
		{
			name:   "xxe without body recipe",
			f:      verify.Finding{ID: "v-xxe", Target: "http://127.0.0.1:8080/xml?input=1", Title: "XXE", CWE: "CWE-611"},
			reason: "XXE",
		},
		{
			name:   "ssrf without oob",
			f:      verify.Finding{ID: "v-ssrf", Target: "http://127.0.0.1:8080/fetch?url=1", Title: "SSRF", CWE: "CWE-918"},
			reason: "out-of-band",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := Run(context.Background(), tc.f, Options{Prober: prober, AllowPrivate: true})
			if out.Status != StatusSkipped || out.Attempted() || called {
				t.Fatalf("expected skip without probing: %+v called=%v", out, called)
			}
			if !strings.Contains(strings.ToLower(out.Reason), strings.ToLower(tc.reason)) {
				t.Fatalf("skip reason = %q, want mention of %q", out.Reason, tc.reason)
			}
		})
	}
}

func TestRunXSSRequiresHTMLContentType(t *testing.T) {
	makeProber := func(contentType string) verify.Prober {
		return funcProber{fn: func(_ context.Context, req verify.ProbeRequest) (verify.ProbeResponse, error) {
			u, err := url.Parse(req.URL)
			if err == nil {
				if q := u.Query().Get("q"); strings.Contains(q, "kestrel-probe") {
					return verify.ProbeResponse{StatusCode: 200, Body: q, ContentType: contentType}, nil
				}
			}
			return verify.ProbeResponse{StatusCode: 200, Body: "clean", ContentType: contentType}, nil
		}}
	}
	finding := verify.Finding{ID: "v-xss", Target: "http://127.0.0.1:8080/search?q=hello", Title: "XSS", CWE: "CWE-79"}

	out := Run(context.Background(), finding, Options{Prober: makeProber("application/json"), AllowPrivate: true})
	if out.Status != StatusInconclusive || out.Attempted() == false {
		t.Fatalf("JSON reflection should stay inconclusive: %+v", out)
	}
	if !strings.Contains(out.Evidence, "Content-Type") {
		t.Fatalf("evidence should explain content-type guard: %q", out.Evidence)
	}

	out = Run(context.Background(), finding, Options{Prober: makeProber("text/html; charset=utf-8"), AllowPrivate: true})
	if out.Status != StatusVerified {
		t.Fatalf("HTML reflection should verify the bounded recipe: %+v", out)
	}
	if !strings.Contains(out.Evidence, "not script execution") {
		t.Fatalf("XSS evidence overstated proof: %q", out.Evidence)
	}
}

func TestRunSSRFWithOOBListener(t *testing.T) {
	prober := funcProber{fn: func(context.Context, verify.ProbeRequest) (verify.ProbeResponse, error) {
		return verify.ProbeResponse{StatusCode: 200, Body: "ok"}, nil
	}}
	out := Run(context.Background(), verify.Finding{
		ID: "v-ssrf", Target: "http://127.0.0.1:8080/fetch?url=1", Title: "SSRF", CWE: "CWE-918",
	}, Options{
		Prober: prober, AllowPrivate: true, Sink: fixedSink{hit: true},
		OOBDomain: "abc123.oast.pro", Timeout: 2 * time.Second,
	})
	if out.Status != StatusVerified || out.Method != "oob" {
		t.Fatalf("expected OOB verification: %+v", out)
	}
}

func TestRunScopeFileFailsClosed(t *testing.T) {
	prober := funcProber{fn: func(context.Context, verify.ProbeRequest) (verify.ProbeResponse, error) {
		return verify.ProbeResponse{StatusCode: 200, Body: "ok"}, nil
	}}
	finding := verify.Finding{ID: "v-sqli", Target: "http://127.0.0.1:8080/search?q=1", Title: "SQL Injection", CWE: "CWE-89"}

	out := Run(context.Background(), finding, Options{Prober: prober, AllowPrivate: true, ScopeFile: filepath.Join(t.TempDir(), "missing.yaml")})
	if out.Status != StatusRefused || !strings.Contains(out.Reason, "scope file") {
		t.Fatalf("unreadable scope file must refuse: %+v", out)
	}

	scopeFile := filepath.Join(t.TempDir(), "scope.yaml")
	if err := os.WriteFile(scopeFile, []byte("version: 1\ntarget_name: test\nin_scope:\n  domains: [example.test]\noptions:\n  fail_closed: true\n  block_cloud_metadata: true\n  allow_localhost: false\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out = Run(context.Background(), finding, Options{Prober: prober, AllowPrivate: true, ScopeFile: scopeFile})
	if out.Status != StatusRefused || !strings.Contains(out.Reason, "out of scope") {
		t.Fatalf("out-of-scope target must refuse: %+v", out)
	}

	allowedScope := filepath.Join(t.TempDir(), "scope.yaml")
	if err := os.WriteFile(allowedScope, []byte("version: 1\ntarget_name: test\nin_scope:\n  domains: [127.0.0.1]\noptions:\n  fail_closed: true\n  block_cloud_metadata: true\n  allow_localhost: true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out = Run(context.Background(), finding, Options{Prober: prober, AllowPrivate: true, ScopeFile: allowedScope})
	if out.Status == StatusRefused {
		t.Fatalf("in-scope local target should proceed: %+v", out)
	}
}

func TestGuardedProberDoesNotFollowRedirectsOrUsePrivateWithoutOptIn(t *testing.T) {
	var targetHits int
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits++
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data", http.StatusFound)
	}))
	defer target.Close()

	prober := NewGuardedHTTPProber(time.Second, true)
	resp, err := prober.Do(context.Background(), verify.ProbeRequest{URL: target.URL + "/start"})
	if err != nil {
		t.Fatalf("probe failed: %v", err)
	}
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("redirect status = %d, want 302 (redirect must not be followed)", resp.StatusCode)
	}
	if targetHits != 1 {
		t.Fatalf("target hits = %d, want 1", targetHits)
	}

	denied := NewGuardedHTTPProber(time.Second, false)
	if _, err := denied.Do(context.Background(), verify.ProbeRequest{URL: target.URL + "/start"}); err == nil {
		t.Fatal("guarded prober dialed a loopback target with allow_private=false")
	}
}
