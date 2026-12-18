package identitytest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"kestrel/internal/discovery"
)

func scopeFor(t *testing.T, rawURL string) string {
	t.Helper()
	return fmt.Sprintf(`{"targets":[%q],"exclude":[]}`, rawURL)
}

func newAccessFixture(t *testing.T) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/admin":
			switch r.Header.Get("Authorization") {
			case "Bearer admin-secret":
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"ok":true,"role":"admin"}`))
			case "Bearer viewer-secret":
				http.Error(w, "forbidden", http.StatusForbidden)
			default:
				http.Error(w, "unauthorized", http.StatusUnauthorized)
			}
		case "/shared":
			w.Header().Set("Content-Type", "text/plain")
			if r.Header.Get("Authorization") != "" {
				_, _ = w.Write([]byte("shared body"))
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("login required"))
		case "/redirect":
			http.Redirect(w, r, "/admin", http.StatusFound)
		case "/big":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte(strings.Repeat("x", 4096)))
		case "/binary":
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write([]byte{0, 1, 2, 3})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	return server
}

func TestCompareObservesDifferingAccessWithoutLeakingCredentials(t *testing.T) {
	server := newAccessFixture(t)
	result, err := Compare(context.Background(), Options{
		ScopeJSON:    scopeFor(t, server.URL),
		URL:          server.URL + "/admin",
		AllowPrivate: true,
		Identities: []Profile{
			{Name: "admin", Headers: map[string]string{"Authorization": "Bearer admin-secret"}},
			{Name: "viewer", Headers: map[string]string{"Authorization": "Bearer viewer-secret"}},
			{Name: "anonymous"},
		},
	})
	if err != nil {
		t.Fatalf("Compare: %v", err)
	}
	if result.Method != http.MethodGet || result.URL != server.URL+"/admin" {
		t.Fatalf("unexpected result metadata: %+v", result)
	}
	if len(result.Identities) != 3 {
		t.Fatalf("got %d observations, want 3", len(result.Identities))
	}
	if result.Identities[0].StatusCode != 200 || result.Identities[1].StatusCode != 403 || result.Identities[2].StatusCode != 401 {
		t.Fatalf("unexpected statuses: %+v", result.Identities)
	}
	if result.Comparison.Observation != ObservationSuccessDiffers {
		t.Fatalf("observation = %q, want %q", result.Comparison.Observation, ObservationSuccessDiffers)
	}
	if len(result.Comparison.SuccessIdentities) != 1 || result.Comparison.SuccessIdentities[0] != "admin" {
		t.Fatalf("success identities = %v", result.Comparison.SuccessIdentities)
	}
	serialized := result.JSONPreview()
	for _, secret := range []string{"admin-secret", "viewer-secret", "Bearer"} {
		if strings.Contains(serialized, secret) {
			t.Fatalf("serialized result leaked credential %q: %s", secret, serialized)
		}
	}
}

func TestCompareIdenticalSuccessAndDifferentSuccess(t *testing.T) {
	server := newAccessFixture(t)
	scope := scopeFor(t, server.URL)
	same, err := Compare(context.Background(), Options{
		ScopeJSON:    scope,
		URL:          server.URL + "/shared",
		AllowPrivate: true,
		Identities: []Profile{
			{Name: "a", Headers: map[string]string{"Authorization": "Bearer one"}},
			{Name: "b", Headers: map[string]string{"Authorization": "Bearer two"}},
		},
	})
	if err != nil {
		t.Fatalf("Compare identical: %v", err)
	}
	if same.Comparison.Observation != ObservationIdenticalSuccess || !same.Comparison.BodySHA256Equal || !same.Comparison.StatusEqual {
		t.Fatalf("unexpected identical comparison: %+v", same.Comparison)
	}
	if same.Identities[0].BodyPreview != "shared body" {
		t.Fatalf("body preview = %q", same.Identities[0].BodyPreview)
	}

	server2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		if r.Header.Get("X-Who") == "a" {
			_, _ = w.Write([]byte("alpha"))
			return
		}
		_, _ = w.Write([]byte("beta"))
	}))
	defer server2.Close()
	diff, err := Compare(context.Background(), Options{
		ScopeJSON:    scopeFor(t, server2.URL),
		URL:          server2.URL + "/",
		AllowPrivate: true,
		Identities: []Profile{
			{Name: "a", Headers: map[string]string{"X-Who": "a"}},
			{Name: "b", Headers: map[string]string{"X-Who": "b"}},
		},
	})
	if err != nil {
		t.Fatalf("Compare different: %v", err)
	}
	if diff.Comparison.Observation != ObservationDifferentSuccess || diff.Comparison.BodySHA256Equal {
		t.Fatalf("unexpected different comparison: %+v", diff.Comparison)
	}
}

func TestCompareBodyBudgetTruncationAndBinaryPreview(t *testing.T) {
	server := newAccessFixture(t)
	scope := scopeFor(t, server.URL)
	big, err := Compare(context.Background(), Options{
		ScopeJSON:    scope,
		URL:          server.URL + "/big",
		AllowPrivate: true,
		MaxBodyBytes: 1024,
		Identities: []Profile{
			{Name: "a"},
			{Name: "b"},
		},
	})
	if err != nil {
		t.Fatalf("Compare big: %v", err)
	}
	if !big.Identities[0].BodyTruncated || big.Identities[0].BodyBytes != 1024 {
		t.Fatalf("expected truncation at 1024 bytes: %+v", big.Identities[0])
	}
	found := false
	for _, note := range big.Notes {
		if strings.Contains(note, "truncated at the body budget") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected truncation note, got %v", big.Notes)
	}

	bin, err := Compare(context.Background(), Options{
		ScopeJSON:    scope,
		URL:          server.URL + "/binary",
		AllowPrivate: true,
		Identities: []Profile{
			{Name: "a"},
			{Name: "b"},
		},
	})
	if err != nil {
		t.Fatalf("Compare binary: %v", err)
	}
	if bin.Identities[0].BodyPreview != "" {
		t.Fatalf("binary body should not produce a text preview: %q", bin.Identities[0].BodyPreview)
	}
}

func TestCompareReadOnlyAndRedirectNotFollowed(t *testing.T) {
	server := newAccessFixture(t)
	scope := scopeFor(t, server.URL)
	for _, method := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		_, err := Compare(context.Background(), Options{
			ScopeJSON:    scope,
			URL:          server.URL + "/admin",
			Method:       method,
			AllowPrivate: true,
			Identities:   []Profile{{Name: "a"}, {Name: "b"}},
		})
		if err == nil || !strings.Contains(err.Error(), "read-only") {
			t.Fatalf("method %s: expected read-only refusal, got %v", method, err)
		}
	}
	redirect, err := Compare(context.Background(), Options{
		ScopeJSON:    scope,
		URL:          server.URL + "/redirect",
		AllowPrivate: true,
		Identities:   []Profile{{Name: "a"}, {Name: "b"}},
	})
	if err != nil {
		t.Fatalf("Compare redirect: %v", err)
	}
	if redirect.Identities[0].StatusCode != http.StatusFound || redirect.Identities[0].Location != "/admin" {
		t.Fatalf("redirect should not be followed: %+v", redirect.Identities[0])
	}
	head, err := Compare(context.Background(), Options{
		ScopeJSON:    scope,
		URL:          server.URL + "/big",
		Method:       "HEAD",
		AllowPrivate: true,
		Identities:   []Profile{{Name: "a"}, {Name: "b"}},
	})
	if err != nil {
		t.Fatalf("Compare HEAD: %v", err)
	}
	if head.Method != http.MethodHead || head.Identities[0].BodyPreview != "" {
		t.Fatalf("unexpected HEAD result: %+v", head)
	}
}

func TestCompareScopeRefusalsAndInputValidation(t *testing.T) {
	server := newAccessFixture(t)
	scope := scopeFor(t, server.URL)
	cases := []struct {
		name string
		opts Options
		want string
	}{
		{
			name: "single identity",
			opts: Options{ScopeJSON: scope, URL: server.URL, AllowPrivate: true, Identities: []Profile{{Name: "a"}}},
			want: "at least two identities",
		},
		{
			name: "too many identities",
			opts: Options{ScopeJSON: scope, URL: server.URL, AllowPrivate: true, Identities: []Profile{{Name: "a"}, {Name: "b"}, {Name: "c"}, {Name: "d"}, {Name: "e"}}},
			want: "at most",
		},
		{
			name: "duplicate identity",
			opts: Options{ScopeJSON: scope, URL: server.URL, AllowPrivate: true, Identities: []Profile{{Name: "a"}, {Name: "a"}}},
			want: "more than once",
		},
		{
			name: "empty identity name",
			opts: Options{ScopeJSON: scope, URL: server.URL, AllowPrivate: true, Identities: []Profile{{Name: ""}, {Name: "b"}}},
			want: "name is required",
		},
		{
			name: "blocked header",
			opts: Options{ScopeJSON: scope, URL: server.URL, AllowPrivate: true, Identities: []Profile{
				{Name: "a", Headers: map[string]string{"Host": "evil.example"}},
				{Name: "b"},
			}},
			want: "not allowed",
		},
		{
			name: "userinfo URL",
			opts: Options{ScopeJSON: scope, URL: "http://user:pass@" + strings.TrimPrefix(server.URL, "http://") + "/admin", AllowPrivate: true, Identities: []Profile{{Name: "a"}, {Name: "b"}}},
			want: "userinfo",
		},
		{
			name: "empty scope",
			opts: Options{URL: server.URL + "/admin", AllowPrivate: true, Identities: []Profile{{Name: "a"}, {Name: "b"}}},
			want: "scope_json is empty",
		},
		{
			name: "out of scope",
			opts: Options{ScopeJSON: `{"targets":["example.com"]}`, URL: server.URL + "/admin", AllowPrivate: true, Identities: []Profile{{Name: "a"}, {Name: "b"}}},
			want: "not in the project scope allowlist",
		},
		{
			name: "private refused",
			opts: Options{ScopeJSON: scope, URL: server.URL + "/admin", Identities: []Profile{{Name: "a"}, {Name: "b"}}},
			want: "identity_testing.allow_private",
		},
		{
			name: "metadata refused",
			opts: Options{ScopeJSON: `{"targets":["169.254.169.254"]}`, URL: "http://169.254.169.254/latest/meta-data/", AllowPrivate: true, Identities: []Profile{{Name: "a"}, {Name: "b"}}},
			want: "metadata",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Compare(context.Background(), tc.opts)
			if err == nil {
				t.Fatalf("expected refusal containing %q", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestCompareRequestErrorRecordedWithoutCredentialLeak(t *testing.T) {
	// Closed port on loopback: request should fail and be recorded per identity.
	listener := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	url := listener.URL
	listener.Close()
	result, err := Compare(context.Background(), Options{
		ScopeJSON:    scopeFor(t, url),
		URL:          url + "/admin?token=supersecret",
		AllowPrivate: true,
		Timeout:      2 * time.Second,
		Identities: []Profile{
			{Name: "a", Headers: map[string]string{"Authorization": "Bearer secret-a"}},
			{Name: "b", Headers: map[string]string{"Authorization": "Bearer secret-b"}},
		},
	})
	if err != nil {
		t.Fatalf("Compare closed port: %v", err)
	}
	if result.Comparison.Observation != ObservationRequestError {
		t.Fatalf("observation = %q", result.Comparison.Observation)
	}
	serialized := result.JSONPreview()
	for _, secret := range []string{"secret-a", "secret-b", "supersecret"} {
		if strings.Contains(serialized, secret) {
			t.Fatalf("result leaked %q: %s", secret, serialized)
		}
	}
}

func TestCompareWrapperSeesScopedTransport(t *testing.T) {
	server := newAccessFixture(t)
	var calls int32
	result, err := Compare(context.Background(), Options{
		ScopeJSON:    scopeFor(t, server.URL),
		URL:          server.URL + "/shared",
		AllowPrivate: true,
		Identities:   []Profile{{Name: "a"}, {Name: "b"}},
		WrapTransport: func(base http.RoundTripper) http.RoundTripper {
			return roundTripperFunc(func(req *http.Request) (*http.Response, error) {
				atomic.AddInt32(&calls, 1)
				return base.RoundTrip(req)
			})
		},
	})
	if err != nil {
		t.Fatalf("Compare wrapped: %v", err)
	}
	if atomic.LoadInt32(&calls) != 2 {
		t.Fatalf("wrapper saw %d calls, want 2", calls)
	}
	if result.Comparison.Observation != ObservationIdenticalFailure {
		t.Fatalf("observation = %q, want %q", result.Comparison.Observation, ObservationIdenticalFailure)
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestParseScopeErrorIsExported(t *testing.T) {
	_, err := discovery.ParseScope(`{}`)
	if !errors.Is(err, discovery.ErrOutOfScope) {
		t.Fatalf("expected ErrOutOfScope, got %v", err)
	}
	data, _ := json.Marshal(Result{})
	if string(data) == "" {
		t.Fatal("expected JSON encoding")
	}
}
