package inventoryconnector

import (
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func writeConnectorCAFile(t *testing.T, certPEM []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, certPEM, 0o600); err != nil {
		t.Fatalf("write CA file: %v", err)
	}
	return path
}

func connectorConfig(url string) SyncConnectorsConfig {
	return SyncConnectorsConfig{
		Enabled:           true,
		AllowPrivate:      true,
		AllowInsecureHTTP: true,
		Connectors: map[string]ConnectorConfig{
			"cmdb": {URL: url, TokenEnv: "KESTREL_TEST_CMDB_TOKEN"},
		},
	}
}

func TestValidateSyncConnectorConfig(t *testing.T) {
	if err := ValidateConfig(SyncConnectorsConfig{}); err != nil {
		t.Fatalf("zero config should be valid: %v", err)
	}
	cases := map[string]struct {
		cfg SyncConnectorsConfig
		ok  bool
	}{
		"enabled requires connector": {
			cfg: SyncConnectorsConfig{Enabled: true},
			ok:  false,
		},
		"bad id": {
			cfg: SyncConnectorsConfig{Connectors: map[string]ConnectorConfig{
				"Bad ID": {URL: "https://cmdb.example.test/export"},
			}},
			ok: false,
		},
		"missing url": {
			cfg: SyncConnectorsConfig{Connectors: map[string]ConnectorConfig{"cmdb": {}}},
			ok:  false,
		},
		"http default denied": {
			cfg: SyncConnectorsConfig{Connectors: map[string]ConnectorConfig{
				"cmdb": {URL: "http://cmdb.internal/export"},
			}},
			ok: false,
		},
		"http explicitly allowed": {
			cfg: SyncConnectorsConfig{
				AllowInsecureHTTP: true,
				Connectors:        map[string]ConnectorConfig{"cmdb": {URL: "http://cmdb.internal/export"}},
			},
			ok: true,
		},
		"https allowed": {
			cfg: SyncConnectorsConfig{Connectors: map[string]ConnectorConfig{
				"cmdb": {URL: "https://cmdb.example.test/export?site=prod"},
			}},
			ok: true,
		},
		"embedded credentials": {
			cfg: SyncConnectorsConfig{Connectors: map[string]ConnectorConfig{
				"cmdb": {URL: "https://user:pass@cmdb.example.test/export"},
			}},
			ok: false,
		},
		"metadata host": {
			cfg: SyncConnectorsConfig{AllowInsecureHTTP: true, Connectors: map[string]ConnectorConfig{
				"cmdb": {URL: "http://169.254.169.254/latest/meta-data"},
			}},
			ok: false,
		},
		"metadata host trailing dot": {
			cfg: SyncConnectorsConfig{AllowInsecureHTTP: true, Connectors: map[string]ConnectorConfig{
				"cmdb": {URL: "http://metadata.google.internal./"},
			}},
			ok: false,
		},
		"bad scheme": {
			cfg: SyncConnectorsConfig{Connectors: map[string]ConnectorConfig{
				"cmdb": {URL: "file:///etc/passwd"},
			}},
			ok: false,
		},
		"fragment": {
			cfg: SyncConnectorsConfig{Connectors: map[string]ConnectorConfig{
				"cmdb": {URL: "https://cmdb.example.test/export#frag"},
			}},
			ok: false,
		},
		"bad token env": {
			cfg: SyncConnectorsConfig{Connectors: map[string]ConnectorConfig{
				"cmdb": {URL: "https://cmdb.example.test/export", TokenEnv: "NOT A VAR"},
			}},
			ok: false,
		},
	}
	for name, tc := range cases {
		err := ValidateConfig(tc.cfg)
		if tc.ok && err != nil {
			t.Fatalf("%s: unexpected error: %v", name, err)
		}
		if !tc.ok && err == nil {
			t.Fatalf("%s: expected validation error", name)
		}
	}
}

func TestValidateSyncConnectorMaxCount(t *testing.T) {
	connectors := make(map[string]ConnectorConfig, maxConnectors+1)
	for i := 0; i <= maxConnectors; i++ {
		connectors[fmt.Sprintf("cmdb%d", i)] = ConnectorConfig{URL: "https://cmdb.example.test/export"}
	}
	if err := ValidateConfig(SyncConnectorsConfig{Connectors: connectors}); err == nil || !strings.Contains(err.Error(), "at most") {
		t.Fatalf("too many connectors error = %v", err)
	}
}

func TestNewConnectorSetDisabledDoesNotReadSecretsOrFiles(t *testing.T) {
	set, err := NewConnectorSet(SyncConnectorsConfig{
		Enabled: false,
		Connectors: map[string]ConnectorConfig{
			"cmdb": {URL: "http://not-valid.example.test", TokenEnv: "MISSING_TOKEN_ENV", CAFile: "/missing/ca.pem"},
		},
	})
	if err != nil {
		t.Fatalf("disabled config should not be built: %v", err)
	}
	if set != nil || set.Enabled() {
		t.Fatalf("disabled connector set = %#v, want nil", set)
	}
}

func TestNewConnectorSetValidatesTokenAndBounds(t *testing.T) {
	cfg := connectorConfig("https://cmdb.example.test/export")
	t.Setenv("KESTREL_TEST_CMDB_TOKEN", "")
	if _, err := NewConnectorSet(cfg); err == nil || !strings.Contains(err.Error(), "KESTREL_TEST_CMDB_TOKEN") {
		t.Fatalf("missing token error = %v", err)
	}
	t.Setenv("KESTREL_TEST_CMDB_TOKEN", "line1\nline2")
	if _, err := NewConnectorSet(cfg); err == nil || !strings.Contains(err.Error(), "outside visible ASCII") {
		t.Fatalf("control token error = %v", err)
	}
	t.Setenv("KESTREL_TEST_CMDB_TOKEN", strings.Repeat("A", 8193))
	if _, err := NewConnectorSet(cfg); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversized token error = %v", err)
	}
	t.Setenv("KESTREL_TEST_CMDB_TOKEN", "good-token")
	set, err := NewConnectorSet(cfg)
	if err != nil {
		t.Fatalf("NewConnectorSet: %v", err)
	}
	if !set.Enabled() || len(set.IDs()) != 1 || set.IDs()[0] != "cmdb" {
		t.Fatalf("set = %#v ids=%v", set, set.IDs())
	}
	if _, err := set.Connector("missing"); !errors.Is(err, ErrConnectorNotFound) {
		t.Fatalf("unknown connector error = %v", err)
	}
	if _, err := (*ConnectorSet)(nil).Connector("cmdb"); !errors.Is(err, ErrConnectorsDisabled) {
		t.Fatalf("nil set error = %v", err)
	}
}

func TestConnectorFetchSuccessBearerAndBounds(t *testing.T) {
	const token = "cmdb-secret-token-123"
	const payload = `{"source":"cmdb-prod","project_ids":["p1"]}`
	var receivedAuth, receivedAccept, receivedUA, receivedMethod string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedAuth = r.Header.Get("Authorization")
		receivedAccept = r.Header.Get("Accept")
		receivedUA = r.Header.Get("User-Agent")
		receivedMethod = r.Method
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = w.Write([]byte(payload))
	}))
	defer server.Close()

	t.Setenv("KESTREL_TEST_CMDB_TOKEN", token)
	set, err := NewConnectorSet(connectorConfig(server.URL + "/export?site=prod"))
	if err != nil {
		t.Fatalf("NewConnectorSet: %v", err)
	}
	connector, err := set.Connector("cmdb")
	if err != nil {
		t.Fatalf("Connector: %v", err)
	}
	raw, err := connector.Fetch(context.Background())
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if string(raw) != payload {
		t.Fatalf("payload = %q", raw)
	}
	if receivedMethod != http.MethodGet || receivedAuth != "Bearer "+token || receivedAccept != "application/json" || receivedUA != connectorUserAgent {
		t.Fatalf("request method=%q auth=%q accept=%q ua=%q", receivedMethod, receivedAuth, receivedAccept, receivedUA)
	}
}

func TestConnectorFetchFailClosedCases(t *testing.T) {
	const token = "cmdb-secret-token-xyz"
	t.Setenv("KESTREL_TEST_CMDB_TOKEN", token)

	var redirectTargetHits atomic.Int32
	redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectTargetHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"project_ids":["p1"]}`))
	}))
	defer redirectTarget.Close()

	var statusServerHits atomic.Int32
	statusServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		statusServerHits.Add(1)
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, redirectTarget.URL+"/final", http.StatusFound)
		case "/status500":
			http.Error(w, "upstream secret body", http.StatusInternalServerError)
		case "/text":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte(`{"project_ids":["p1"]}`))
		case "/missing-ct":
			w.Header()["Content-Type"] = nil
			_, _ = w.Write([]byte(`{"project_ids":["p1"]}`))
		case "/empty":
			w.Header().Set("Content-Type", "application/json")
		case "/oversized":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"project_ids":["p1"],"asset"` + strings.Repeat("x", 2048) + `}`))
		case "/query-secret":
			// Not a real path; URL carries the secret query below.
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"project_ids":["p1"]}`))
		}
	}))
	defer statusServer.Close()

	for name, tc := range map[string]struct {
		url        string
		maxBytes   int
		wantSubstr string
	}{
		"redirect not followed": {url: statusServer.URL + "/redirect", wantSubstr: "HTTP status 302"},
		"non-2xx status":        {url: statusServer.URL + "/status500", wantSubstr: "HTTP status 500"},
		"wrong content type":    {url: statusServer.URL + "/text", wantSubstr: "Content-Type"},
		"missing content type":  {url: statusServer.URL + "/missing-ct", wantSubstr: "Content-Type"},
		"empty body":            {url: statusServer.URL + "/empty", wantSubstr: "empty response body"},
		"oversized body":        {url: statusServer.URL + "/oversized", maxBytes: minConnectorResponseBytes, wantSubstr: "exceeds"},
	} {
		cfg := connectorConfig(tc.url)
		if tc.maxBytes > 0 {
			cfg.MaxResponseBytes = tc.maxBytes
		}
		set, err := NewConnectorSet(cfg)
		if err != nil {
			t.Fatalf("%s: NewConnectorSet: %v", name, err)
		}
		connector, _ := set.Connector("cmdb")
		_, err = connector.Fetch(context.Background())
		if err == nil || !strings.Contains(err.Error(), tc.wantSubstr) {
			t.Fatalf("%s: error = %v, want %q", name, err, tc.wantSubstr)
		}
		if strings.Contains(err.Error(), token) || strings.Contains(err.Error(), "upstream secret body") {
			t.Fatalf("%s: error leaked secret/body: %v", name, err)
		}
	}
	if redirectTargetHits.Load() != 0 {
		t.Fatalf("redirect target was followed %d times", redirectTargetHits.Load())
	}
	if statusServerHits.Load() == 0 {
		t.Fatal("status server was never hit")
	}

	// A connection failure with a secret in the URL query must not echo the URL.
	closed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	closedURL := closed.URL
	closed.Close()
	set, err := NewConnectorSet(connectorConfig(closedURL + "/export?apikey=query-secret-should-not-leak"))
	if err != nil {
		t.Fatalf("NewConnectorSet closed: %v", err)
	}
	connector, _ := set.Connector("cmdb")
	_, err = connector.Fetch(context.Background())
	if err == nil {
		t.Fatal("fetch against closed server succeeded")
	}
	if strings.Contains(err.Error(), "query-secret-should-not-leak") || strings.Contains(err.Error(), token) {
		t.Fatalf("fetch error leaked secret: %v", err)
	}

	// A cancelled context aborts the request and is reported as a fetch error.
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(2 * time.Second):
		case <-r.Context().Done():
		}
	}))
	defer slow.Close()
	slowSet, err := NewConnectorSet(connectorConfig(slow.URL))
	if err != nil {
		t.Fatal(err)
	}
	slowConnector, _ := slowSet.Connector("cmdb")
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := slowConnector.Fetch(ctx); err == nil {
		t.Fatal("cancelled fetch succeeded")
	}
}

func TestConnectorPrivateAndMetadataGuard(t *testing.T) {
	t.Setenv("KESTREL_TEST_CMDB_TOKEN", "token")
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"project_ids":["p1"]}`))
	}))
	defer server.Close()

	cfg := connectorConfig(server.URL)
	cfg.AllowPrivate = false
	set, err := NewConnectorSet(cfg)
	if err != nil {
		t.Fatalf("NewConnectorSet: %v", err)
	}
	connector, _ := set.Connector("cmdb")
	_, err = connector.Fetch(context.Background())
	if err == nil || !strings.Contains(err.Error(), "private or local") {
		t.Fatalf("private destination error = %v", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("private destination was contacted %d times", hits.Load())
	}

	if _, err := NewConnectorSet(SyncConnectorsConfig{
		Enabled:           true,
		AllowPrivate:      true,
		AllowInsecureHTTP: true,
		Connectors: map[string]ConnectorConfig{
			"meta": {URL: "http://169.254.169.254/latest/meta-data"},
		},
	}); err == nil {
		t.Fatal("metadata URL accepted")
	}
	if _, err := NewConnectorSet(SyncConnectorsConfig{
		Enabled:           true,
		AllowPrivate:      true,
		AllowInsecureHTTP: true,
		Connectors: map[string]ConnectorConfig{
			"meta": {URL: "http://metadata.google.internal/"},
		},
	}); err == nil {
		t.Fatal("metadata hostname accepted")
	}

	for _, tc := range []struct {
		ip           string
		allowPrivate bool
		ok           bool
	}{
		{"93.184.216.34", false, true},
		{"10.0.0.5", false, false},
		{"10.0.0.5", true, true},
		{"127.0.0.1", false, false},
		{"127.0.0.1", true, true},
		{"169.254.169.254", true, false},
		{"100.100.100.200", true, false},
		{"192.0.0.192", true, false},
		{"fd00:ec2::254", true, false},
		{"fe80::1", true, false},
		{"100.64.0.1", false, false},
		{"100.64.0.1", true, true},
	} {
		err := checkConnectorIP(net.ParseIP(tc.ip), tc.allowPrivate)
		if tc.ok && err != nil {
			t.Fatalf("checkConnectorIP(%s, %v) = %v, want nil", tc.ip, tc.allowPrivate, err)
		}
		if !tc.ok && err == nil {
			t.Fatalf("checkConnectorIP(%s, %v) succeeded, want error", tc.ip, tc.allowPrivate)
		}
	}
}

func TestConnectorTLSWithCustomCA(t *testing.T) {
	t.Setenv("KESTREL_TEST_CMDB_TOKEN", "tls-token")
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tls-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/vnd.kestrel.inventory+json")
		_, _ = w.Write([]byte(`{"project_ids":["p-tls"]}`))
	}))
	defer server.Close()
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	caFile := writeConnectorCAFile(t, certPEM)

	cfg := connectorConfig(server.URL)
	cfg.AllowInsecureHTTP = false
	cfg.Connectors["cmdb"] = ConnectorConfig{URL: server.URL, TokenEnv: "KESTREL_TEST_CMDB_TOKEN", CAFile: caFile}
	set, err := NewConnectorSet(cfg)
	if err != nil {
		t.Fatalf("NewConnectorSet TLS: %v", err)
	}
	connector, _ := set.Connector("cmdb")
	raw, err := connector.Fetch(context.Background())
	if err != nil {
		t.Fatalf("TLS Fetch: %v", err)
	}
	if !strings.Contains(string(raw), `"p-tls"`) {
		t.Fatalf("TLS payload = %q", raw)
	}

	cfg.Connectors["badca"] = ConnectorConfig{URL: server.URL, CAFile: writeConnectorCAFile(t, []byte("not a certificate"))}
	if _, err := NewConnectorSet(cfg); err == nil || !strings.Contains(err.Error(), "PEM") {
		t.Fatalf("invalid CA error = %v", err)
	}
}
