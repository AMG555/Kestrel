package oob

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeServer is a minimal Interactsh-compatible server: it accepts a
// registration (learning the client's public key) and, on poll, wraps a fresh
// AES key to that public key and returns one encrypted interaction. This
// exercises the real RSA-OAEP + AES-CTR round trip, not a stub.
type fakeServer struct {
	mu        sync.Mutex
	pub       *rsa.PublicKey
	records   []Interaction
	registerN int
	pollN     int
	authSeen  string
}

func (f *fakeServer) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/register", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.registerN++
		f.authSeen = r.Header.Get("Authorization")
		var body struct {
			PublicKey string `json:"public-key"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		der, err := base64.StdEncoding.DecodeString(body.PublicKey)
		if err != nil {
			http.Error(w, "bad key", http.StatusBadRequest)
			return
		}
		block, _ := pem.Decode(der)
		if block == nil {
			http.Error(w, "bad pem", http.StatusBadRequest)
			return
		}
		pub, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			http.Error(w, "bad pkix", http.StatusBadRequest)
			return
		}
		f.pub, _ = pub.(*rsa.PublicKey)
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/poll", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.pollN++
		if len(f.records) == 0 {
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []string{}})
			return
		}
		aesKey := make([]byte, 32)
		_, _ = rand.Read(aesKey)
		enc := make([]string, 0, len(f.records))
		for _, rec := range f.records {
			plain, _ := json.Marshal(rec)
			enc = append(enc, encryptRecord(aesKey, plain))
		}
		wrapped, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, f.pub, aesKey, nil)
		if err != nil {
			http.Error(w, "wrap failed", http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data":    enc,
			"aes_key": base64.StdEncoding.EncodeToString(wrapped),
		})
	})
	mux.HandleFunc("/deregister", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	return mux
}

func encryptRecord(aesKey, plain []byte) string {
	block, _ := aes.NewCipher(aesKey)
	iv := make([]byte, aes.BlockSize)
	_, _ = rand.Read(iv)
	out := make([]byte, aes.BlockSize+len(plain))
	copy(out, iv)
	cipher.NewCTR(block, iv).XORKeyStream(out[aes.BlockSize:], plain)
	return base64.StdEncoding.EncodeToString(out)
}

func newTestClient(t *testing.T, token string) (*Client, *fakeServer) {
	t.Helper()
	fs := &fakeServer{}
	srv := httptest.NewServer(fs.handler())
	t.Cleanup(srv.Close)
	return &Client{Server: srv.URL, Token: token}, fs
}

func TestRegisterReturnsUsablePayloadDomain(t *testing.T) {
	t.Parallel()
	client, fs := newTestClient(t, "")

	sess, err := client.Register(context.Background())
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if sess.Version != SessionVersion {
		t.Fatalf("version = %d", sess.Version)
	}
	if len(sess.CorrelationID) != correlationIDLength {
		t.Fatalf("correlation id length = %d", len(sess.CorrelationID))
	}
	if !strings.HasPrefix(sess.PayloadDomain, sess.CorrelationID+sess.Nonce+".") {
		t.Fatalf("payload domain %q does not embed the correlation identity", sess.PayloadDomain)
	}
	if !strings.Contains(sess.PrivateKeyPEM, "PRIVATE KEY") {
		t.Fatalf("session does not carry a private key")
	}
	if fs.registerN != 1 {
		t.Fatalf("register calls = %d, want 1", fs.registerN)
	}
}

func TestRegisterSendsBearerToken(t *testing.T) {
	t.Parallel()
	client, fs := newTestClient(t, "s3cr3t")
	if _, err := client.Register(context.Background()); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if fs.authSeen != "s3cr3t" {
		t.Fatalf("Authorization = %q, want s3cr3t", fs.authSeen)
	}
}

func TestPollDecryptsRecordedInteraction(t *testing.T) {
	t.Parallel()
	client, fs := newTestClient(t, "")
	sess, err := client.Register(context.Background())
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	fs.records = []Interaction{{
		Protocol:      "http",
		UniqueID:      sess.CorrelationID + sess.Nonce,
		FullID:        sess.PayloadDomain,
		RawRequest:    "GET / HTTP/1.1\r\nHost: " + sess.PayloadDomain,
		RemoteAddress: "203.0.113.7",
	}}

	got, err := client.Poll(context.Background(), sess)
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("interactions = %d, want 1", len(got))
	}
	if got[0].Protocol != "http" || got[0].FullID != sess.PayloadDomain {
		t.Fatalf("decrypted interaction = %+v", got[0])
	}
	if !strings.Contains(got[0].RawRequest, sess.PayloadDomain) {
		t.Fatalf("raw request not preserved: %q", got[0].RawRequest)
	}
}

func TestPollWithNoInteractionsReturnsEmpty(t *testing.T) {
	t.Parallel()
	client, _ := newTestClient(t, "")
	sess, err := client.Register(context.Background())
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	got, err := client.Poll(context.Background(), sess)
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("interactions = %d, want 0", len(got))
	}
}

func TestSinkMatchesTokenAndEmptyToken(t *testing.T) {
	t.Parallel()
	client, fs := newTestClient(t, "")
	sess, err := client.Register(context.Background())
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	fs.records = []Interaction{{FullID: sess.PayloadDomain}}
	sink := &Sink{Client: client, Session: sess}

	// A token that names the callback is proof.
	hit, err := sink.Poll(context.Background(), sess.PayloadDomain)
	if err != nil || !hit {
		t.Fatalf("matching token: hit=%v err=%v", hit, err)
	}
	// An unrelated token is not.
	hit, err = sink.Poll(context.Background(), "someone-elses-domain")
	if err != nil || hit {
		t.Fatalf("unrelated token: hit=%v err=%v", hit, err)
	}
	// An empty token matches any interaction for the session.
	hit, err = sink.Poll(context.Background(), "")
	if err != nil || !hit {
		t.Fatalf("empty token: hit=%v err=%v", hit, err)
	}
}

func TestSinkWithoutSessionIsSilent(t *testing.T) {
	t.Parallel()
	var sink *Sink
	hit, err := sink.Poll(context.Background(), "x")
	if err != nil || hit {
		t.Fatalf("nil sink: hit=%v err=%v", hit, err)
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "oob-session.json")
	sess := &Session{
		Version:       SessionVersion,
		Server:        "oast.pro",
		CorrelationID: "abcdefghij0123456789",
		SecretKey:     "secret",
		Nonce:         "nonce1234567",
		PayloadDomain: "abcdefghij0123456789nonce1234567.oast.pro",
		PrivateKeyPEM: "-----BEGIN " + "PRIVATE KEY-----\nX\n" + "-----END " + "PRIVATE KEY-----\n",
		CreatedAt:     time.Now().UTC(),
	}
	if err := Save(path, sess); err != nil {
		t.Fatalf("Save: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("session perm = %o, want 600", perm)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got.CorrelationID != sess.CorrelationID || got.PayloadDomain != sess.PayloadDomain {
		t.Fatalf("round trip mismatch: %+v", got)
	}
}

func TestLoadRejectsUnsupportedVersion(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(path, []byte(`{"version":99}`), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("expected an error for an unsupported version")
	}
}

func TestServerNormalization(t *testing.T) {
	t.Parallel()
	cases := []struct {
		server string
		base   string
		host   string
	}{
		{"", "https://oast.pro", "oast.pro"},
		{"oast.pro", "https://oast.pro", "oast.pro"},
		{"https://oast.pro/", "https://oast.pro", "oast.pro"},
		{"http://127.0.0.1:8080", "http://127.0.0.1:8080", "127.0.0.1:8080"},
	}
	for _, tc := range cases {
		c := &Client{Server: tc.server}
		if got := c.baseURL(); got != tc.base {
			t.Errorf("baseURL(%q) = %q, want %q", tc.server, got, tc.base)
		}
		if got := c.host(); got != tc.host {
			t.Errorf("host(%q) = %q, want %q", tc.server, got, tc.host)
		}
	}
}

func TestRegisterReportsServerError(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "nope", http.StatusForbidden)
	}))
	t.Cleanup(srv.Close)
	client := &Client{Server: srv.URL}
	if _, err := client.Register(context.Background()); err == nil {
		t.Fatal("expected registration to fail on a non-2xx response")
	}
}
