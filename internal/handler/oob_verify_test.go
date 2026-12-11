package handler

import (
	"path/filepath"
	"testing"

	"kestrel/internal/oob"

	"go.uber.org/zap"
)

// TestOOBSinkFromSessionFile covers the verification oracle's out-of-band
// wiring: the rung is absent until a session file is configured, is skipped
// (not fatal) when the file is missing, and produces a sink once a valid
// session is present.
func TestOOBSinkFromSessionFile(t *testing.T) {
	t.Parallel()
	h := NewVulnerabilityHandler(nil, zap.NewNop())

	if h.oobSink() != nil {
		t.Fatal("no session configured should add no out-of-band rung")
	}

	h.SetOOBSessionFile(filepath.Join(t.TempDir(), "absent.json"))
	if h.oobSink() != nil {
		t.Fatal("an unreadable session should be skipped, not fatal")
	}

	path := filepath.Join(t.TempDir(), "session.json")
	if err := oob.Save(path, &oob.Session{
		Version:       oob.SessionVersion,
		Server:        "oast.pro",
		CorrelationID: "abcdefghij0123456789",
		SecretKey:     "secret",
		Nonce:         "nonce1234567",
		PayloadDomain: "abcdefghij0123456789nonce1234567.oast.pro",
	}); err != nil {
		t.Fatalf("save session: %v", err)
	}
	h.SetOOBSessionFile(path)
	if h.oobSink() == nil {
		t.Fatal("a valid session should produce an out-of-band sink")
	}
}
