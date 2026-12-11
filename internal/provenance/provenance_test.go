package provenance

import (
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testHash(seed byte) string {
	// A stable 64-hex sha256-shaped value.
	b := make([]byte, 32)
	for i := range b {
		b[i] = seed
	}
	return hexEncode(b)
}

func hexEncode(b []byte) string {
	const hexdigits = "0123456789abcdef"
	out := make([]byte, 0, len(b)*2)
	for _, c := range b {
		out = append(out, hexdigits[c>>4], hexdigits[c&0xf])
	}
	return string(out)
}

func TestSignVerifyRoundTrip(t *testing.T) {
	t.Parallel()
	s, err := GenerateSigner("recon-agent")
	if err != nil {
		t.Fatalf("GenerateSigner: %v", err)
	}
	h := testHash(0xab)
	sig, err := s.Sign(SubjectAuditWrite, h)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if sig.Identity != "recon-agent" || sig.Algo != Algo || sig.Value == "" {
		t.Fatalf("unexpected signature: %+v", sig)
	}
	if err := Verify(s.PublicKey(), SubjectAuditWrite, "recon-agent", h, sig.Value); err != nil {
		t.Fatalf("Verify: %v", err)
	}

	// Tamper with each bound field: each must break verification.
	if err := Verify(s.PublicKey(), SubjectAuditWrite, "recon-agent", testHash(0x01), sig.Value); err == nil {
		t.Fatal("a different content hash must not verify")
	}
	if err := Verify(s.PublicKey(), "other-subject", "recon-agent", h, sig.Value); err == nil {
		t.Fatal("a different subject must not verify")
	}
	other, _ := GenerateSigner("recon-agent")
	if err := Verify(other.PublicKey(), SubjectAuditWrite, "recon-agent", h, sig.Value); err == nil {
		t.Fatal("a different key must not verify")
	}
	if err := Verify(s.PublicKey(), SubjectAuditWrite, "helper-agent", h, sig.Value); err == nil {
		t.Fatal("a signature must not be re-attributable to another identity")
	}
	if err := Verify(s.PublicKey(), SubjectAuditWrite, "recon-agent", h, "not-base64!!"); err == nil {
		t.Fatal("a malformed signature must not verify")
	}
}

func TestSignAuditWriteFailOpenOnBadContentHash(t *testing.T) {
	t.Parallel()
	s, _ := GenerateSigner("recon-agent")
	id, sig := s.SignAuditWrite("not-a-hash")
	if id != "" || sig != "" {
		t.Fatalf("an un-signable write must return empty values, got %q %q", id, sig)
	}
	var nilSigner *Signer
	if id, sig := nilSigner.SignAuditWrite(testHash(1)); id != "" || sig != "" {
		t.Fatal("a nil signer must return empty values")
	}
}

func TestSignerSeedRoundTrip(t *testing.T) {
	t.Parallel()
	s, _ := GenerateSigner("agent-a")
	rebuilt, err := NewSignerFromSeed("agent-a", s.Seed())
	if err != nil {
		t.Fatalf("NewSignerFromSeed: %v", err)
	}
	if !s.PublicKey().Equal(rebuilt.PublicKey()) {
		t.Fatal("rebuilt signer has a different public key")
	}
	if _, err := NewSignerFromSeed("agent-a", []byte("short")); err == nil {
		t.Fatal("a short seed must be rejected")
	}
	if _, err := GenerateSigner(""); err == nil {
		t.Fatal("an empty identity must be rejected")
	}
	if _, err := GenerateSigner("bad\nid"); err == nil {
		t.Fatal("a newline in the identity must be rejected")
	}
}

func TestKeyringSaveLoadAndVerify(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "keyring.json")

	s, _ := GenerateSigner("recon-agent")
	k := NewKeyring()
	changed, err := k.EnsureIdentity(s)
	if err != nil || !changed {
		t.Fatalf("EnsureIdentity: changed=%v err=%v", changed, err)
	}
	if changed, _ := k.EnsureIdentity(s); changed {
		t.Fatal("re-ensuring the same identity must be a no-op")
	}
	h := testHash(0x11)
	sig, _ := s.Sign(SubjectAuditWrite, h)
	if err := k.Save(path); err != nil {
		t.Fatalf("Save: %v", err)
	}

	loaded, err := LoadKeyring(path)
	if err != nil {
		t.Fatalf("LoadKeyring: %v", err)
	}
	if loaded.Len() != 1 || len(loaded.Identities()) != 1 || loaded.Identities()[0] != "recon-agent" {
		t.Fatalf("loaded keyring wrong: %+v", loaded.Identities())
	}
	if err := loaded.VerifyAuditWrite("recon-agent", h, sig.Value); err != nil {
		t.Fatalf("loaded keyring failed to verify: %v", err)
	}
	if err := loaded.VerifyAuditWrite("ghost", h, sig.Value); err == nil {
		t.Fatal("an identity not in the keyring must not verify")
	}

	// A missing keyring file is an empty keyring, not an error.
	missing, err := LoadKeyring(filepath.Join(dir, "absent.json"))
	if err != nil || missing.Len() != 0 {
		t.Fatalf("missing keyring: %+v, %v", missing, err)
	}
}

func TestKeyringRefusesKeyChange(t *testing.T) {
	t.Parallel()
	k := NewKeyring()
	a, _ := GenerateSigner("agent")
	if err := k.Add("agent", a.PublicKey()); err != nil {
		t.Fatalf("Add: %v", err)
	}
	// Idempotent.
	if err := k.Add("agent", a.PublicKey()); err != nil {
		t.Fatalf("re-Add same key: %v", err)
	}
	b, _ := GenerateSigner("agent")
	if err := k.Add("agent", b.PublicKey()); err == nil {
		t.Fatal("a silent key rotation must be refused")
	}
	if err := k.Add("agent", ed25519.PublicKey("short")); err == nil {
		t.Fatal("a malformed public key must be refused")
	}
}

func TestLoadOrCreateSignerPersistsAndReloads(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "signer.key")

	s1, created, err := LoadOrCreateSigner("agent-a", path)
	if err != nil || !created {
		t.Fatalf("first load: created=%v err=%v", created, err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("signing key must be 0600: %v %v", info, err)
	}

	s2, created, err := LoadOrCreateSigner("agent-a", path)
	if err != nil || created {
		t.Fatalf("second load: created=%v err=%v", created, err)
	}
	if !s1.PublicKey().Equal(s2.PublicKey()) {
		t.Fatal("reloaded signer has a different key")
	}

	// A corrupt key file fails loudly rather than silently minting a new key.
	if err := os.WriteFile(path, []byte("not base64 @@@"), 0o600); err != nil {
		t.Fatalf("corrupt: %v", err)
	}
	if _, _, err := LoadOrCreateSigner("agent-a", path); err == nil {
		t.Fatal("a corrupt key file must fail, not be silently replaced")
	}

	if _, _, err := LoadOrCreateSigner("agent-a", ""); err == nil {
		t.Fatal("an empty key path must be rejected")
	}
}

func TestVerifyRejectsBadInputs(t *testing.T) {
	t.Parallel()
	s, _ := GenerateSigner("agent")
	h := testHash(2)
	sig, _ := s.Sign(SubjectAuditWrite, h)
	if err := Verify(s.PublicKey(), SubjectAuditWrite, "agent", h, sig.Value); err != nil {
		t.Fatalf("baseline: %v", err)
	}
	if err := Verify(ed25519.PublicKey("short"), SubjectAuditWrite, "agent", h, sig.Value); err == nil {
		t.Fatal("a malformed public key must fail")
	}
	if err := Verify(s.PublicKey(), SubjectAuditWrite, "agent", strings.Repeat("z", 64), sig.Value); err == nil {
		t.Fatal("a non-hex content hash must fail")
	}
}
