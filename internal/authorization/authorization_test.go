package authorization

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fixedNow() time.Time {
	return time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
}

func mustReceipt(t *testing.T, opts NewOptions) *Receipt {
	t.Helper()
	if opts.Now.IsZero() {
		opts.Now = fixedNow()
	}
	r, err := New(opts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return r
}

func TestNewRequiresMeaningfulFields(t *testing.T) {
	if _, err := New(NewOptions{Targets: []string{"example.com"}}); err == nil {
		t.Fatal("expected an error without -authorized-by")
	}
	if _, err := New(NewOptions{AuthorizedBy: "cto@example.com"}); err == nil {
		t.Fatal("expected an error without targets")
	}
	if _, err := New(NewOptions{
		AuthorizedBy: "cto@example.com",
		Targets:      []string{"example.com"},
		ValidFrom:    fixedNow(),
		ExpiresAt:    fixedNow(),
	}); err == nil {
		t.Fatal("expected an error when expiry is not after the validity start")
	}
}

func TestReceiptIDIsContentAddressed(t *testing.T) {
	base := NewOptions{
		AuthorizedBy: "ciso@example.com",
		Organization: "Example Corp",
		Targets:      []string{"b.example.com", "a.example.com"},
		ScopeFile:    "",
		ScopeDigest:  "sha256:" + strings.Repeat("ab", 32),
		Now:          fixedNow(),
	}
	r1 := mustReceipt(t, base)

	reordered := base
	reordered.Targets = []string{"a.example.com", "b.example.com"}
	r2 := mustReceipt(t, reordered)
	if r1.ID != r2.ID {
		t.Fatalf("target order changed the content address: %s vs %s", r1.ID, r2.ID)
	}

	changed := base
	changed.Note = "verbal approval, ticket SEC-42"
	r3 := mustReceipt(t, changed)
	if r1.ID == r3.ID {
		t.Fatal("changing a recorded fact must change the content address")
	}
	if err := r1.Validate(); err != nil {
		t.Fatalf("fresh receipt should validate: %v", err)
	}
}

func TestReceiptTamperingIsDetected(t *testing.T) {
	r := mustReceipt(t, NewOptions{
		AuthorizedBy: "ciso@example.com",
		Targets:      []string{"example.com"},
		ScopeDigest:  strings.Repeat("cd", 32),
	})
	edited := *r
	edited.AuthorizedBy = "someone-else@example.com"
	if err := edited.Validate(); err == nil {
		t.Fatal("editing a receipt after the fact must invalidate it")
	}
}

func TestScopeAndTermsFilesAreDigested(t *testing.T) {
	dir := t.TempDir()
	scope := filepath.Join(dir, "scope.yaml")
	terms := filepath.Join(dir, "roe.md")
	if err := os.WriteFile(scope, []byte("in_scope:\n  domains: [example.com]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(terms, []byte("# Rules of engagement\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	r := mustReceipt(t, NewOptions{
		AuthorizedBy: "ciso@example.com",
		Targets:      []string{"example.com"},
		ScopeFile:    scope,
		TermsFile:    terms,
	})
	wantScope, _ := DigestFile(scope)
	wantTerms, _ := DigestFile(terms)
	if r.ScopeDigest != wantScope {
		t.Fatalf("scope digest = %q, want %q", r.ScopeDigest, wantScope)
	}
	if r.TermsDigest != wantTerms {
		t.Fatalf("terms digest = %q, want %q", r.TermsDigest, wantTerms)
	}
	if r.TermsFile != terms {
		t.Fatalf("terms reference = %q, want %q", r.TermsFile, terms)
	}
	if r.Attestation != DefaultAttestation {
		t.Fatal("a receipt without an explicit attestation must carry the default statement")
	}
}

func TestAppendAndLoadAreIdempotent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "authorization.jsonl")
	r := mustReceipt(t, NewOptions{AuthorizedBy: "ciso@example.com", Targets: []string{"example.com"}})

	created, err := AppendReceipt(path, r)
	if err != nil || !created {
		t.Fatalf("first append: created=%v err=%v", created, err)
	}
	created, err = AppendReceipt(path, r)
	if err != nil {
		t.Fatalf("second append: %v", err)
	}
	if created {
		t.Fatal("re-appending a byte-identical receipt must be a no-op")
	}

	log, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(log.Receipts) != 1 || log.Receipts[0].ID != r.ID {
		t.Fatalf("loaded %d receipts, want the one record", len(log.Receipts))
	}
	if log.Missing {
		t.Fatal("an existing log must not be reported as missing")
	}
}

func TestLoadMissingLogIsNotAnError(t *testing.T) {
	log, err := Load(filepath.Join(t.TempDir(), "absent.jsonl"))
	if err != nil {
		t.Fatalf("a missing log is an honest 'none recorded', not an error: %v", err)
	}
	if !log.Missing || !log.Empty() {
		t.Fatalf("missing log = %+v", log)
	}
	v := Check(log, Request{Targets: []string{"example.com"}, Now: fixedNow()})
	if v.OK || v.Status != StatusMissing {
		t.Fatalf("verdict = %+v, want missing", v)
	}
}

func TestLoadRejectsTamperedRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "authorization.jsonl")
	r := mustReceipt(t, NewOptions{AuthorizedBy: "ciso@example.com", Targets: []string{"example.com"}})
	if _, err := AppendReceipt(path, r); err != nil {
		t.Fatal(err)
	}
	// Rewrite the stored authorized_by in place, keeping the old id.
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(raw), "ciso@example.com", "attacker@example.com", 1)
	if err := os.WriteFile(path, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("a tampered receipt must not load: a corrupt log must never read as authorized")
	}
}

func TestCheckAuthorized(t *testing.T) {
	path := filepath.Join(t.TempDir(), "authorization.jsonl")
	r := mustReceipt(t, NewOptions{
		AuthorizedBy: "ciso@example.com",
		Organization: "Example Corp",
		Targets:      []string{"example.com", "*.example.org", "10.0.0.0/24"},
		ScopeDigest:  strings.Repeat("ef", 32),
		ExpiresAt:    fixedNow().Add(30 * 24 * time.Hour),
	})
	if _, err := AppendReceipt(path, r); err != nil {
		t.Fatal(err)
	}
	log, _ := Load(path)

	cases := []struct {
		target string
		want   bool
	}{
		{"example.com", true},
		{"https://example.com/admin", true},
		{"example.com:8443", true},
		{"www.example.org", true},
		{"example.org", true},
		{"10.0.0.17", true},
		{"10.0.1.17", false},
		{"evil.com", false},
		{"notexample.com", false},
	}
	for _, tc := range cases {
		v := Check(log, Request{Targets: []string{tc.target}, Now: fixedNow()})
		if v.OK != tc.want {
			t.Errorf("target %q: ok=%v status=%s reason=%s", tc.target, v.OK, v.Status, v.Reason)
		}
	}

	v := Check(log, Request{
		Targets:     []string{"example.com", "api.example.org"},
		ScopeDigest: strings.Repeat("ef", 32),
		Now:         fixedNow(),
	})
	if !v.OK || v.ReceiptID != r.ID || v.AuthorizedBy != "ciso@example.com" {
		t.Fatalf("verdict = %+v, want authorized with receipt facts", v)
	}
	if !v.ScopePinned || !v.ScopeChecked {
		t.Fatalf("scope should be reported as pinned and checked: %+v", v)
	}
}

func TestCheckExpiredNotYetValidAndRevoked(t *testing.T) {
	path := filepath.Join(t.TempDir(), "authorization.jsonl")

	expired := mustReceipt(t, NewOptions{
		AuthorizedBy: "ciso@example.com",
		Targets:      []string{"example.com"},
		ValidFrom:    fixedNow().Add(-30 * 24 * time.Hour),
		ExpiresAt:    fixedNow().Add(-24 * time.Hour),
	})
	future := mustReceipt(t, NewOptions{
		AuthorizedBy: "ciso@example.com",
		Targets:      []string{"future.example.net"},
		ValidFrom:    fixedNow().Add(24 * time.Hour),
		ExpiresAt:    fixedNow().Add(48 * time.Hour),
	})
	revoked := mustReceipt(t, NewOptions{
		AuthorizedBy: "ciso@example.com",
		Targets:      []string{"revoked.example.net"},
	})
	for _, r := range []*Receipt{expired, future, revoked} {
		if _, err := AppendReceipt(path, r); err != nil {
			t.Fatal(err)
		}
	}
	rv, err := NewRevocation(revoked.ID, "ciso@example.com", "engagement closed early", fixedNow())
	if err != nil {
		t.Fatal(err)
	}
	if created, err := AppendRevocation(path, rv); err != nil || !created {
		t.Fatalf("append revocation: created=%v err=%v", created, err)
	}
	if created, err := AppendRevocation(path, rv); err != nil || created {
		t.Fatalf("revocation must be idempotent: created=%v err=%v", created, err)
	}

	log, _ := Load(path)
	checks := []struct {
		target string
		want   Status
	}{
		{"example.com", StatusExpired},
		{"future.example.net", StatusNotYetValid},
		{"revoked.example.net", StatusRevoked},
		{"unrelated.example.net", StatusTargetMismatch},
	}
	for _, c := range checks {
		v := Check(log, Request{Targets: []string{c.target}, Now: fixedNow()})
		if v.OK || v.Status != c.want {
			t.Errorf("target %q: got %s (%s), want %s", c.target, v.Status, v.Reason, c.want)
		}
	}
	if v := Check(log, Request{Targets: []string{"revoked.example.net"}, Now: fixedNow()}); !strings.Contains(v.Reason, "engagement closed early") {
		t.Errorf("revocation reason not surfaced: %s", v.Reason)
	}
}

func TestCheckScopeDriftIsNotAuthorization(t *testing.T) {
	path := filepath.Join(t.TempDir(), "authorization.jsonl")
	r := mustReceipt(t, NewOptions{
		AuthorizedBy: "ciso@example.com",
		Targets:      []string{"example.com"},
		ScopeDigest:  strings.Repeat("11", 32),
	})
	if _, err := AppendReceipt(path, r); err != nil {
		t.Fatal(err)
	}
	log, _ := Load(path)

	v := Check(log, Request{Targets: []string{"example.com"}, ScopeDigest: strings.Repeat("22", 32), Now: fixedNow()})
	if v.OK || v.Status != StatusScopeMismatch {
		t.Fatalf("verdict = %+v, want scope_mismatch", v)
	}

	// The same receipt still authorizes the scope it was written against.
	v = Check(log, Request{Targets: []string{"example.com"}, ScopeDigest: strings.Repeat("11", 32), Now: fixedNow()})
	if !v.OK {
		t.Fatalf("expected the pinned scope to authorize: %+v", v)
	}
}

func TestCheckPrefersValidReceiptAmongFailures(t *testing.T) {
	path := filepath.Join(t.TempDir(), "authorization.jsonl")
	old := mustReceipt(t, NewOptions{
		AuthorizedBy: "old@example.com",
		Targets:      []string{"example.com"},
		Now:          fixedNow().Add(-72 * time.Hour),
		ExpiresAt:    fixedNow().Add(-48 * time.Hour),
	})
	fresh := mustReceipt(t, NewOptions{
		AuthorizedBy: "new@example.com",
		Targets:      []string{"example.com"},
		Now:          fixedNow().Add(-time.Hour),
		ExpiresAt:    fixedNow().Add(48 * time.Hour),
	})
	for _, r := range []*Receipt{old, fresh} {
		if _, err := AppendReceipt(path, r); err != nil {
			t.Fatal(err)
		}
	}
	log, _ := Load(path)
	v := Check(log, Request{Targets: []string{"example.com"}, Now: fixedNow()})
	if !v.OK || v.ReceiptID != fresh.ID {
		t.Fatalf("verdict = %+v, want the fresh receipt", v)
	}

	// The newest covering receipt governs even when it has lapsed, which is what
	// a report should show.
	sel, sv := Select(log, Request{Targets: []string{"example.com"}, Now: fixedNow().Add(72 * time.Hour)})
	if sel == nil || sel.ID != fresh.ID {
		t.Fatalf("Select returned %v, want the newest covering receipt", sel)
	}
	if sv.OK || sv.Status != StatusExpired {
		t.Fatalf("Select verdict = %+v, want expired", sv)
	}
}

func TestCheckRequiresEveryTargetToBeCovered(t *testing.T) {
	path := filepath.Join(t.TempDir(), "authorization.jsonl")
	r := mustReceipt(t, NewOptions{AuthorizedBy: "ciso@example.com", Targets: []string{"example.com"}})
	if _, err := AppendReceipt(path, r); err != nil {
		t.Fatal(err)
	}
	log, _ := Load(path)
	v := Check(log, Request{Targets: []string{"example.com", "other.example.net"}, Now: fixedNow()})
	if v.OK || v.Status != StatusTargetMismatch {
		t.Fatalf("verdict = %+v, want target_mismatch for a partially covered set", v)
	}
}

func TestCheckRequiresOneReceiptForTheWholeRun(t *testing.T) {
	a := mustReceipt(t, NewOptions{AuthorizedBy: "ciso@example.com", Targets: []string{"a.example.com"}})
	b := mustReceipt(t, NewOptions{AuthorizedBy: "ciso@example.com", Targets: []string{"b.example.com"}})
	log := &Log{Receipts: []*Receipt{a, b}}
	v := Check(log, Request{Targets: []string{"a.example.com", "b.example.com"}, Now: fixedNow()})
	if v.OK || v.Status != StatusTargetMismatch {
		t.Fatalf("verdict = %+v, want target_mismatch", v)
	}
	if !strings.Contains(v.Reason, "single receipt") {
		t.Fatalf("reason should explain the single-receipt rule: %s", v.Reason)
	}
}

func TestCIDRCoverage(t *testing.T) {
	r := mustReceipt(t, NewOptions{AuthorizedBy: "ciso@example.com", Targets: []string{"10.0.0.0/16"}})
	if !covers(r, "10.0.42.7") {
		t.Fatal("10.0.42.7 should be covered by 10.0.0.0/16")
	}
	if covers(r, "10.1.0.1") {
		t.Fatal("10.1.0.1 is outside 10.0.0.0/16")
	}
	if !covers(r, "10.0.0.0/24") {
		t.Fatal("a contained CIDR should be covered")
	}
	if covers(r, "10.0.0.0/8") {
		t.Fatal("a wider CIDR must not be covered by a narrower one")
	}
}
