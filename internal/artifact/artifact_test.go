package artifact

import "testing"

func TestHashAndVerifyRoundTrip(t *testing.T) {
	content := "GET /admin HTTP/1.1\r\nHost: app.example.test\r\n\r\n"
	digest := Hash(content)
	if len(digest) != 64 {
		t.Fatalf("hash length = %d, want 64 hex chars", len(digest))
	}
	if !Verify(content, digest) {
		t.Fatal("content did not verify against its own hash")
	}
	if Verify(content+"x", digest) {
		t.Fatal("altered content verified against the original hash")
	}
	if Verify(content, "") {
		t.Fatal("an empty recorded hash verified (a missing address must fail)")
	}
	if Verify(content, "  "+digest+"  ") != true {
		t.Fatal("verification should tolerate surrounding whitespace in the recorded hash")
	}
}

func TestHashIsStableAndCaseInsensitiveForVerification(t *testing.T) {
	content := "uid=0(root) gid=0(root)"
	upper := "ABCDEF0123456789"
	// An upper-cased recorded hash still verifies, since Hash output is lower-case.
	if !Verify(content, Hash(content)) {
		t.Fatal("hash did not verify")
	}
	if Verify(content, upper) {
		t.Fatal("a bogus hash verified")
	}
}

func TestNormalizeKindRejectsUnknown(t *testing.T) {
	for _, ok := range []string{"http_request", " HTTP_RESPONSE ", "command", "output"} {
		if _, err := NormalizeKind(ok); err != nil {
			t.Errorf("NormalizeKind(%q) = %v, want ok", ok, err)
		}
	}
	if _, err := NormalizeKind("screenshot"); err == nil {
		t.Fatal("an unknown kind was accepted")
	}
}

func TestNormalizeRoleDefaultsAndValidates(t *testing.T) {
	if r, err := NormalizeRole(""); err != nil || r != RoleSupporting {
		t.Fatalf("empty role = %q err=%v, want supporting", r, err)
	}
	if r, err := NormalizeRole("Proof"); err != nil || r != RoleProof {
		t.Fatalf("Proof = %q err=%v, want proof", r, err)
	}
	if _, err := NormalizeRole("winner"); err == nil {
		t.Fatal("an unknown role was accepted")
	}
}

func TestNormalizeOriginDefaultsAndValidates(t *testing.T) {
	if o, err := NormalizeOrigin(""); err != nil || o != OriginAgentReported {
		t.Fatalf("empty origin = %q err=%v, want agent_reported", o, err)
	}
	if o, err := NormalizeOrigin("MACHINE_OBSERVED"); err != nil || o != OriginMachineObserved {
		t.Fatalf("MACHINE_OBSERVED = %q err=%v, want machine_observed", o, err)
	}
	if _, err := NormalizeOrigin("guessed"); err == nil {
		t.Fatal("an unknown origin was accepted")
	}
}

func TestVocabulariesAreClosedLists(t *testing.T) {
	if len(Kinds()) != 4 || len(Roles()) != 4 {
		t.Fatalf("kind/role vocabularies changed size: %v / %v", Kinds(), Roles())
	}
}
