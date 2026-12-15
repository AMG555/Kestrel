package webhook

import (
	"strings"
	"testing"
)

func TestSignAndVerify(t *testing.T) {
	body := []byte(`{"event":"run.completed"}`)
	sig := Sign("topsecret", body)
	if !strings.HasPrefix(sig, "sha256=") || len(sig) != len("sha256=")+64 {
		t.Fatalf("Sign produced %q", sig)
	}
	if !Verify("topsecret", body, sig) {
		t.Fatal("a valid signature did not verify")
	}
	if Verify("topsecret", []byte(`{"event":"run.failed"}`), sig) {
		t.Fatal("a signature verified a different body")
	}
	if Verify("wrong", body, sig) {
		t.Fatal("a signature verified under the wrong secret")
	}
	if Verify("topsecret", body, "sha256=deadbeef") {
		t.Fatal("a bogus signature verified")
	}
	if Sign("", body) != "" {
		t.Fatal("an empty secret must produce no signature")
	}
	if Verify("", body, sig) {
		t.Fatal("an empty secret must never verify")
	}
	if Verify("topsecret", body, "") {
		t.Fatal("a missing signature must never verify")
	}
}
