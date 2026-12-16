package loopguard

import (
	"strings"
	"testing"
)

func TestRepeatedReadIsRefusedAfterThreshold(t *testing.T) {
	tracker := New(3)
	args := map[string]interface{}{"url": "https://app.example.test/search?q=1"}

	for i := 1; i <= 3; i++ {
		if block, repeats := tracker.Before("conv", "http_request", args); block {
			t.Fatalf("call %d blocked early (repeats %d)", i, repeats)
		}
		if got := tracker.After("conv", "http_request", args, "same body"); got != i {
			t.Fatalf("repeats after call %d = %d, want %d", i, got, i)
		}
	}
	block, repeats := tracker.Before("conv", "http_request", args)
	if !block || repeats != 3 {
		t.Fatalf("fourth identical call = (block %v, repeats %d), want (true, 3)", block, repeats)
	}
	msg := MessageFor("http_request", repeats)
	if !strings.Contains(msg, "not executed") || !strings.Contains(msg, "http_request") {
		t.Errorf("message is not actionable: %q", msg)
	}
}

func TestDifferentResponseBreaksTheStreak(t *testing.T) {
	tracker := New(3)
	args := map[string]interface{}{"url": "https://app.example.test/"}

	tracker.After("conv", "http_request", args, "one")
	tracker.After("conv", "http_request", args, "one")
	if got := tracker.After("conv", "http_request", args, "two"); got != 1 {
		t.Fatalf("repeats after a changed response = %d, want 1", got)
	}
	if block, _ := tracker.Before("conv", "http_request", args); block {
		t.Fatal("a changed response must reset the streak")
	}
}

func TestWritesAreNeverBlocked(t *testing.T) {
	tracker := New(2)
	args := map[string]interface{}{"method": "POST", "url": "https://app.example.test/api/basket", "body": "{}"}
	for i := 0; i < 5; i++ {
		tracker.After("conv", "http_request", args, "created")
	}
	if block, _ := tracker.Before("conv", "http_request", args); block {
		t.Fatal("a write must not be treated as an already-answered read")
	}
}

func TestScopesAndSignaturesAreIsolated(t *testing.T) {
	tracker := New(2)
	args := map[string]interface{}{"path": "/admin"}
	tracker.After("conv-a", "get_asset", args, "same")
	tracker.After("conv-a", "get_asset", args, "same")
	if block, _ := tracker.Before("conv-b", "get_asset", args); block {
		t.Fatal("one conversation's streak leaked into another")
	}
	other := map[string]interface{}{"path": "/login"}
	if block, _ := tracker.Before("conv-a", "get_asset", other); block {
		t.Fatal("a different argument must be a different call")
	}
}

func TestDisabledTrackerDoesNothing(t *testing.T) {
	if New(1) != nil || New(0) != nil {
		t.Fatal("a threshold below two must disable the guard")
	}
	var tracker *Tracker
	tracker.After("conv", "get_asset", nil, "x")
	if block, _ := tracker.Before("conv", "get_asset", nil); block {
		t.Fatal("a nil tracker must never block")
	}
}

func TestSignatureIgnoresKeyOrder(t *testing.T) {
	a := Signature("http_request", map[string]interface{}{"url": "u", "method": "GET", "headers": map[string]interface{}{"a": "1", "b": "2"}})
	b := Signature("http_request", map[string]interface{}{"headers": map[string]interface{}{"b": "2", "a": "1"}, "method": "GET", "url": "u"})
	if a != b {
		t.Fatal("key order changed the signature")
	}
	if a == Signature("http_request", map[string]interface{}{"url": "v", "method": "GET"}) {
		t.Fatal("different arguments produced the same signature")
	}
}

func TestReadOnlyClassification(t *testing.T) {
	if !ReadOnly("get_asset", nil) || !ReadOnly("list_vulnerabilities", nil) || !ReadOnly("browser_snapshot", nil) {
		t.Error("read tools were not classified as read-only")
	}
	if ReadOnly("record_vulnerability", nil) || ReadOnly("delete_asset", nil) || ReadOnly("manage_webshell_exec", nil) {
		t.Error("a mutating tool was classified as read-only")
	}
	if !ReadOnly("http_request", map[string]interface{}{"method": "get"}) {
		t.Error("a GET is a read")
	}
	if ReadOnly("http_request", map[string]interface{}{"method": "DELETE"}) {
		t.Error("a DELETE is not a read")
	}
}
