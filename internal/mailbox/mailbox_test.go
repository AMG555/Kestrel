package mailbox

import (
	"strings"
	"testing"
)

func TestNormalizeDefaultsAndCanonicalizes(t *testing.T) {
	m := &Message{
		FromAgent: "  Coordinator ",
		ToAgent:   " recon ",
		Subject:   "  found something  ",
		Body:      "  check /admin  ",
		Kind:      "REQUEST",
	}
	if err := m.Normalize(); err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	if m.FromAgent != "Coordinator" || m.ToAgent != "recon" {
		t.Fatalf("names not trimmed: %+v", m)
	}
	if m.Subject != "found something" || m.Body != "check /admin" {
		t.Fatalf("free text not trimmed: %+v", m)
	}
	if m.Kind != KindRequest {
		t.Fatalf("kind = %q, want request", m.Kind)
	}
	if m.Status != StatusPending {
		t.Fatalf("status should default to pending, got %q", m.Status)
	}
}

func TestNormalizeDefaultsKindToNote(t *testing.T) {
	m := &Message{FromAgent: "a", ToAgent: "b", Body: "hi"}
	if err := m.Normalize(); err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	if m.Kind != KindNote {
		t.Fatalf("an absent kind should default to note, got %q", m.Kind)
	}
}

func TestValidateRejectsBadMessages(t *testing.T) {
	cases := []struct {
		name string
		msg  Message
		want string
	}{
		{"no sender", Message{ToAgent: "b", Body: "x", Kind: KindNote}, "sender"},
		{"no recipient", Message{FromAgent: "a", Body: "x", Kind: KindNote}, "recipient"},
		{"self send", Message{FromAgent: "a", ToAgent: "a", Body: "x", Kind: KindNote}, "own sender"},
		{"no body", Message{FromAgent: "a", ToAgent: "b", Kind: KindNote}, "body"},
		{"bad kind", Message{FromAgent: "a", ToAgent: "b", Body: "x", Kind: "shout"}, "kind"},
		{"bad status", Message{FromAgent: "a", ToAgent: "b", Body: "x", Kind: KindNote, Status: "queued"}, "status"},
		{"long sender", Message{FromAgent: strings.Repeat("a", MaxAgentNameRunes+1), ToAgent: "b", Body: "x", Kind: KindNote}, "too long"},
		{"long body", Message{FromAgent: "a", ToAgent: "b", Body: strings.Repeat("x", MaxBodyRunes+1), Kind: KindNote}, "too long"},
		{"long subject", Message{FromAgent: "a", ToAgent: "b", Body: "x", Subject: strings.Repeat("s", MaxSubjectRunes+1), Kind: KindNote}, "too long"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			msg := tc.msg
			err := Validate(&msg)
			if err == nil {
				t.Fatalf("expected an error")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not mention %q", err, tc.want)
			}
		})
	}
}

func TestNormalizeAcceptsValidMessage(t *testing.T) {
	m := &Message{FromAgent: "a", ToAgent: "b", Body: "hi", Kind: KindAlert, Status: StatusAcked}
	if err := m.Normalize(); err != nil {
		t.Fatalf("Normalize: %v", err)
	}
}

func TestKindAndStatusVocabularies(t *testing.T) {
	for _, k := range []Kind{KindRequest, KindReply, KindNote, KindAlert} {
		if !ValidKind(k) {
			t.Errorf("%q should be a valid kind", k)
		}
	}
	if ValidKind("broadcast") {
		t.Errorf("broadcast should not be a valid kind")
	}
	for _, s := range []Status{StatusPending, StatusDelivered, StatusAcked} {
		if !ValidStatus(s) {
			t.Errorf("%q should be a valid status", s)
		}
	}
	if ValidStatus("read") {
		t.Errorf("read should not be a valid status")
	}
}

func TestNilMessageIsRejected(t *testing.T) {
	if err := Validate(nil); err == nil {
		t.Fatal("Validate(nil) should fail")
	}
	var m *Message
	if err := m.Normalize(); err == nil {
		t.Fatal("(*Message)(nil).Normalize should fail")
	}
}
