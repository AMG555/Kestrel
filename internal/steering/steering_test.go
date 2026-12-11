package steering

import (
	"strings"
	"testing"
)

func TestNormalizeDefaultsKindActorAndStatus(t *testing.T) {
	d := &Directive{Text: "  keep the request rate low  "}
	if err := d.Normalize(); err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	if d.Kind != KindNote || d.Status != StatusPending || d.Actor != "operator" {
		t.Fatalf("defaults = %+v", d)
	}
	if d.Text != "keep the request rate low" {
		t.Fatalf("text not trimmed: %q", d.Text)
	}
}

func TestValidateRequiresTargetOrText(t *testing.T) {
	cases := []struct {
		name string
		d    *Directive
		want string
	}{
		{"focus without target", &Directive{Kind: KindFocus, Status: StatusPending}, "requires a target"},
		{"exclude without target", &Directive{Kind: KindExclude, Status: StatusPending}, "requires a target"},
		{"note without text", &Directive{Kind: KindNote, Status: StatusPending}, "requires text"},
		{"bad kind", &Directive{Kind: "allow", Text: "x", Status: StatusPending}, "invalid steering kind"},
		{"bad status", &Directive{Kind: KindNote, Text: "x", Status: "expired"}, "invalid steering status"},
		{"long target", &Directive{Kind: KindFocus, Target: strings.Repeat("a", MaxTargetRunes+1), Status: StatusPending}, "target is too long"},
		{"long text", &Directive{Kind: KindNote, Text: strings.Repeat("a", MaxTextRunes+1), Status: StatusPending}, "text is too long"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := Validate(tc.d)
			if err == nil {
				t.Fatalf("expected an error")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not mention %q", err, tc.want)
			}
		})
	}
	if err := Validate(nil); err == nil {
		t.Fatal("validating nil should fail")
	}
}

// TestSteeringCannotWidenScope pins the closed vocabulary: steering is
// additive-only by construction, so a future edit cannot quietly add a kind that
// grants a target or a capability.
func TestSteeringCannotWidenScope(t *testing.T) {
	for _, forbidden := range []Kind{"allow", "grant", "widen", "permit", "authorize", "enable", "scope_add", "unrestrict"} {
		if ValidKind(forbidden) {
			t.Fatalf("kind %q must never be valid: steering may only narrow or prioritize", forbidden)
		}
	}
	for _, ok := range []Kind{KindFocus, KindExclude, KindNote} {
		if !ValidKind(ok) {
			t.Fatalf("kind %q should be valid", ok)
		}
	}
}

func TestNormalizeLowercasesKindAndStatus(t *testing.T) {
	d := &Directive{Kind: "  FOCUS ", Target: "auth", Status: "DELIVERED"}
	if err := d.Normalize(); err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	if d.Kind != KindFocus || d.Status != StatusDelivered {
		t.Fatalf("not canonicalized: %+v", d)
	}
}

func TestSummaryAndRender(t *testing.T) {
	if got := (&Directive{Kind: KindFocus, Target: "auth"}).Summary(); got != "focus: auth" {
		t.Fatalf("focus summary = %q", got)
	}
	if got := (&Directive{Kind: KindExclude, Target: "/admin"}).Summary(); got != "exclude: /admin" {
		t.Fatalf("exclude summary = %q", got)
	}
	if got := (&Directive{Kind: KindNote, Text: "slow down"}).Summary(); got != "note: slow down" {
		t.Fatalf("note summary = %q", got)
	}
	if Render(nil) != "" {
		t.Fatal("rendering nothing should be empty")
	}

	block := Render([]*Directive{
		{Kind: KindFocus, Target: "https://app.example.com/login", Text: "deep dive", Actor: "alice"},
		{Kind: KindExclude, Target: "/admin brute force", Actor: "operator"},
		{Kind: KindNote, Text: "keep request rate low", Actor: "operator"},
	})
	for _, want := range []string{
		"Operator steering",
		"can only narrow or prioritize",
		"prioritize: https://app.example.com/login (deep dive) [from alice]",
		"avoid: /admin brute force [from operator]",
		"note: keep request rate low [from operator]",
	} {
		if !strings.Contains(block, want) {
			t.Fatalf("render missing %q:\n%s", want, block)
		}
	}
}

func TestRenderBoundsDirectiveCount(t *testing.T) {
	directives := make([]*Directive, 0, MaxDirectives+10)
	for i := 0; i < MaxDirectives+10; i++ {
		directives = append(directives, &Directive{Kind: KindNote, Text: "n", Actor: "operator"})
	}
	block := Render(directives)
	if got := strings.Count(block, "\n- note:"); got != MaxDirectives {
		t.Fatalf("rendered %d directives, want %d", got, MaxDirectives)
	}
}
