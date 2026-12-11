package threatmodel

import (
	"fmt"
	"strings"
	"testing"
)

func TestIdentityNormalizesTargets(t *testing.T) {
	cases := map[string]string{
		"https://App.Example.Test/login?x=1": "app.example.test",
		"http://app.example.test":            "app.example.test",
		"app.example.test:8443":              "app.example.test",
		"app.example.test/path":              "app.example.test",
		"10.0.0.0/24":                        "10.0.0.0/24",
		"HTTPS://API.Example.Test":           "api.example.test",
		"  https://x.example.test  ":         "x.example.test",
	}
	for in, want := range cases {
		if got := Identity(in); got != want {
			t.Errorf("Identity(%q) = %q, want %q", in, got, want)
		}
	}
	if Identity("") != "" {
		t.Fatalf("empty target should yield an empty identity")
	}
}

func TestNormalizeDerivesIdentityAndCanonicalizes(t *testing.T) {
	m := &Model{
		Target:  "  https://App.Example.Test/  ",
		Summary: "  A customer portal.  ",
		Assets:  []string{" api ", "api", "", "web"},
		Threats: []Threat{{
			Title:       "  Weak TLS  ",
			Likelihood:  "HIGH",
			Impact:      "Medium",
			Mitigations: []string{"disable TLS 1.0", "disable tls 1.0"},
		}},
	}
	if err := m.Normalize(); err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	if m.Identity != "app.example.test" {
		t.Fatalf("identity = %q", m.Identity)
	}
	if m.Target != "https://App.Example.Test/" || m.Summary != "A customer portal." {
		t.Fatalf("trim failed: target=%q summary=%q", m.Target, m.Summary)
	}
	if len(m.Assets) != 2 || m.Assets[0] != "api" || m.Assets[1] != "web" {
		t.Fatalf("assets not normalized/deduped: %#v", m.Assets)
	}
	th := m.Threats[0]
	if th.Title != "Weak TLS" || th.Likelihood != "high" || th.Impact != "medium" {
		t.Fatalf("threat not canonicalized: %#v", th)
	}
	if len(th.Mitigations) != 1 {
		t.Fatalf("mitigations not deduped: %#v", th.Mitigations)
	}
	if m.Version != 1 {
		t.Fatalf("version should default to 1, got %d", m.Version)
	}
}

func TestNormalizeRejectsInvalidModels(t *testing.T) {
	cases := []struct {
		name string
		edit func(*Model)
		want string
	}{
		{"no identity", func(m *Model) { m.Target = ""; m.Identity = "" }, "identity"},
		{"no summary", func(m *Model) { m.Summary = "" }, "summary"},
		{"bad likelihood", func(m *Model) { m.Threats = []Threat{{Title: "x", Likelihood: "urgent"}} }, "likelihood"},
		{"bad impact", func(m *Model) { m.Threats = []Threat{{Title: "x", Impact: "catastrophic"}} }, "impact"},
		{"untitled threat", func(m *Model) { m.Threats = []Threat{{Likelihood: "low"}} }, "title"},
		{"duplicate threat", func(m *Model) { m.Threats = []Threat{{Title: "Same"}, {Title: "same"}} }, "duplicate"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := &Model{Target: "app.example.test", Summary: "ok"}
			tc.edit(m)
			err := m.Normalize()
			if err == nil {
				t.Fatalf("expected an error")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not mention %q", err, tc.want)
			}
		})
	}
}

func TestNormalizeBoundsListItemsButRejectsTooManyThreats(t *testing.T) {
	long := strings.Repeat("a", MaxItemRunes+10)
	items := make([]string, 0, MaxListItems+5)
	for i := 0; i < MaxListItems+5; i++ {
		items = append(items, fmt.Sprintf("item-%d", i))
	}
	m := &Model{Target: "app.example.test", Summary: "ok", Assets: append([]string{long}, items...)}
	if err := m.Normalize(); err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	if len(m.Assets) != MaxListItems {
		t.Fatalf("assets not capped at %d: %d", MaxListItems, len(m.Assets))
	}
	if len([]rune(m.Assets[0])) != MaxItemRunes {
		t.Fatalf("asset not truncated to %d runes: %d", MaxItemRunes, len([]rune(m.Assets[0])))
	}

	threats := make([]Threat, 0, MaxThreats+1)
	for i := 0; i < MaxThreats+1; i++ {
		threats = append(threats, Threat{Title: fmt.Sprintf("t-%d", i)})
	}
	big := &Model{Target: "app.example.test", Summary: "ok", Threats: threats}
	if err := big.Normalize(); err == nil || !strings.Contains(err.Error(), "too many threats") {
		t.Fatalf("an over-large model should be rejected, got %v", err)
	}
}
