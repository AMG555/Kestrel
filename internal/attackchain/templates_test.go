package attackchain

import (
	"testing"
)

func TestBuiltinTemplatesAreValid(t *testing.T) {
	tmpls := BuiltinTemplates()
	if len(tmpls) == 0 {
		t.Fatal("expected built-in templates")
	}
	seen := map[string]bool{}
	for _, tmpl := range tmpls {
		if tmpl.ID == "" || tmpl.Name == "" {
			t.Fatalf("template missing id/name: %+v", tmpl)
		}
		if seen[tmpl.ID] {
			t.Fatalf("duplicate template id %q", tmpl.ID)
		}
		seen[tmpl.ID] = true
		if len(tmpl.Steps) < 2 {
			t.Fatalf("template %q needs at least two steps", tmpl.ID)
		}
		if len(tmpl.Match.Types) == 0 && len(tmpl.Match.TitleContains) == 0 {
			t.Fatalf("template %q has no match needles and would never apply", tmpl.ID)
		}
		for i, step := range tmpl.Steps {
			if step.ID == "" || step.Type == "" {
				t.Fatalf("template %q step %d missing id/type: %+v", tmpl.ID, i, step)
			}
			switch step.Type {
			case StepTypeTarget, StepTypeTool, StepTypeVulnerability, StepTypeExploit:
			default:
				t.Fatalf("template %q step %q has unknown type %q", tmpl.ID, step.ID, step.Type)
			}
			if step.EdgeType != "" {
				switch step.EdgeType {
				case EdgeLeadsTo, EdgeExploits, EdgeEnables, EdgeDependsOn:
				default:
					t.Fatalf("template %q step %q has unknown edge type %q", tmpl.ID, step.ID, step.EdgeType)
				}
			}
		}
	}
}

func TestInstantiateIsDeterministicAndWellFormed(t *testing.T) {
	tmpl, ok := FindTemplate("sql-injection")
	if !ok {
		t.Fatal("sql-injection template not found")
	}

	n1, e1 := tmpl.Instantiate("SQL injection in /item")
	n2, e2 := tmpl.Instantiate("SQL injection in /item")

	if len(n1) != len(tmpl.Steps) {
		t.Fatalf("expected %d nodes, got %d", len(tmpl.Steps), len(n1))
	}
	if len(e1) != len(tmpl.Steps)-1 {
		t.Fatalf("expected %d edges, got %d", len(tmpl.Steps)-1, len(e1))
	}

	// Determinism: same template + same seed => identical output.
	for i := range n1 {
		if n1[i].ID != n2[i].ID || n1[i].Label != n2[i].Label {
			t.Fatalf("instantiation not deterministic at node %d: %+v vs %+v", i, n1[i], n2[i])
		}
	}
	for i := range e1 {
		if e1[i] != e2[i] {
			t.Fatalf("edges not deterministic at %d: %+v vs %+v", i, e1[i], e2[i])
		}
	}

	// Every edge must reference existing nodes, and the graph must be a path.
	nodeIDs := map[string]bool{}
	for _, n := range n1 {
		if nodeIDs[n.ID] {
			t.Fatalf("duplicate node id %q", n.ID)
		}
		nodeIDs[n.ID] = true
	}
	for _, e := range e1 {
		if !nodeIDs[e.Source] || !nodeIDs[e.Target] {
			t.Fatalf("edge references missing node: %+v", e)
		}
		if e.Source == e.Target {
			t.Fatalf("self edge: %+v", e)
		}
	}

	// The finding step is seeded with the caller's label.
	found := false
	for _, n := range n1 {
		if n.Metadata["step"] == "finding" {
			found = true
			if n.Label != "SQL injection in /item" {
				t.Fatalf("finding label not seeded: %q", n.Label)
			}
		}
	}
	if !found {
		t.Fatal("expected a finding step")
	}
}

func TestBuiltinTemplatesIncludeVerificationCheckpoint(t *testing.T) {
	for _, tmpl := range BuiltinTemplates() {
		verified := false
		for _, step := range tmpl.Steps {
			if step.Verified {
				verified = true
				break
			}
		}
		if !verified {
			t.Fatalf("template %q has no verification checkpoint; every template must reserve a non-LLM proof step", tmpl.ID)
		}
	}
}

func TestMatchTemplates(t *testing.T) {
	// Type needle.
	if got := MatchTemplates("CWE-89", ""); len(got) == 0 || got[0].ID != "sql-injection" {
		t.Fatalf("expected sql-injection first for CWE-89, got %+v", got)
	}
	// Title needle.
	got := MatchTemplates("", "Reflected Cross-Site Scripting in search")
	if len(got) == 0 || got[0].ID != "cross-site-scripting" {
		t.Fatalf("expected cross-site-scripting first, got %+v", got)
	}
	// Blank finding never matches.
	if got := MatchTemplates("", ""); got != nil {
		t.Fatalf("blank finding should match nothing, got %+v", got)
	}
	// Unrelated finding matches nothing.
	if got := MatchTemplates("informational", "TLS certificate expires soon"); len(got) != 0 {
		t.Fatalf("unrelated finding should match nothing, got %+v", got)
	}
}

func TestMatchTemplatesSpecificityOrdering(t *testing.T) {
	// A title containing both a type needle and a title needle should rank the
	// more specific template (higher combined score) first and stay stable.
	got := MatchTemplates("ssrf", "Server-Side Request Forgery via image URL")
	if len(got) == 0 || got[0].ID != "ssrf" {
		t.Fatalf("expected ssrf first, got %+v", got)
	}
}

func TestFindTemplateUnknown(t *testing.T) {
	if _, ok := FindTemplate("does-not-exist"); ok {
		t.Fatal("expected unknown template to be reported as not found")
	}
}

func TestBuiltinTemplatesReturnsCopy(t *testing.T) {
	a := BuiltinTemplates()
	a[0].ID = "mutated"
	a[0].Steps[0].Label = "mutated"
	b := BuiltinTemplates()
	if b[0].ID == "mutated" || b[0].Steps[0].Label == "mutated" {
		t.Fatal("BuiltinTemplates leaked internal state; callers can mutate the shipped set")
	}
}
