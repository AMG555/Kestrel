package playbook

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"kestrel/internal/workflow"
)

// TestEveryPresetValidatesWithTheEngine pins the contract that matters most: a
// shipped preset must be a graph the workflow engine accepts, so an install can
// never seed a definition that would not compile.
func TestEveryPresetValidatesWithTheEngine(t *testing.T) {
	presets := All()
	if len(presets) == 0 {
		t.Fatal("no presets shipped")
	}
	seen := map[string]bool{}
	for _, p := range presets {
		if p.Name == "" || p.Title == "" || p.Description == "" {
			t.Fatalf("preset %q is missing metadata: %+v", p.Name, p)
		}
		if seen[p.Name] {
			t.Fatalf("duplicate preset name %q", p.Name)
		}
		seen[p.Name] = true
		if !json.Valid([]byte(p.Graph)) {
			t.Fatalf("preset %q graph is not valid JSON", p.Name)
		}
		if err := workflow.ValidateGraphJSON(context.Background(), p.Graph); err != nil {
			t.Fatalf("preset %q is not a valid workflow graph: %v", p.Name, err)
		}
	}
}

// TestPresetsDryRun proves each preset is not only well-formed but executable by
// the engine's dry run.
func TestPresetsDryRun(t *testing.T) {
	for _, p := range All() {
		res, err := workflow.DryRunGraphJSON(context.Background(), p.Graph, map[string]any{"message": "target: https://app.example.test"})
		if err != nil {
			t.Fatalf("preset %q dry-run failed: %v", p.Name, err)
		}
		if len(res.Executed) == 0 {
			t.Fatalf("preset %q dry-run executed no nodes", p.Name)
		}
	}
}

func TestGetIsNameTolerant(t *testing.T) {
	p, ok := Get("QUICK-RECON")
	if !ok {
		t.Fatal("case-insensitive lookup failed")
	}
	if p.Name != "quick-recon" {
		t.Fatalf("got %q, want quick-recon", p.Name)
	}
	if p2, ok := Get("playbook-quick-recon"); !ok || p2.Name != p.Name {
		t.Fatalf("prefixed lookup failed: %+v ok=%v", p2, ok)
	}
	if _, ok := Get("does-not-exist"); ok {
		t.Fatal("unknown preset reported as found")
	}
	if ID("Quick-Recon") != "playbook-quick-recon" {
		t.Fatalf("ID = %q", ID("Quick-Recon"))
	}
}

func TestNamesAreSortedAndUnique(t *testing.T) {
	names := Names()
	for i := 1; i < len(names); i++ {
		if names[i-1] >= names[i] {
			t.Fatalf("names not strictly sorted: %v", names)
		}
	}
}

// TestPresetToolNodesNameRealTools guards against a preset drifting to a tool
// name that does not exist: every tool node must reference a known MCP tool.
func TestPresetToolNodesNameRealTools(t *testing.T) {
	for _, p := range All() {
		var g struct {
			Nodes []struct {
				ID     string         `json:"id"`
				Type   string         `json:"type"`
				Config map[string]any `json:"config"`
			} `json:"nodes"`
		}
		if err := json.Unmarshal([]byte(p.Graph), &g); err != nil {
			t.Fatalf("preset %q: %v", p.Name, err)
		}
		for _, n := range g.Nodes {
			if !strings.EqualFold(strings.TrimSpace(n.Type), "tool") {
				continue
			}
			name, _ := n.Config["tool_name"].(string)
			if name == "" {
				t.Fatalf("preset %q tool node %q has no tool_name", p.Name, n.ID)
			}
			if !isLikelyBuiltinToolName(name) {
				t.Fatalf("preset %q tool node %q references unknown tool %q", p.Name, n.ID, name)
			}
		}
	}
}

// isLikelyBuiltinToolName is a conservative name check kept local so the preset
// test does not depend on the whole MCP tool registry.
func isLikelyBuiltinToolName(name string) bool {
	switch name {
	case "list_vulnerabilities", "get_vulnerability", "record_vulnerability",
		"list_project_facts", "search_knowledge_base", "dedupe_findings", "confirm_finding":
		return true
	default:
		return false
	}
}
