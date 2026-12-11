package multiagent

import (
	"reflect"
	"testing"

	"kestrel/internal/agent"
)

func defs(names ...string) []agent.Tool {
	out := make([]agent.Tool, 0, len(names))
	for _, n := range names {
		out = append(out, agent.Tool{Type: "function", Function: agent.FunctionDefinition{Name: n}})
	}
	return out
}

func TestDelegationCeilingDisabledIsPassthrough(t *testing.T) {
	t.Parallel()
	child := defs("a", "b")
	kept, denied := delegationCeiling(false, []string{"a"}, child)
	if !reflect.DeepEqual(kept, child) || denied != nil {
		t.Fatalf("a disabled ceiling must pass tools through unchanged: kept=%v denied=%v", kept, denied)
	}
}

func TestDelegationCeilingNarrowsToParent(t *testing.T) {
	t.Parallel()
	parent := []string{"recon", "scan", "report"}
	kept, denied := delegationCeiling(true, parent, defs("scan", "exploit", "recon"))
	if got := toolDefinitionNames(kept); !reflect.DeepEqual(got, []string{"scan", "recon"}) {
		t.Fatalf("kept = %v, want [scan recon]", got)
	}
	if !reflect.DeepEqual(denied, []string{"exploit"}) {
		t.Fatalf("denied = %v, want [exploit]", denied)
	}
}

func TestDelegationCeilingUnrestrictedParentKeepsAll(t *testing.T) {
	t.Parallel()
	child := defs("a", "b", "c")
	kept, denied := delegationCeiling(true, nil, child)
	if len(kept) != 3 || len(denied) != 0 {
		t.Fatalf("an unrestricted parent must keep every child tool: kept=%v denied=%v", toolDefinitionNames(kept), denied)
	}
}

func TestDelegationCeilingChildNeverExceedsParent(t *testing.T) {
	t.Parallel()
	parent := []string{"one", "two"}
	for _, child := range [][]string{{"one"}, {"one", "two", "three"}, {"three"}, nil} {
		kept, _ := delegationCeiling(true, parent, defs(child...))
		for _, name := range toolDefinitionNames(kept) {
			if name != "one" && name != "two" {
				t.Fatalf("child %v kept %q, outside the parent ceiling", child, name)
			}
		}
	}
}
