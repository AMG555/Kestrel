package multiagent

import (
	"strings"

	"kestrel/internal/agent"
	"kestrel/internal/capability"
)

// delegationCeiling computes the tool set a delegated agent may hold from the
// primary agent's own tool set. When enforcement is off it returns the parent set
// unchanged (no ceiling). When on, the child is narrowed to the parent: an
// unrestricted parent grants everything, a bounded child request is intersected
// with the parent, and a child that asks for nothing specific is bounded to the
// parent's own tools. denied lists the requested tools the ceiling removed.
func delegationCeiling(enforce bool, parentToolNames []string, childTools []agent.Tool) (kept []agent.Tool, denied []string) {
	if !enforce {
		return childTools, nil
	}
	parent := capability.NewSet(parentToolNames)
	requested := toolDefinitionNames(childTools)
	granted, denied := capability.Clamp(parent, requested)

	allowed := make(map[string]struct{}, len(granted))
	for _, name := range granted {
		allowed[name] = struct{}{}
	}
	kept = make([]agent.Tool, 0, len(childTools))
	for _, t := range childTools {
		if _, ok := allowed[strings.TrimSpace(t.Function.Name)]; ok {
			kept = append(kept, t)
		}
	}
	return kept, denied
}

// toolDefinitionNames returns the non-empty tool names of a definition slice, in
// order and with duplicates preserved.
func toolDefinitionNames(defs []agent.Tool) []string {
	names := make([]string, 0, len(defs))
	for _, d := range defs {
		if n := strings.TrimSpace(d.Function.Name); n != "" {
			names = append(names, n)
		}
	}
	return names
}
