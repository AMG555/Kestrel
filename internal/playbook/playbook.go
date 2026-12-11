// Package playbook ships named presets over Kestrel's workflow engine.
//
// The workflow engine can run an arbitrary user-defined node graph, but an
// operator who wants a common job — a quick recon pass, a web assessment, a
// digest of the findings so far, a re-test of what was fixed — otherwise has to
// author the graph from scratch each time. A playbook is a named, built-in graph
// for one of those jobs, with the agent instructions and tool calls already
// wired.
//
// The presets are plain data: each is the graph JSON the engine already accepts,
// so `kestrel playbook install` writes one into the workflow-definition store
// (idempotently) and the engine runs it exactly like any other definition. They
// are validated by the engine's own graph validator in the package tests and at
// install time, so a preset that would not compile can never be seeded.
package playbook

import (
	"sort"
	"strings"
)

// Preset is one named, built-in workflow graph.
type Preset struct {
	// Name is the stable, lower-case preset name used on the command line.
	Name string
	// Title is a human-readable name for listings.
	Title string
	// Description explains the job the graph performs.
	Description string
	// Tags are coarse categories (recon, web, triage, retest).
	Tags []string
	// Graph is the workflow graph JSON the engine accepts.
	Graph string
}

// ID is the workflow-definition id under which a preset is installed. The
// `playbook-` prefix keeps presets distinguishable from operator-authored
// definitions.
func ID(name string) string { return "playbook-" + normalizeName(name) }

// Names lists the preset names in sorted order.
func Names() []string {
	all := All()
	out := make([]string, 0, len(all))
	for _, p := range all {
		out = append(out, p.Name)
	}
	return out
}

// Get returns the preset with the given name. The lookup is case-insensitive and
// accepts an optional `playbook-` prefix.
func Get(name string) (Preset, bool) {
	want := normalizeName(name)
	for _, p := range presets {
		if p.Name == want {
			return p, true
		}
	}
	return Preset{}, false
}

// All returns every preset, ordered by name.
func All() []Preset {
	out := make([]Preset, len(presets))
	copy(out, presets)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func normalizeName(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	return strings.TrimPrefix(name, "playbook-")
}

// presets is the built-in registry. Order here is irrelevant; All sorts by name.
var presets = []Preset{
	{
		Name:        "quick-recon",
		Title:       "Quick Recon",
		Description: "One agent pass that maps the in-scope target's reachable surface and records what it found, without attempting exploitation.",
		Tags:        []string{"recon"},
		Graph: `{
  "nodes": [
    {"id": "start-1", "type": "start", "label": "Start", "position": {"x": 0, "y": 0}, "config": {}},
    {"id": "recon", "type": "agent", "label": "Recon", "position": {"x": 0, "y": 100}, "config": {
      "agent_mode": "eino_single",
      "instruction": "Map the in-scope target's reachable surface: enumerate hosts, endpoints, technologies and authentication boundaries. Record every discovered asset as a project fact and do not attempt exploitation. Finish with a concise recon summary that names the coverage gaps you could not assess.",
      "output_key": "recon"
    }},
    {"id": "out", "type": "output", "label": "Recon summary", "position": {"x": 0, "y": 220}, "config": {
      "output_key": "result",
      "source_binding": {"from": "recon", "field": "output"}
    }}
  ],
  "edges": [
    {"id": "e1", "source": "start-1", "target": "recon"},
    {"id": "e2", "source": "recon", "target": "out"}
  ],
  "config": {"schema_version": 1}
}`,
	},
	{
		Name:        "web-assessment",
		Title:       "Web Application Assessment",
		Description: "Recon, then a vulnerability probe, then a verification pass: nothing is reported until a candidate is demonstrated, and the run ends with a coverage summary.",
		Tags:        []string{"web", "assessment"},
		Graph: `{
  "nodes": [
    {"id": "start-1", "type": "start", "label": "Start", "position": {"x": 0, "y": 0}, "config": {}},
    {"id": "recon", "type": "agent", "label": "Recon", "position": {"x": 0, "y": 100}, "config": {
      "agent_mode": "eino_single",
      "instruction": "Map the in-scope web application: endpoints, parameters, authentication flows and input surfaces. Record the surface as project facts. Do not test yet.",
      "output_key": "recon"
    }},
    {"id": "probe", "type": "agent", "label": "Probe", "position": {"x": 0, "y": 220}, "config": {
      "agent_mode": "eino_single",
      "instruction": "Using the recon surface, test the in-scope application for vulnerabilities. For each candidate, capture the raw request/response as evidence and record it as a suspected finding with a reproduction. Prefer depth over breadth on the highest-risk surfaces.",
      "output_key": "probe"
    }},
    {"id": "verify", "type": "agent", "label": "Verify", "position": {"x": 0, "y": 340}, "config": {
      "agent_mode": "eino_single",
      "instruction": "For every suspected finding from the probe, run the non-LLM verification oracle and record only the ones you can demonstrate. Downgrade or annotate anything left inconclusive rather than dropping it, and finish with a coverage summary that names what was and was not tested.",
      "output_key": "verify"
    }},
    {"id": "out", "type": "output", "label": "Assessment summary", "position": {"x": 0, "y": 460}, "config": {
      "output_key": "result",
      "source_binding": {"from": "verify", "field": "output"}
    }}
  ],
  "edges": [
    {"id": "e1", "source": "start-1", "target": "recon"},
    {"id": "e2", "source": "recon", "target": "probe"},
    {"id": "e3", "source": "probe", "target": "verify"},
    {"id": "e4", "source": "verify", "target": "out"}
  ],
  "config": {"schema_version": 1}
}`,
	},
	{
		Name:        "findings-digest",
		Title:       "Findings Digest",
		Description: "A pure tool job: list the project's recorded findings and emit them as the run output, for a status check or a report hand-off.",
		Tags:        []string{"triage", "report"},
		Graph: `{
  "nodes": [
    {"id": "start-1", "type": "start", "label": "Start", "position": {"x": 0, "y": 0}, "config": {}},
    {"id": "findings", "type": "tool", "label": "List findings", "position": {"x": 0, "y": 100}, "config": {
      "tool_name": "list_vulnerabilities",
      "arguments": "{}",
      "timeout_seconds": "30"
    }},
    {"id": "out", "type": "output", "label": "Findings", "position": {"x": 0, "y": 220}, "config": {
      "output_key": "result",
      "source_binding": {"from": "findings", "field": "output"}
    }}
  ],
  "edges": [
    {"id": "e1", "source": "start-1", "target": "findings"},
    {"id": "e2", "source": "findings", "target": "out"}
  ],
  "config": {"schema_version": 1}
}`,
	},
	{
		Name:        "regression-retest",
		Title:       "Regression Re-test",
		Description: "Re-test a previously reported finding and branch on the outcome: still vulnerable goes to a reopen step, fixed ends the run.",
		Tags:        []string{"retest"},
		Graph: `{
  "nodes": [
    {"id": "start-1", "type": "start", "label": "Start", "position": {"x": 0, "y": 0}, "config": {}},
    {"id": "retest", "type": "agent", "label": "Re-test", "position": {"x": 0, "y": 100}, "config": {
      "agent_mode": "eino_single",
      "instruction": "Re-run the recorded reproduction for the finding named in the input against the current in-scope target and judge whether it is still exploitable. Record the observed result as a verification verdict (verified, refuted or inconclusive) and state plainly in your final message whether the finding is still vulnerable.",
      "output_key": "retest"
    }},
    {"id": "cond", "type": "condition", "label": "Still vulnerable?", "position": {"x": 0, "y": 220}, "config": {
      "expression": "{{retest.output}} contains vulnerable"
    }},
    {"id": "reopen", "type": "agent", "label": "Reopen", "position": {"x": -120, "y": 340}, "config": {
      "agent_mode": "eino_single",
      "instruction": "The finding is still exploitable. Reopen it with the fresh evidence and reproduction, and note that it survived a re-test.",
      "output_key": "reopen"
    }},
    {"id": "out-yes", "type": "output", "label": "Reopened", "position": {"x": -120, "y": 460}, "config": {
      "output_key": "result",
      "source_binding": {"from": "reopen", "field": "output"}
    }},
    {"id": "out-no", "type": "output", "label": "Closed", "position": {"x": 120, "y": 340}, "config": {
      "output_key": "result",
      "static_value": "The finding did not reproduce on re-test."
    }}
  ],
  "edges": [
    {"id": "e1", "source": "start-1", "target": "retest"},
    {"id": "e2", "source": "retest", "target": "cond"},
    {"id": "e3", "source": "cond", "target": "reopen", "label": "yes"},
    {"id": "e4", "source": "cond", "target": "out-no", "label": "no"},
    {"id": "e5", "source": "reopen", "target": "out-yes"}
  ],
  "config": {"schema_version": 1}
}`,
	},
}
