package runstate

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// Provenance records how a coverage observation was obtained. Machine-observed
// evidence is stronger than an agent's self-report; keeping them distinct lets a
// reader weight the completeness claim.
type Provenance string

const (
	// MachineObserved is derived from recorded execution state (tool runs, exit
	// codes, scope checks).
	MachineObserved Provenance = "machine_observed"
	// AgentReported is an agent's own statement, which is weaker evidence.
	AgentReported Provenance = "agent_reported"
)

// normalizeProvenance maps anything unrecognized to the weaker AgentReported,
// so an unknown source can never masquerade as machine-observed evidence.
func normalizeProvenance(p Provenance) Provenance {
	switch p {
	case MachineObserved, AgentReported:
		return p
	default:
		return AgentReported
	}
}

// CoverageEntry records whether a single test surface was exercised.
type CoverageEntry struct {
	Surface    string     `json:"surface"`
	Tested     bool       `json:"tested"`
	Provenance Provenance `json:"provenance"`
	Detail     string     `json:"detail,omitempty"`
	// Observations is the number of recordings merged into this entry.
	Observations int `json:"observations,omitempty"`
}

// Coverage is the coverage ledger: the recorded negative space of a run — what
// was exercised and what was not. The zero value is not usable; call
// NewCoverage.
type Coverage struct {
	entries map[string]CoverageEntry
}

// NewCoverage returns an empty ledger.
func NewCoverage() *Coverage {
	return &Coverage{entries: make(map[string]CoverageEntry)}
}

// Record merges one observation about surface into the ledger. Recording the
// same surface again ORs the tested flag (once tested, always tested), upgrades
// provenance to the stronger of the two (machine_observed wins) and sums
// observations. Blank surfaces are ignored.
func (c *Coverage) Record(surface string, tested bool, prov Provenance, detail string) {
	if c == nil {
		return
	}
	key := sanitize(surface, 120)
	if key == "" {
		return
	}
	prov = normalizeProvenance(prov)
	detail = sanitize(detail, maxDetailRunes)
	if c.entries == nil {
		c.entries = make(map[string]CoverageEntry)
	}
	e, ok := c.entries[key]
	if !ok {
		c.entries[key] = CoverageEntry{
			Surface:      key,
			Tested:       tested,
			Provenance:   prov,
			Detail:       detail,
			Observations: 1,
		}
		return
	}
	e.Observations++
	if tested {
		e.Tested = true
	}
	if prov == MachineObserved {
		e.Provenance = MachineObserved
	}
	if detail != "" {
		e.Detail = detail
	}
	c.entries[key] = e
}

// Entries returns every entry, sorted by surface name.
func (c *Coverage) Entries() []CoverageEntry {
	if c == nil || len(c.entries) == 0 {
		return nil
	}
	out := make([]CoverageEntry, 0, len(c.entries))
	for _, e := range c.entries {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Surface < out[j].Surface })
	return out
}

// Gaps returns only the untested surfaces (the negative space), sorted.
func (c *Coverage) Gaps() []CoverageEntry {
	if c == nil {
		return nil
	}
	var out []CoverageEntry
	for _, e := range c.Entries() {
		if !e.Tested {
			out = append(out, e)
		}
	}
	return out
}

// Empty reports whether the ledger has no entries.
func (c *Coverage) Empty() bool {
	return c == nil || len(c.entries) == 0
}

// TestedCount returns how many surfaces were exercised.
func (c *Coverage) TestedCount() int {
	if c == nil {
		return 0
	}
	n := 0
	for _, e := range c.entries {
		if e.Tested {
			n++
		}
	}
	return n
}

// UntestedCount returns how many recorded surfaces were not exercised.
func (c *Coverage) UntestedCount() int {
	if c == nil {
		return 0
	}
	n := 0
	for _, e := range c.entries {
		if !e.Tested {
			n++
		}
	}
	return n
}

// Summary is a one-line, client-safe description of coverage.
func (c *Coverage) Summary() string {
	if c == nil || c.Empty() {
		return "No coverage surfaces were recorded."
	}
	return "Coverage: " + itoa(c.TestedCount()) + " tested, " + itoa(c.UntestedCount()) + " untested of " + itoa(c.TestedCount()+c.UntestedCount()) + " recorded surface(s)."
}

// Map returns a JSON-serializable view of the ledger for run properties.
func (c *Coverage) Map() map[string]interface{} {
	if c == nil {
		return nil
	}
	return map[string]interface{}{
		"summary":  c.Summary(),
		"tested":   c.TestedCount(),
		"untested": c.UntestedCount(),
		"entries":  c.Entries(),
		"gaps":     c.Gaps(),
	}
}

// CoverageFromMap rebuilds a ledger from its Map view, so a report document
// round-tripped through JSON can be re-rendered without the original in-memory
// record. An entry with a blank surface is skipped; unrecognized provenance
// degrades to the weaker agent-reported value (see normalizeProvenance), so a
// tampered document can never be read as stronger than machine-observed. A nil
// map yields a nil ledger.
func CoverageFromMap(m map[string]interface{}) (*Coverage, error) {
	if m == nil {
		return nil, nil
	}
	c := NewCoverage()
	raw, ok := m["entries"]
	if !ok || raw == nil {
		return c, nil
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return nil, fmt.Errorf("coverage entries: %w", err)
	}
	var entries []CoverageEntry
	if err := json.Unmarshal(b, &entries); err != nil {
		return nil, fmt.Errorf("coverage entries: %w", err)
	}
	for _, e := range entries {
		if strings.TrimSpace(e.Surface) == "" {
			continue
		}
		e.Provenance = normalizeProvenance(e.Provenance)
		c.entries[e.Surface] = e
	}
	return c, nil
}
