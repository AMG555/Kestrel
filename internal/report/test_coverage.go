package report

import (
	"strings"

	"kestrel/internal/database"
	"kestrel/internal/mcp"
	"kestrel/internal/testcoverage"
)

// buildTestCoverageLedger projects the persisted agent-reported coverage
// entries into the canonical report and computes the machine-observed
// reconciliation block. The ledger carries agent_reported provenance; the
// machine counts come only from recorded executions and findings, so a claim
// can never turn into machine-observed proof by being printed next to it.
func buildTestCoverageLedger(entries []*testcoverage.Entry, vulns []*database.Vulnerability, execs []*mcp.ToolExecution) *testcoverage.Ledger {
	if len(entries) == 0 {
		return nil
	}
	refs := make([]testcoverage.FindingRef, 0, len(vulns))
	for _, v := range vulns {
		if v == nil || strings.TrimSpace(v.ID) == "" {
			continue
		}
		refs = append(refs, testcoverage.FindingRef{
			ID:       v.ID,
			Title:    v.Title,
			Severity: v.Severity,
		})
	}
	return testcoverage.BuildLedger(entries, testcoverage.ReconcileInput{
		Findings:              refs,
		MachineToolExecutions: countMachineExecutions(execs),
	})
}

// countMachineExecutions counts recorded tool executions that actually ran
// against target state, excluding bookkeeping calls and calls that never ran
// because they were blocked, cancelled, queued or orphaned.
func countMachineExecutions(execs []*mcp.ToolExecution) int {
	n := 0
	for _, e := range execs {
		if e == nil {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(e.Status)) {
		case mcp.ToolExecutionStatusBlocked, mcp.ToolExecutionStatusCancelled,
			mcp.ToolExecutionStatusQueued, mcp.ToolExecutionStatusOrphaned:
			continue
		}
		if testcoverage.IsBookkeepingToolName(e.ToolName) {
			continue
		}
		n++
	}
	return n
}
