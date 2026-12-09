package report

import (
	"strconv"
	"strings"

	"kestrel/internal/mcp"
	"kestrel/internal/runstate"
)

// BuildAssessment derives assessment completeness from recorded tool executions.
// It is the single source of truth for "incomplete vs clean" in report exports.
func BuildAssessment(execs []*mcp.ToolExecution) *runstate.Assessment {
	a := runstate.NewAssessment()
	ObserveToolExecutions(a, execs)
	return a
}

// ObserveToolExecutions records incompleteness reasons implied by tool statuses.
// Terminal failures are soft caveats; hard timeouts, orphaned executions and
// blocked operations make the assessment incomplete.
func ObserveToolExecutions(a *runstate.Assessment, execs []*mcp.ToolExecution) {
	if a == nil {
		return
	}
	var failed, timedOut, orphaned, blocked int
	var failedSamples, blockedSamples []string
	for _, e := range execs {
		if e == nil {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(e.Status)) {
		case "failed":
			failed++
			failedSamples = append(failedSamples, e.ToolName)
		case "hard_timeout", "timeout":
			timedOut++
		case "orphaned":
			orphaned++
		case "blocked":
			blocked++
			blockedSamples = append(blockedSamples, e.ToolName)
		}
	}
	if failed > 0 {
		a.Observe(runstate.CodeToolExecutionFailed, failed, failedSamples...)
	}
	if timedOut > 0 {
		a.Observe(runstate.CodeToolExecutionTimeout, timedOut)
	}
	if orphaned > 0 {
		a.Observe(runstate.CodeToolExecutionOrphaned, orphaned)
	}
	if blocked > 0 {
		a.Observe(runstate.CodeOperationBlocked, blocked, blockedSamples...)
	}
}

// BuildCoverage derives a coverage ledger from recorded tool executions. Each
// tool is a machine-observed surface: it is "tested" when at least one
// invocation completed, and a gap with an explanatory note otherwise.
func BuildCoverage(execs []*mcp.ToolExecution) *runstate.Coverage {
	cov := runstate.NewCoverage()
	ObserveCoverageFromExecutions(cov, execs)
	return cov
}

// ObserveCoverageFromExecutions merges one observation per tool execution into
// cov. Provenance is always machine_observed because it is read from recorded
// execution state, never from agent narration.
func ObserveCoverageFromExecutions(cov *runstate.Coverage, execs []*mcp.ToolExecution) {
	if cov == nil {
		return
	}
	for _, e := range execs {
		if e == nil || strings.TrimSpace(e.ToolName) == "" {
			continue
		}
		tested := false
		detail := ""
		switch strings.ToLower(strings.TrimSpace(e.Status)) {
		case "completed":
			tested = true
		case "blocked":
			detail = "blocked by policy or operator decision"
		case "failed":
			detail = "execution failed"
		case "hard_timeout", "timeout":
			detail = "exceeded hard timeout"
		case "cancelled":
			detail = "cancelled before completing"
		case "orphaned":
			detail = "still running when the run ended"
		default:
			detail = "did not reach a completed state"
		}
		cov.Record(e.ToolName, tested, runstate.MachineObserved, detail)
	}
}

// ObserveCoverage records coverage gaps as incompleteness reasons. Only gaps
// (untested surfaces) raise a reason; exercised surfaces are informational.
func ObserveCoverage(a *runstate.Assessment, cov *runstate.Coverage) {
	if a == nil || cov == nil {
		return
	}
	gaps := cov.Gaps()
	if len(gaps) == 0 {
		return
	}
	samples := make([]string, 0, len(gaps))
	for _, g := range gaps {
		samples = append(samples, g.Surface)
	}
	a.Observe(runstate.CodeCoverageGap, len(gaps), samples...)
}

// SARIFNotifications converts assessment reasons into SARIF invocation
// notifications. Hard reasons are reported at error level, soft at warning.
func SARIFNotifications(a *runstate.Assessment) []Notification {
	if a == nil {
		return nil
	}
	var out []Notification
	for _, r := range a.Reasons() {
		level := "warning"
		if r.Code.Hard() {
			level = "error"
		}
		text := string(r.Code) + ": " + r.Code.SafeMessage()
		if r.Count > 0 {
			text += " (occurrences: " + strconv.Itoa(r.Count) + ")"
		}
		out = append(out, Notification{
			Level:   level,
			Message: MultiformatMessage{Text: text},
		})
	}
	return out
}
