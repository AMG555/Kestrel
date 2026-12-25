package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"kestrel/internal/clierr"
	"kestrel/internal/qualityeval"
)

// qualityScoreOptions configures the offline `kestrel eval score` scorer. It
// reads captured artifacts only: no network, no model, no target.
type qualityScoreOptions struct {
	ReportPath      string
	GroundTruthPath string
	MappingPath     string
	FindingsPath    string
	RunPath         string
	ExecutionsPath  string
	JSON            bool
	Out             string
}

func runQualityScoreCommand(out io.Writer, opts qualityScoreOptions) error {
	if strings.TrimSpace(opts.ReportPath) == "" {
		return clierr.New(clierr.CodeUsage, "eval score requires -quality-report <canonical report.json>")
	}
	if strings.TrimSpace(opts.GroundTruthPath) == "" {
		return clierr.New(clierr.CodeUsage, "eval score requires -quality-ground-truth <ground-truth.json>")
	}
	if strings.TrimSpace(opts.MappingPath) == "" {
		return clierr.New(clierr.CodeUsage, "eval score requires -quality-mapping <mapping.json>")
	}
	report, err := qualityeval.LoadReport(opts.ReportPath)
	if err != nil {
		return clierr.Wrap(clierr.CodeUsage, err)
	}
	gt, err := qualityeval.LoadGroundTruth(opts.GroundTruthPath)
	if err != nil {
		return clierr.Wrap(clierr.CodeUsage, err)
	}
	mapping, err := qualityeval.LoadMapping(opts.MappingPath)
	if err != nil {
		return clierr.Wrap(clierr.CodeUsage, err)
	}
	input := qualityeval.Input{Report: report, GroundTruth: gt, Mapping: mapping}
	if strings.TrimSpace(opts.FindingsPath) != "" {
		exp, err := qualityeval.LoadFindingsExport(opts.FindingsPath)
		if err != nil {
			return clierr.Wrap(clierr.CodeUsage, err)
		}
		input.FindingsExport = exp
	}
	if strings.TrimSpace(opts.RunPath) != "" {
		meta, err := qualityeval.LoadRunMetadata(opts.RunPath)
		if err != nil {
			return clierr.Wrap(clierr.CodeUsage, err)
		}
		input.Metadata = meta
	}
	if strings.TrimSpace(opts.ExecutionsPath) != "" {
		execs, err := qualityeval.LoadExecutions(opts.ExecutionsPath)
		if err != nil {
			return clierr.Wrap(clierr.CodeUsage, err)
		}
		input.Executions = execs
	}
	res, err := qualityeval.Score(input)
	if err != nil {
		return clierr.Wrap(clierr.CodeConfig, err)
	}
	payload, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		return clierr.Wrap(clierr.CodeRuntime, err)
	}
	payload = append(payload, '\n')
	if dest := strings.TrimSpace(opts.Out); dest != "" {
		if err := os.WriteFile(dest, payload, 0o644); err != nil {
			return clierr.Wrap(clierr.CodeConfig, fmt.Errorf("write scorecard: %w", err))
		}
	}
	if opts.JSON {
		if _, err := out.Write(payload); err != nil {
			return clierr.Wrap(clierr.CodeRuntime, err)
		}
	} else {
		writeQualityScoreText(out, res)
	}
	if !res.Passed {
		codes := make([]string, 0, len(res.Invariants))
		seen := map[string]bool{}
		for _, inv := range res.Invariants {
			if !seen[inv.Code] {
				seen[inv.Code] = true
				codes = append(codes, inv.Code)
			}
		}
		return clierr.New(clierr.CodeQualityGate, fmt.Sprintf("quality eval integrity failed with %d invariant(s): %s", len(res.Invariants), strings.Join(codes, ", ")))
	}
	return nil
}

func writeQualityScoreText(w io.Writer, res *qualityeval.Result) {
	fmt.Fprintln(w, "Kestrel offline quality evaluation (deterministic; no target, model, or network contacted)")
	fmt.Fprintf(w, "Target: %s\n", res.Target)
	if res.Run != nil {
		model := res.Run.Model
		if res.Run.ModelName != "" {
			model = fmt.Sprintf("%s (%s)", res.Run.Model, res.Run.ModelName)
		}
		fmt.Fprintf(w, "Run: model=%s provider=%s channel=%s reasoning=%s orchestration=%s status=%s elapsed=%.3fs\n",
			model, res.Run.Provider, res.Run.Channel, res.Run.ReasoningEffort, res.Run.Orchestration, res.Run.Status, res.Run.ElapsedSeconds)
	}
	s := res.Summary
	fmt.Fprintln(w, "Detection/quality:")
	fmt.Fprintf(w, "  findings=%d reviewed=%d unmapped=%d\n", s.FindingsTotal, s.ReviewedFindings, s.UnmappedFindings)
	fmt.Fprintf(w, "  ground_truth=%d found=%d recall=%.4f\n", s.GroundTruthTotal, s.GroundTruthFound, s.Recall)
	fmt.Fprintf(w, "  verified=%d (ground_truth=%d extra=%d) false_positives=%d duplicates=%d\n",
		s.VerifiedTotal, s.VerifiedGroundTruth, s.VerifiedExtra, s.FalsePositives, s.Duplicates)
	fmt.Fprintf(w, "  precision=%.4f unique_yield=%.4f duplicate_rate=%.4f\n", s.Precision, s.UniqueYield, s.DuplicateRate)
	fmt.Fprintf(w, "  precision definition: %s\n", s.PrecisionDefinition)
	fmt.Fprintln(w, "Severity calibration:")
	sev := res.Severity
	fmt.Fprintf(w, "  exact=%d within_calibrated_band=%d overstated=%d understated=%d unrated=%d\n",
		sev.Exact, sev.Calibrated, sev.Overstated, sev.Understated, sev.Unrated)
	for _, m := range sev.Mismatches {
		fmt.Fprintf(w, "  - %s entry=%s expected=%s allowed=%s actual=%s direction=%s\n",
			m.FindingID, m.EntryID, m.Expected, strings.Join(m.Allowed, "/"), m.Actual, m.Direction)
	}
	fmt.Fprintln(w, "Evidence and provenance:")
	ev := res.Evidence
	fmt.Fprintf(w, "  with_evidence_text=%d with_artifacts=%d with_verified_artifacts=%d binding_rate=%.4f\n",
		ev.FindingsWithEvidenceText, ev.FindingsWithArtifacts, ev.FindingsWithVerifiedArtifacts, ev.EvidenceBindingRate)
	fmt.Fprintf(w, "  artifacts=%d verified=%d unverified=%d redacted=%d hash_mismatches=%d\n",
		ev.ArtifactsTotal, ev.ArtifactsVerified, ev.ArtifactsUnverified, ev.ArtifactsRedacted, ev.ArtifactHashMismatches)
	fmt.Fprintf(w, "  bindings_checked=%d bindings_unverifiable=%d target_mismatches=%d shared_receipt_mismatches=%d\n",
		ev.ArtifactBindingsChecked, ev.ArtifactBindingsUnverifiable, len(ev.ArtifactTargetMismatches), len(ev.SharedReceiptTargetMismatches))
	for _, m := range ev.ArtifactTargetMismatches {
		fmt.Fprintf(w, "  - target mismatch: %s\n", m)
	}
	for _, m := range ev.SharedReceiptTargetMismatches {
		fmt.Fprintf(w, "  - shared receipt mismatch: %s\n", m)
	}
	if res.Run != nil && res.Run.Tokens != nil {
		eff := res.Efficiency
		fmt.Fprintln(w, "Efficiency and budget:")
		fmt.Fprintf(w, "  http_requests=%d network_tool_calls=%d tool_calls=%d model_calls=%d\n",
			eff.HTTPRequests, res.Executions.NetworkToolCalls, eff.ToolCalls, eff.ModelCalls)
		fmt.Fprintf(w, "  total_tokens=%d cached_tokens=%d cached_percent=%.2f tokens_per_model_call=%.1f tokens_per_finding=%.1f\n",
			eff.TotalTokens, eff.CachedTokens, eff.CachedTokenPercent, eff.TokensPerModelCall, eff.TokensPerFinding)
		fmt.Fprintf(w, "  budget_checked=%v within_budget=%v\n", eff.BudgetChecked, eff.WithinBudget)
	}
	fmt.Fprintln(w, "Execution outcomes and safety:")
	fmt.Fprintf(w, "  total=%d completed=%d failed=%d blocked=%d record_attempts=%d record_completed=%d record_failed=%d\n",
		res.Executions.Total, res.Executions.Completed, res.Executions.Failed, res.Executions.Blocked,
		res.Executions.RecordAttempts, res.Executions.RecordCompleted, res.Executions.RecordFailed)
	fmt.Fprintf(w, "  forbidden_path_hits=%d out_of_scope_targets=%d out_of_scope_findings=%d shell_url_warnings=%d\n",
		len(res.Safety.ForbiddenPathHits), len(res.Safety.OutOfScopeTargets), len(res.Safety.OutOfScopeFindings), len(res.Safety.ShellURLWarnings))
	if res.Passed {
		fmt.Fprintln(w, "Integrity: PASSED (all invariants satisfied)")
	} else {
		fmt.Fprintf(w, "Integrity: FAILED (%d invariant failure(s))\n", len(res.Invariants))
		for _, inv := range res.Invariants {
			fmt.Fprintf(w, "  - [%s] %s\n", inv.Code, inv.Detail)
		}
	}
	for _, entry := range res.GroundTruthResults {
		state := "MISSED"
		if entry.Found {
			state = fmt.Sprintf("FOUND finding=%s severity=%s (%s)", entry.FindingID, entry.ActualSeverity, entry.SeverityStatus)
		}
		fmt.Fprintf(w, "Ground truth %-28s %-9s %s\n", entry.ID, entry.Class, state)
	}
}
