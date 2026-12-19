package app

import (
	"context"
	"fmt"
	"strings"

	"kestrel/internal/codereview"
	"kestrel/internal/config"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"

	"go.uber.org/zap"
)

// registerCodeReviewTools registers the opt-in deterministic unified-diff
// reviewer. Off by default: unless code_review.enabled is true no tool is
// registered. The tool is local only: it executes no code, reads no repository
// and sends no network request. Secret-rule excerpts are omitted and all
// results are review leads, never vulnerability findings or coverage.
func registerCodeReviewTools(mcpServer *mcp.Server, cfg *config.Config, logger *zap.Logger) {
	if mcpServer == nil || cfg == nil || !cfg.CodeReview.Enabled {
		if logger != nil {
			logger.Debug("code review tool not registered (not enabled)")
		}
		return
	}

	mcpServer.RegisterTool(mcp.Tool{
		Name: builtin.ToolReviewCodeDiff,
		Description: "Deterministic, local-only heuristic review of a caller-supplied unified diff (at most 1 MiB, e.g. output of `git diff`). " +
			"Scans ADDED lines only against a closed rule catalog for secrets, injection, XSS, weak crypto, unsafe deserialization, SSRF-prone dynamic requests, dynamic file paths and risky misconfiguration. " +
			"Executes no code, reads no repository and sends NO network request. " +
			"Returns file summaries, review leads (rule_id, category, confidence, path, new-file line) and the matched rule catalog with recommendations. " +
			"Secret-rule excerpts are omitted entirely; other excerpts are bounded, control-stripped and credential-redacted. " +
			"Results are regex-based leads: no dataflow or semantic analysis, so false positives and false negatives are expected. They are not proof of a vulnerability, never create findings and never count in coverage; validate in context and through scoped testing before recording anything.",
		ShortDescription: "Deterministic local review of added lines in a unified diff",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"diff": map[string]interface{}{
					"type":        "string",
					"description": "Unified diff text to review (at most 1048576 bytes). Only added lines inside hunks are matched; nothing is executed or fetched.",
				},
			},
			"required": []string{"diff"},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		raw, ok := args["diff"]
		if !ok || raw == nil {
			return textResult("error: diff is required", true), nil
		}
		diff, isString := raw.(string)
		if !isString {
			return textResult("error: diff must be a string", true), nil
		}
		if strings.TrimSpace(diff) == "" {
			return textResult("error: diff is required", true), nil
		}
		if len(diff) > codereview.MaxDiffBytes {
			return textResult(fmt.Sprintf("error: diff exceeds %d bytes; pass a prefix", codereview.MaxDiffBytes), true), nil
		}

		result := codereview.Analyze(codereview.Input{Diff: diff})
		if result.HunksParsed == 0 && len(result.Files) == 0 {
			return textResult("error: input does not look like a unified diff (expected diff --git / --- +++ headers and @@ hunks)", true), nil
		}

		byCategory := map[string]int{}
		byConfidence := map[string]int{}
		for _, lead := range result.Findings {
			byCategory[lead.Category]++
			byConfidence[lead.Confidence]++
		}
		payload := map[string]interface{}{
			"provenance":           "caller_supplied_unified_diff",
			"machine_observed":     false,
			"network_request_made": false,
			"repository_accessed":  false,
			"code_executed":        false,
			"diff_scanned_bytes":   result.DiffScannedBytes,
			"diff_truncated":       result.DiffTruncated,
			"analysis_truncated":   result.Truncated,
			"hunks_parsed":         result.HunksParsed,
			"counts": map[string]interface{}{
				"files":         len(result.Files),
				"added_lines":   result.AddedLines,
				"removed_lines": result.RemovedLines,
				"leads":         len(result.Findings),
				"by_category":   byCategory,
				"by_confidence": byConfidence,
			},
			"files":        result.Files,
			"leads":        result.Findings,
			"rule_catalog": result.RuleCatalog,
			"notes": []string{
				"Regex/text heuristics over added lines of the supplied unified diff only. No code was executed, no repository was read and no network request was made; removed lines and existing files are not reviewed.",
				"Review leads are not vulnerability findings: rules do not track dataflow, sanitization, configuration or reachability, so false positives and false negatives are expected. Validate each lead in context and through scoped testing; the tool never records a finding or affects coverage.",
				"Secret-rule matches never include an excerpt; excerpts for other rules are bounded, control-stripped and redacted for common credential shapes. Diffs are capped at 1 MiB, 20,000 added lines, 200 files and 200 leads, with truncation flags reported.",
			},
		}
		return compactJSONResult(payload, false), nil
	})
}
