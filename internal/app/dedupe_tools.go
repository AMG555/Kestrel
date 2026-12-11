package app

import (
	"context"
	"fmt"
	"strings"

	"kestrel/internal/database"
	"kestrel/internal/dedupe"
	"kestrel/internal/findings"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"

	"go.uber.org/zap"
)

// registerDedupeTools registers the semantic-dedupe tool. Exact duplicates are
// already folded together by the report's stable fingerprint; this tool reads
// the finding set and groups the *near* duplicates — the same issue retold with
// a paraphrased title or one extra paragraph of evidence — so the agent can
// consolidate before writing a report. It never merges, mutates or suppresses a
// finding: it returns clusters (with the score that placed each member) and, on
// request, the ambiguous pairs left for the agent itself to judge.
func registerDedupeTools(mcpServer *mcp.Server, db *database.DB, logger *zap.Logger) {
	if mcpServer == nil || db == nil {
		return
	}

	tool := mcp.Tool{
		Name: builtin.ToolDedupeFindings,
		Description: "Find near-duplicate findings in a project before you report them. Returns groups of findings that describe the same underlying issue (a paraphrased title, a reworded evidence block or the same weakness on the same target), each with a representative and the similarity score that placed each member. " +
			"With include_candidates=true it also returns the similar-but-not-confident pairs (the ambiguous band) for you to adjudicate. " +
			"It is read-only and deterministic: it never merges, edits, downgrades or removes a finding — clustering is an annotation you act on.",
		ShortDescription: "Cluster near-duplicate findings (deterministic; read-only) and surface ambiguous pairs to judge",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"project_id": map[string]interface{}{
					"type":        "string",
					"description": "Project whose findings to analyze. Defaults to the current conversation's project.",
				},
				"threshold": map[string]interface{}{
					"type":        "number",
					"description": "Similarity (0-1) at or above which two findings are merged without adjudication. Default 0.62.",
				},
				"include_candidates": map[string]interface{}{
					"type":        "boolean",
					"description": "Also return near-duplicate pairs left apart (the ambiguous band) for the agent to judge. Default false.",
				},
			},
		},
	}

	mcpServer.RegisterTool(tool, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		projectID := strings.TrimSpace(strArg(args, "project_id"))
		convID := conversationIDFromToolCtx(ctx)
		if projectID == "" && convID != "" {
			if pid, err := db.GetConversationProjectID(convID); err == nil {
				projectID = strings.TrimSpace(pid)
			}
		}
		if projectID == "" {
			return textResult("error: no project to analyze; pass project_id or run in a project-scoped conversation", true), nil
		}

		set, err := findings.Load(db, database.VulnerabilityListFilter{ProjectID: projectID}, database.RBACListAccess{Scope: database.RBACScopeAll})
		if err != nil {
			return textResult("error: could not read findings: "+err.Error(), true), nil
		}

		opts := dedupe.Options{
			Threshold:         floatArg(args, "threshold", 0),
			IncludeCandidates: boolArg(args, "include_candidates"),
		}
		res := dedupe.Analyze(dedupeFindings(set.Items), opts)

		if logger != nil {
			logger.Info("finding dedupe analysis",
				zap.String("project_id", projectID),
				zap.Int("findings", res.Findings),
				zap.Int("clusters", len(res.Clusters)),
				zap.Int("duplicates", res.DuplicateFindings()),
				zap.Int("candidates", len(res.Candidates)),
			)
		}
		return textResult(renderDedupeResult(res, set), false), nil
	})
}

// dedupeFindings maps recorded findings onto the analyzer's input shape.
func dedupeFindings(vulns []*database.Vulnerability) []dedupe.Finding {
	out := make([]dedupe.Finding, 0, len(vulns))
	for _, v := range vulns {
		if v == nil {
			continue
		}
		out = append(out, dedupe.Finding{
			ID:           v.ID,
			Title:        v.Title,
			Type:         v.Type,
			CWE:          v.CWE,
			Target:       v.Target,
			Evidence:     v.Evidence,
			Reproduction: v.ReproSteps,
			Severity:     v.Severity,
			Status:       v.Status,
		})
	}
	return out
}

// renderDedupeResult formats an analysis for the model. It states plainly that
// nothing was changed, so the model does not treat the annotation as a merge.
func renderDedupeResult(res dedupe.Result, set findings.Set) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Dedupe analysis: %d finding(s), %d duplicate cluster(s) covering %d duplicate finding(s)",
		res.Findings, len(res.Clusters), res.DuplicateFindings())
	if set.InvalidCount() > 0 {
		fmt.Fprintf(&b, ", %d finding(s) failed validation and were still analyzed", set.InvalidCount())
	}
	b.WriteString(".\n")

	for i, c := range res.Clusters {
		rep := c.Representative
		fmt.Fprintf(&b, "\nCluster %d (representative %s %q) — %d findings:\n", i+1, shortID(rep.ID), rep.Title, len(c.Members))
		for _, m := range c.Members {
			marker := ""
			if m.Adjudicated {
				marker = " (adjudicated)"
			}
			fmt.Fprintf(&b, "  - %s %q [score %.2f]%s\n", shortID(m.Finding.ID), m.Finding.Title, m.Score, marker)
			if len(m.Reasons) > 0 {
				fmt.Fprintf(&b, "      %s\n", strings.Join(m.Reasons, "; "))
			}
		}
	}

	if len(res.Candidates) > 0 {
		b.WriteString("\nSimilar but not merged — judge whether these describe the same issue:\n")
		for _, c := range res.Candidates {
			fmt.Fprintf(&b, "  - %s %q vs %s %q [score %.2f]\n", shortID(c.A.ID), c.A.Title, shortID(c.B.ID), c.B.Title, c.Score)
		}
	}

	if len(res.Clusters) == 0 && len(res.Candidates) == 0 {
		b.WriteString("\nNo near-duplicate findings were found.\n")
	}
	b.WriteString("\nNothing was merged, edited or removed — every finding is still recorded. Consolidate duplicates deliberately, keeping the finding with the strongest evidence.")
	return b.String()
}

func shortID(id string) string {
	id = strings.TrimSpace(id)
	if id == "" {
		return "(no id)"
	}
	return id
}

// floatArg reads a JSON number argument, returning def when absent or malformed.
func floatArg(args map[string]interface{}, key string, def float64) float64 {
	switch v := args[key].(type) {
	case float64:
		return v
	case int:
		return float64(v)
	case int64:
		return float64(v)
	default:
		return def
	}
}
