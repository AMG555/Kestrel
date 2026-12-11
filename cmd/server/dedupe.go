package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"kestrel/internal/clierr"
	"kestrel/internal/config"
	"kestrel/internal/database"
	"kestrel/internal/dedupe"
	"kestrel/internal/findings"

	"go.uber.org/zap"
)

// dedupeCommandOptions carries the parsed `kestrel dedupe` invocation.
type dedupeCommandOptions struct {
	Project    string
	Threshold  float64
	Candidates bool
	JSON       bool
}

// dedupeResult is a machine-readable cluster member.
type dedupeMember struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Score       float64  `json:"score"`
	Adjudicated bool     `json:"adjudicated,omitempty"`
	Reasons     []string `json:"reasons,omitempty"`
}

// dedupeClusterResult is a machine-readable duplicate cluster.
type dedupeClusterResult struct {
	Representative string         `json:"representative"`
	Members        []dedupeMember `json:"members"`
}

// dedupeCandidateResult is a machine-readable ambiguous pair.
type dedupeCandidateResult struct {
	A     string  `json:"a"`
	B     string  `json:"b"`
	Score float64 `json:"score"`
}

// runDedupeCommand groups a project's near-duplicate findings. It reads through
// the fail-closed findings gate so a finding the reader cannot decode fails the
// run closed rather than shrinking the set; it is read-only and never merges,
// mutates or removes a finding.
func runDedupeCommand(out io.Writer, opts dedupeCommandOptions, cfg *config.Config) error {
	if cfg == nil {
		return clierr.Wrap(clierr.CodeConfig, errors.New("no configuration available"))
	}
	projectID := strings.TrimSpace(opts.Project)
	if projectID == "" {
		return clierr.New(clierr.CodeUsage, "dedupe requires -project <id>")
	}

	dbPath := strings.TrimSpace(cfg.Database.Path)
	if dbPath == "" {
		dbPath = "data/conversations.db"
	}
	if dir := filepath.Dir(dbPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return clierr.Wrap(clierr.CodeDatabase, fmt.Errorf("create database directory: %w", err))
		}
	}
	db, err := database.NewDB(dbPath, zap.NewNop())
	if err != nil {
		return clierr.Wrap(clierr.CodeDatabase, fmt.Errorf("open database: %w", err))
	}
	defer db.Close()

	set, err := findings.Load(db, database.VulnerabilityListFilter{ProjectID: projectID}, database.RBACListAccess{Scope: database.RBACScopeAll})
	if err != nil {
		return clierr.Wrap(clierr.CodeDatabase, fmt.Errorf("load findings: %w", err))
	}
	reportFindingValidation(os.Stderr, set)

	res := dedupe.Analyze(dedupeFindingsForReport(set.Items), dedupe.Options{
		Threshold:         opts.Threshold,
		IncludeCandidates: opts.Candidates,
	})

	if opts.JSON {
		clusters := make([]dedupeClusterResult, 0, len(res.Clusters))
		for _, c := range res.Clusters {
			members := make([]dedupeMember, 0, len(c.Members))
			for _, m := range c.Members {
				members = append(members, dedupeMember{
					ID:          m.Finding.ID,
					Title:       m.Finding.Title,
					Score:       m.Score,
					Adjudicated: m.Adjudicated,
					Reasons:     m.Reasons,
				})
			}
			clusters = append(clusters, dedupeClusterResult{Representative: c.Representative.ID, Members: members})
		}
		candidates := make([]dedupeCandidateResult, 0, len(res.Candidates))
		for _, c := range res.Candidates {
			candidates = append(candidates, dedupeCandidateResult{A: c.A.ID, B: c.B.ID, Score: c.Score})
		}
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{
			"findings":      res.Findings,
			"duplicates":    res.DuplicateFindings(),
			"clusters":      clusters,
			"candidates":    candidates,
			"invalid":       set.InvalidCount(),
			"unrated_count": set.UnratedCount(),
		})
	}

	fmt.Fprintf(out, "Dedupe analysis: %d finding(s), %d duplicate cluster(s) covering %d duplicate finding(s).\n",
		res.Findings, len(res.Clusters), res.DuplicateFindings())
	for i, c := range res.Clusters {
		fmt.Fprintf(out, "\nCluster %d (representative %s — %s):\n", i+1, c.Representative.ID, c.Representative.Title)
		for _, m := range c.Members {
			marker := ""
			if m.Adjudicated {
				marker = " (adjudicated)"
			}
			fmt.Fprintf(out, "  - %s  %s  [score %.2f]%s\n", m.Finding.ID, m.Finding.Title, m.Score, marker)
		}
	}
	if opts.Candidates && len(res.Candidates) > 0 {
		fmt.Fprintf(out, "\nSimilar but not merged (%d pair(s) to review):\n", len(res.Candidates))
		for _, c := range res.Candidates {
			fmt.Fprintf(out, "  - %s vs %s  [score %.2f]\n", c.A.ID, c.B.ID, c.Score)
		}
	}
	if len(res.Clusters) == 0 && len(res.Candidates) == 0 {
		fmt.Fprintln(out, "\nNo near-duplicate findings were found.")
	} else {
		fmt.Fprintln(out, "\nNothing was merged or removed — every finding is still recorded.")
	}
	return nil
}

// dedupeFindingsForReport maps recorded findings onto the analyzer's input shape.
func dedupeFindingsForReport(vulns []*database.Vulnerability) []dedupe.Finding {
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
