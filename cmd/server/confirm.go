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
	"kestrel/internal/confirm"
	"kestrel/internal/database"
	"kestrel/internal/findings"

	"go.uber.org/zap"
)

// confirmCommandOptions carries the parsed `kestrel confirm` invocation.
type confirmCommandOptions struct {
	Project       string
	Vulnerability string
	Record        bool
	JSON          bool
}

// confirmResult is the machine-readable outcome of one negotiation.
type confirmResult struct {
	VulnerabilityID string              `json:"vulnerability_id,omitempty"`
	Claim           string              `json:"claim"`
	Verdict         confirm.Verdict     `json:"verdict"`
	Confidence      confirm.Confidence  `json:"confidence"`
	Rounds          int                 `json:"rounds"`
	Open            []confirm.Objection `json:"open,omitempty"`
	Resolved        []string            `json:"resolved,omitempty"`
	Reasons         []string            `json:"reasons,omitempty"`
	Recorded        bool                `json:"recorded,omitempty"`
}

// runConfirmCommand holds a project's findings (or a single finding) to the
// adversarial confirmation/negotiation agent. It reads through the fail-closed
// findings gate so a finding the reader cannot decode fails the run closed
// rather than shrinking the set; the verdict never mutates a finding, and
// persisting it as a verification is the explicit -confirm-record opt-in.
func runConfirmCommand(out io.Writer, opts confirmCommandOptions, cfg *config.Config) error {
	if cfg == nil {
		return clierr.Wrap(clierr.CodeConfig, errors.New("no configuration available"))
	}
	projectID := strings.TrimSpace(opts.Project)
	vulnID := strings.TrimSpace(opts.Vulnerability)
	if projectID == "" && vulnID == "" {
		return clierr.New(clierr.CodeUsage, "confirm requires -project <id> or a vulnerability id")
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

	claims, err := confirmClaimsToNegotiate(db, projectID, vulnID)
	if err != nil {
		return err
	}
	if len(claims) == 0 {
		return clierr.New(clierr.CodeNotFound, "no findings to confirm")
	}

	verdicts := map[string]int{}
	results := make([]confirmResult, 0, len(claims))
	for _, c := range claims {
		def := confirm.Negotiate(c.claim, nil, nil, confirm.Limits{})
		result := confirmResult{
			Claim:      c.claim.String(),
			Verdict:    def.Verdict,
			Confidence: def.Confidence,
			Rounds:     def.Rounds,
			Open:       def.Open,
			Reasons:    def.Reasons,
		}
		if c.vuln != nil {
			result.VulnerabilityID = c.vuln.ID
			for _, code := range def.Resolved {
				result.Resolved = append(result.Resolved, string(code))
			}
			if opts.Record {
				if _, verr := recordClaimConfirmation(db, c.vuln, def); verr != nil {
					return clierr.Wrap(clierr.CodeDatabase, fmt.Errorf("record confirmation for %s: %w", c.vuln.ID, verr))
				}
				result.Recorded = true
			}
		}
		verdicts[string(def.Verdict)]++
		results = append(results, result)
	}

	if opts.JSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{
			"findings": len(results),
			"verdicts": verdicts,
			"results":  results,
		})
	}

	fmt.Fprintf(out, "Confirmation/negotiation: %d finding(s)\n", len(results))
	for _, r := range results {
		fmt.Fprintf(out, "\n  %s\n    verdict: %s (%s)", r.Claim, strings.ToUpper(string(r.Verdict)), r.Confidence)
		if r.Recorded {
			fmt.Fprint(out, "  [recorded]")
		}
		fmt.Fprintln(out)
		for _, reason := range r.Reasons {
			fmt.Fprintf(out, "      - %s\n", reason)
		}
		for _, o := range r.Open {
			fmt.Fprintf(out, "      standing: %s — %s\n", o.Code, o.Detail)
		}
	}
	fmt.Fprintf(out, "\nSummary: ")
	order := []confirm.Verdict{confirm.VerdictConfirmed, confirm.VerdictRefuted, confirm.VerdictUnresolved}
	parts := make([]string, 0, len(order))
	for _, v := range order {
		parts = append(parts, fmt.Sprintf("%s=%d", v, verdicts[string(v)]))
	}
	fmt.Fprintln(out, strings.Join(parts, "  "))
	return nil
}

// claimToNegotiate pairs a claim with the recorded finding it came from (nil for
// a claim the operator described without a stored record).
type claimToNegotiate struct {
	claim *confirm.Claim
	vuln  *database.Vulnerability
}

// confirmClaimsToNegotiate loads the findings to negotiate. A single
// vulnerability id selects one; otherwise the project's findings are read
// through the fail-closed gate.
func confirmClaimsToNegotiate(db *database.DB, projectID, vulnID string) ([]claimToNegotiate, error) {
	if vulnID != "" {
		vuln, err := db.GetVulnerability(vulnID)
		if err != nil {
			return nil, clierr.Wrap(clierr.CodeNotFound, fmt.Errorf("vulnerability %q not found", vulnID))
		}
		return []claimToNegotiate{{claim: claimForConfirmation(db, vuln), vuln: vuln}}, nil
	}

	set, err := findings.Load(db, database.VulnerabilityListFilter{ProjectID: projectID}, database.RBACListAccess{Scope: database.RBACScopeAll})
	if err != nil {
		return nil, clierr.Wrap(clierr.CodeDatabase, fmt.Errorf("load findings: %w", err))
	}
	reportFindingValidation(os.Stderr, set)
	out := make([]claimToNegotiate, 0, len(set.Items))
	for _, v := range set.Items {
		out = append(out, claimToNegotiate{claim: claimForConfirmation(db, v), vuln: v})
	}
	return out, nil
}

// claimForConfirmation maps a recorded finding and its latest verification onto
// a negotiation claim.
func claimForConfirmation(db *database.DB, vuln *database.Vulnerability) *confirm.Claim {
	oracle := confirm.OracleNone
	if latest, err := db.GetLatestVerification(vuln.ID); err == nil && latest != nil {
		oracle = confirm.OracleVerdict(strings.ToLower(strings.TrimSpace(latest.Verdict)))
	}
	return &confirm.Claim{
		ID:            vuln.ID,
		Title:         vuln.Title,
		Severity:      vuln.Severity,
		Target:        vuln.Target,
		Evidence:      vuln.Evidence,
		Reproduction:  vuln.ReproSteps,
		Impact:        vuln.Impact,
		Remediation:   vuln.Recommendation,
		Confidence:    vuln.Confidence,
		OracleVerdict: oracle,
	}
}

// recordClaimConfirmation persists a confirmation verdict as a finding
// verification, mirroring the MCP tool's recording.
func recordClaimConfirmation(db *database.DB, vuln *database.Vulnerability, outcome confirm.Outcome) (*database.FindingVerification, error) {
	return db.SaveVerification(&database.FindingVerification{
		VulnerabilityID: vuln.ID,
		ProjectID:       vuln.ProjectID,
		Verdict:         confirmationVerdict(outcome.Verdict),
		Method:          "confirmation-agent",
		Evidence:        confirmationEvidenceText(outcome),
	})
}

// confirmationVerdict maps a confirmation verdict onto the finding verification
// vocabulary.
func confirmationVerdict(v confirm.Verdict) string {
	switch v {
	case confirm.VerdictConfirmed:
		return "verified"
	case confirm.VerdictRefuted:
		return "refuted"
	default:
		return "inconclusive"
	}
}

// confirmationEvidenceText renders a bounded evidence string for a stored
// verification.
func confirmationEvidenceText(outcome confirm.Outcome) string {
	var b strings.Builder
	fmt.Fprintf(&b, "confirmation-agent: %s (%s)", outcome.Verdict, outcome.Confidence)
	for _, reason := range outcome.Reasons {
		b.WriteString("\n- ")
		b.WriteString(reason)
	}
	return b.String()
}
