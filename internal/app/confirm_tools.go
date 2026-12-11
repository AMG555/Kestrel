package app

import (
	"context"
	"fmt"
	"strings"

	"kestrel/internal/confirm"
	"kestrel/internal/database"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"

	"go.uber.org/zap"
)

// confirmationMethod is the verification method recorded when a confirmation
// verdict is persisted, so a stored verdict names which agent produced it.
const confirmationMethod = "confirmation-agent"

// registerConfirmTools registers the confirmation/negotiation tool. Before a
// finding is leaned on — or when the agent wants a second opinion on a claim it
// is about to record — it can ask for the claim to be challenged: a
// deterministic challenger objects from the finding's recorded shape, the
// claimant answers, and the ruling returns a closed verdict plus the transcript.
// The verdict never mutates the finding; recording it is an explicit opt-in.
func registerConfirmTools(mcpServer *mcp.Server, db *database.DB, logger *zap.Logger) {
	if mcpServer == nil || db == nil {
		return
	}

	tool := mcp.Tool{
		Name: builtin.ToolConfirmFinding,
		Description: "Hold a claimed finding to an adversarial confirmation before you rely on it. Supply a vulnerability_id to negotiate a finding already recorded, or the inline claim fields to negotiate a claim you have not recorded yet. " +
			"A challenger objects from the claim's recorded shape (target, evidence, reproduction, oracle verdict, severity, impact, remediation), the claimant answers with the recorded facts, and the ruling returns one of: confirmed, refuted, or unresolved. " +
			"The ruling is asymmetric: only a positive, decisive refutation yields refuted, and a missing field is a gap that caps the outcome at unresolved — silence never refutes. " +
			"With record=true and a vulnerability_id, the verdict is appended to the finding's verification history (confirmed→verified, refuted→refuted, unresolved→inconclusive). Read-only otherwise; it never changes severity or removes a finding.",
		ShortDescription: "Adversarially confirm or refute a finding/claim and return the negotiation transcript",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"vulnerability_id": map[string]interface{}{
					"type":        "string",
					"description": "Negotiate a finding already recorded (uses its recorded fields and latest oracle verdict).",
				},
				"title": map[string]interface{}{
					"type":        "string",
					"description": "Inline claim title (used when vulnerability_id is omitted).",
				},
				"severity": map[string]interface{}{
					"type":        "string",
					"description": "Inline claim severity: critical, high, medium, low, info.",
				},
				"target": map[string]interface{}{
					"type":        "string",
					"description": "Inline claim target.",
				},
				"evidence": map[string]interface{}{
					"type":        "string",
					"description": "Inline claim evidence (raw request/response, command output, callback record).",
				},
				"reproduction_steps": map[string]interface{}{
					"type":        "string",
					"description": "Inline claim reproduction steps.",
				},
				"impact": map[string]interface{}{
					"type":        "string",
					"description": "Inline claim impact.",
				},
				"recommendation": map[string]interface{}{
					"type":        "string",
					"description": "Inline claim remediation.",
				},
				"confidence": map[string]interface{}{
					"type":        "string",
					"description": "Inline claim self-assessed confidence: low, medium, high.",
				},
				"oracle_verdict": map[string]interface{}{
					"type":        "string",
					"description": "Inline claim non-LLM oracle verdict: verified, refuted, inconclusive.",
					"enum":        []string{"verified", "refuted", "inconclusive"},
				},
				"record": map[string]interface{}{
					"type":        "boolean",
					"description": "When true and the claim resolves to a recorded finding, append the verdict to its verification history. Default false.",
				},
			},
		},
	}

	mcpServer.RegisterTool(tool, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		claim, vuln, err := confirmClaimFromToolArgs(db, ctx, args)
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}

		outcome := confirm.Negotiate(claim, nil, nil, confirm.Limits{})

		recorded := false
		if boolArg(args, "record") && vuln != nil {
			if _, verr := recordConfirmation(db, vuln, outcome); verr != nil {
				if logger != nil {
					logger.Warn("failed to record confirmation verdict", zap.String("vulnerability_id", vuln.ID), zap.Error(verr))
				}
			} else {
				recorded = true
			}
		}

		if logger != nil {
			logger.Info("finding confirmation negotiation",
				zap.String("claim", claim.String()),
				zap.String("verdict", string(outcome.Verdict)),
				zap.String("confidence", string(outcome.Confidence)),
				zap.Int("open_objections", len(outcome.Open)),
			)
		}
		return textResult(renderConfirmOutcome(claim, outcome, recorded), outcome.Verdict == confirm.VerdictRefuted), nil
	})
}

// confirmClaimFromToolArgs builds the claim to negotiate from either a recorded
// finding id or the inline claim fields.
func confirmClaimFromToolArgs(db *database.DB, ctx context.Context, args map[string]interface{}) (*confirm.Claim, *database.Vulnerability, error) {
	if id := strings.TrimSpace(strArg(args, "vulnerability_id")); id != "" {
		convID := conversationIDFromToolCtx(ctx)
		vuln, err := db.GetVulnerability(id)
		if err != nil {
			return nil, nil, fmt.Errorf("vulnerability %q not found", id)
		}
		projectID := ""
		if convID != "" {
			if pid, perr := db.GetConversationProjectID(convID); perr == nil {
				projectID = strings.TrimSpace(pid)
			}
		}
		if !canAccessVulnerability(vuln, convID, projectID) {
			return nil, nil, fmt.Errorf("access denied for vulnerability %q", id)
		}
		return claimFromVulnerability(db, vuln), vuln, nil
	}

	claim := &confirm.Claim{
		Title:         strings.TrimSpace(strArg(args, "title")),
		Severity:      strings.TrimSpace(strArg(args, "severity")),
		Target:        strings.TrimSpace(strArg(args, "target")),
		Evidence:      strings.TrimSpace(strArg(args, "evidence")),
		Reproduction:  strings.TrimSpace(strArg(args, "reproduction_steps")),
		Impact:        strings.TrimSpace(strArg(args, "impact")),
		Remediation:   strings.TrimSpace(strArg(args, "recommendation")),
		Confidence:    strings.TrimSpace(strArg(args, "confidence")),
		OracleVerdict: confirm.OracleVerdict(strings.ToLower(strings.TrimSpace(strArg(args, "oracle_verdict")))),
	}
	if claim.Title == "" && claim.Target == "" && claim.Evidence == "" && claim.Reproduction == "" {
		return nil, nil, fmt.Errorf("provide a vulnerability_id or at least a title, target, evidence, or reproduction_steps to negotiate")
	}
	return claim, nil, nil
}

// claimFromVulnerability maps a recorded finding (and its latest verification)
// onto a claim.
func claimFromVulnerability(db *database.DB, vuln *database.Vulnerability) *confirm.Claim {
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

// recordConfirmation persists a confirmation verdict as a finding verification.
func recordConfirmation(db *database.DB, vuln *database.Vulnerability, outcome confirm.Outcome) (*database.FindingVerification, error) {
	return db.SaveVerification(&database.FindingVerification{
		VulnerabilityID: vuln.ID,
		ProjectID:       vuln.ProjectID,
		Verdict:         verificationVerdictFor(outcome.Verdict),
		Method:          confirmationMethod,
		Evidence:        confirmationEvidence(outcome),
	})
}

// verificationVerdictFor maps a confirmation verdict onto the finding
// verification vocabulary.
func verificationVerdictFor(v confirm.Verdict) string {
	switch v {
	case confirm.VerdictConfirmed:
		return "verified"
	case confirm.VerdictRefuted:
		return "refuted"
	default:
		return "inconclusive"
	}
}

// confirmationEvidence renders a bounded, human-readable evidence string for a
// stored verification.
func confirmationEvidence(outcome confirm.Outcome) string {
	var b strings.Builder
	fmt.Fprintf(&b, "confirmation-agent: %s (%s)\n", outcome.Verdict, outcome.Confidence)
	for _, reason := range outcome.Reasons {
		b.WriteString("- ")
		b.WriteString(reason)
		b.WriteString("\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

// renderConfirmOutcome formats a negotiation for the model.
func renderConfirmOutcome(claim *confirm.Claim, outcome confirm.Outcome, recorded bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Confirmation verdict: %s (confidence: %s)\n", strings.ToUpper(string(outcome.Verdict)), outcome.Confidence)
	fmt.Fprintf(&b, "Claim: %s\n", claim.String())
	if len(outcome.Reasons) > 0 {
		b.WriteString("Reasons:\n")
		for _, r := range outcome.Reasons {
			b.WriteString("  - ")
			b.WriteString(r)
			b.WriteString("\n")
		}
	}
	if len(outcome.Open) > 0 {
		b.WriteString("Standing objections:\n")
		for _, o := range outcome.Open {
			fmt.Fprintf(&b, "  - %s: %s\n", o.Code, o.Detail)
		}
	}
	b.WriteString("Negotiation:\n")
	for _, t := range outcome.Transcript {
		fmt.Fprintf(&b, "  [%s] %s\n", t.Party, t.Summary)
	}
	switch {
	case recorded:
		b.WriteString("\nRecorded the verdict in the finding's verification history.")
	case outcome.Verdict == confirm.VerdictUnresolved:
		b.WriteString("\nThis claim is not yet demonstrable: supply the missing evidence or reproduction and negotiate again before treating it as confirmed.")
	case outcome.Verdict == confirm.VerdictRefuted:
		b.WriteString("\nThe claim was refuted by a positive signal; do not report it as a confirmed finding without new, specific evidence.")
	}
	return b.String()
}
