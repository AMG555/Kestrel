package app

import (
	"fmt"
	"strings"

	"kestrel/internal/artifact"
	"kestrel/internal/database"

	"go.uber.org/zap"
)

// bindProvenanceReceipt turns a passed provenance check into a stored receipt.
//
// The gate in verifyEvidenceProvenance already knows which tool execution
// produced the bytes an agent quoted, but until now that knowledge was only
// logged: the finding kept the quote and lost the capture. A report reader
// could see the sentence but not the response, and nothing could be re-checked
// after the run. This binds the recorded output as a content-addressed artifact
// on the finding, with origin machine_observed (Kestrel read it from its own
// store, not from the agent), so the finding's proof strength is CAPTURED and
// the export can re-hash it. Best effort: a receipt failure must not lose the
// finding, so it is logged and the record stands.
func bindProvenanceReceipt(db *database.DB, vuln *database.Vulnerability, p evidenceProvenance, logger *zap.Logger) {
	if db == nil || vuln == nil || strings.TrimSpace(vuln.ID) == "" {
		return
	}
	if !p.Matched || strings.TrimSpace(p.ExecutionID) == "" {
		return
	}

	// A finding can be re-observed from the same execution (the dedupe path
	// merges instead of inserting). Binding it twice would inflate the artifact
	// count without adding a capture.
	if existing, err := db.ListFindingEvidence(vuln.ID); err == nil {
		for _, e := range existing {
			if e != nil && e.SourceExecution == p.ExecutionID {
				return
			}
		}
	}

	tool := strings.TrimSpace(p.SourceTool)
	if tool == "" {
		tool = "the tool"
	}
	content := p.SourceOutput
	var note string
	switch {
	case strings.TrimSpace(content) == "":
		content = p.SourceLine
		note = fmt.Sprintf("Receipt: the matched output line from %s (execution %s).", tool, p.ExecutionID)
	case len(content) > artifact.MaxContentBytes:
		content = p.SourceLine
		note = fmt.Sprintf("Receipt: one output line from %s (execution %s); the full output exceeds the artifact cap.", tool, p.ExecutionID)
	default:
		note = fmt.Sprintf("Receipt: the full output of %s (execution %s), captured by the provenance gate at record time.", tool, p.ExecutionID)
	}
	if len(content) > artifact.MaxContentBytes {
		content = capReceiptBytes(content, artifact.MaxContentBytes)
		note += fmt.Sprintf(" Truncated to the %d-byte artifact cap.", artifact.MaxContentBytes)
	}
	if strings.TrimSpace(content) == "" {
		return
	}

	rec := &database.FindingEvidence{
		VulnerabilityID: vuln.ID,
		ProjectID:       vuln.ProjectID,
		ConversationID:  vuln.ConversationID,
		Kind:            string(artifact.KindOutput),
		Role:            string(artifact.RoleProof),
		Origin:          string(artifact.OriginMachineObserved),
		Note:            note,
		Content:         content,
		SourceExecution: p.ExecutionID,
		Actor:           "provenance-gate",
	}
	if _, err := db.AddFindingEvidence(rec); err != nil {
		if logger != nil {
			logger.Warn("failed to bind provenance receipt",
				zap.String("vulnerability_id", vuln.ID),
				zap.String("execution_id", p.ExecutionID),
				zap.Error(err),
			)
		}
		return
	}
	if logger != nil {
		logger.Info("bound provenance receipt to finding",
			zap.String("vulnerability_id", vuln.ID),
			zap.String("execution_id", p.ExecutionID),
			zap.String("tool", tool),
		)
	}
}

// capReceiptBytes cuts s to at most limit bytes without splitting a rune.
func capReceiptBytes(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	cut := limit
	for cut > 0 && (s[cut]&0xC0) == 0x80 {
		cut--
	}
	return s[:cut]
}
