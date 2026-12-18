package app

import (
	"context"
	"fmt"
	"strings"

	"kestrel/internal/agent"
	"kestrel/internal/config"
	"kestrel/internal/database"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"
	"kestrel/internal/testcoverage"

	"go.uber.org/zap"
)

// registerTestCoverageTools registers the opt-in agent-reported endpoint or
// component x risk-area coverage ledger. The feature is off by default: unless
// test_coverage.enabled is true no tool is registered. Every entry is stored
// with agent_reported provenance and is reconciled against machine-observed
// executions and recorded findings when a report is built; it can never stand
// in for the host-level ledger derived from recorded state.
func registerTestCoverageTools(mcpServer *mcp.Server, db *database.DB, cfg *config.Config, logger *zap.Logger) {
	if mcpServer == nil || db == nil || cfg == nil || !cfg.TestCoverage.Enabled {
		if logger != nil {
			logger.Debug("test coverage ledger tools not registered (not enabled)")
		}
		return
	}

	recordTool := mcp.Tool{
		Name: builtin.ToolRecordTestCoverage,
		Description: "Record one agent-reported coverage entry for a tested endpoint/component and risk area. " +
			"This is the agent's own claim (provenance agent_reported), reconciled in reports against machine-observed tool executions and recorded findings; it is not proof that a class was exercised. " +
			"Call it as you test each surface: outcome tested_clean for a class you actually exercised with no issue, finding_recorded with the vulnerability_id returned by record_vulnerability for a confirmed finding, blocked with the blocking reason, skipped when not reached, or not_applicable with why. " +
			"One entry per (surface, risk_area) pair; re-recording the same pair updates its outcome and note. Put observed evidence or the reason in note. Requires the current conversation to be bound to a project.",
		ShortDescription: "Record agent-reported endpoint x risk-area test coverage",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"surface": map[string]interface{}{
					"type":        "string",
					"description": "Endpoint, parameter, component or other tested surface, e.g. POST /api/login (username), /admin, session cookie, or a service name.",
				},
				"risk_area": map[string]interface{}{
					"type":        "string",
					"description": "Risk area or vulnerability class. Allowed: authentication, session_management, authorization, injection, cross_site_scripting, cross_site_request_forgery, server_side_request_forgery, xml_external_entity, deserialization, file_handling, business_logic, cryptography, configuration, information_disclosure, client_side, other (common aliases such as sqli, xss, authz, ssrf, xxe are accepted).",
				},
				"outcome": map[string]interface{}{
					"type":        "string",
					"description": "tested_clean | finding_recorded | blocked | skipped | not_applicable. finding_recorded requires vulnerability_id.",
					"enum":        testcoverage.Outcomes,
				},
				"note": map[string]interface{}{
					"type":        "string",
					"description": "Optional evidence or explanation: what request/observation supported tested_clean, why it was blocked/skipped/not_applicable, or a pointer into the finding evidence.",
				},
				"vulnerability_id": map[string]interface{}{
					"type":        "string",
					"description": "Required when outcome is finding_recorded: the ID of a finding in this project returned by record_vulnerability.",
				},
			},
			"required": []string{"surface", "risk_area", "outcome"},
		},
	}
	mcpServer.RegisterTool(recordTool, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		projectID, convID, err := testCoverageProject(db, ctx)
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		entry := &testcoverage.Entry{
			ProjectID:       projectID,
			ConversationID:  convID,
			Surface:         strArg(args, "surface"),
			RiskArea:        strArg(args, "risk_area"),
			Outcome:         strArg(args, "outcome"),
			Note:            strArg(args, "note"),
			VulnerabilityID: strArg(args, "vulnerability_id"),
		}
		if err := testcoverage.NormalizeEntry(entry); err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		if entry.Outcome == testcoverage.OutcomeFindingRecorded {
			vuln, err := db.GetVulnerability(entry.VulnerabilityID)
			if err != nil || vuln == nil {
				return textResult(fmt.Sprintf("error: linked vulnerability_id %q was not found in this project; record the finding first with record_vulnerability and use its returned ID", entry.VulnerabilityID), true), nil
			}
			if strings.TrimSpace(vuln.ProjectID) != projectID {
				return textResult(fmt.Sprintf("error: vulnerability_id %q belongs to a different project and cannot be linked here", entry.VulnerabilityID), true), nil
			}
		}
		saved, err := db.UpsertTestCoverageEntry(entry)
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		if logger != nil {
			logger.Info("test coverage entry saved",
				zap.String("project_id", saved.ProjectID),
				zap.String("surface", saved.Surface),
				zap.String("risk_area", saved.RiskArea),
				zap.String("outcome", saved.Outcome),
				zap.String("provenance", saved.Provenance),
			)
		}
		msg := fmt.Sprintf("coverage entry saved (agent_reported).\nid: %s\nsurface: %s\nrisk_area: %s\noutcome: %s\nprovenance: %s",
			saved.ID, saved.Surface, saved.RiskArea, saved.Outcome, saved.Provenance)
		if saved.VulnerabilityID != "" {
			msg += "\nvulnerability_id: " + saved.VulnerabilityID
		}
		msg += "\nThis entry is the agent's claim and will be reconciled against machine-observed executions and findings in reports."
		return textResult(msg, false), nil
	})

	listTool := mcp.Tool{
		Name: builtin.ToolListTestCoverage,
		Description: "List the project's agent-reported test coverage ledger entries, optionally filtered by surface, risk_area or outcome. " +
			"Entries are agent claims (provenance agent_reported), not machine-observed proof; reports reconcile them against recorded executions and findings.",
		ShortDescription: "List agent-reported test coverage entries",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"surface":   map[string]interface{}{"type": "string", "description": "Optional exact surface filter."},
				"risk_area": map[string]interface{}{"type": "string", "description": "Optional risk_area filter."},
				"outcome":   map[string]interface{}{"type": "string", "description": "Optional outcome filter."},
			},
		},
	}
	mcpServer.RegisterTool(listTool, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		projectID, _, err := testCoverageProject(db, ctx)
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		entries, err := db.ListTestCoverageEntries(projectID, testcoverage.Filter{
			Surface:  strArg(args, "surface"),
			RiskArea: strArg(args, "risk_area"),
			Outcome:  strArg(args, "outcome"),
		})
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		if len(entries) == 0 {
			return textResult("No agent-reported test coverage entries recorded for this project yet. Provenance: agent_reported.", false), nil
		}
		var b strings.Builder
		fmt.Fprintf(&b, "Agent-reported test coverage entries: %d (provenance: agent_reported; these are claims reconciled in reports against machine-observed state)\n", len(entries))
		for _, e := range entries {
			fmt.Fprintf(&b, "- id=%s | surface=%s | risk_area=%s | outcome=%s", e.ID, e.Surface, e.RiskArea, e.Outcome)
			if e.VulnerabilityID != "" {
				fmt.Fprintf(&b, " | vulnerability_id=%s", e.VulnerabilityID)
			}
			if e.Note != "" {
				fmt.Fprintf(&b, " | note=%s", e.Note)
			}
			b.WriteString("\n")
		}
		return textResult(b.String(), false), nil
	})
}

func testCoverageProject(db *database.DB, ctx context.Context) (projectID, conversationID string, err error) {
	convID := conversationIDFromToolCtx(ctx)
	if convID == "" {
		if id := agent.ConversationIDFromContext(ctx); id != "" {
			convID = id
		}
	}
	if convID == "" {
		return "", "", fmt.Errorf("cannot resolve the current conversation; use this tool within a conversation bound to a project")
	}
	pid, err := db.GetConversationProjectID(convID)
	if err != nil {
		return "", "", err
	}
	if strings.TrimSpace(pid) == "" {
		return "", "", fmt.Errorf("the current conversation is not bound to a project; select a project in the conversation first")
	}
	return strings.TrimSpace(pid), convID, nil
}
