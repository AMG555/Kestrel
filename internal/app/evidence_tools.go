package app

import (
	"context"
	"fmt"
	"strings"

	"kestrel/internal/artifact"
	"kestrel/internal/database"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"

	"go.uber.org/zap"
)

// registerEvidenceTools exposes verifiable finding evidence to the agent: the
// exact bytes that demonstrate, verify or support a finding, content-addressed
// so a report can re-hash them at export time and flag anything that no longer
// matches what was recorded.
//
// Until now a finding carried only free-text evidence, so a reader had to take
// the prose on trust. These tools let an agent (or an operator) bind the raw
// capture — request and response bytes, a command and its output — alongside a
// role that says what it proves and an origin that says whether the agent typed
// it or Kestrel read it from a recorded tool execution. The bytes the agent
// supplies are always recorded as agent_reported; only a capture pulled from the
// tool-execution store is marked machine_observed, so the origin field is never
// inflated.
func registerEvidenceTools(mcpServer *mcp.Server, db *database.DB, logger *zap.Logger) {
	if mcpServer == nil || db == nil {
		return
	}

	bindTool := mcp.Tool{
		Name: builtin.ToolBindFindingEvidence,
		Description: "Bind verifiable evidence to a finding: the exact bytes that demonstrate, verify or support it. Each ref supplies " +
			"either `content` (the capture you observed; `kind` is then required) or a `tool_execution_id` (Kestrel reads the recorded " +
			"output itself and marks it machine_observed). Every artifact is content-addressed (SHA-256) and tagged with a `role` " +
			"(" + strings.Join(artifact.Roles(), "/") + "), so a report can re-verify it and show what it proves. Content an agent " +
			"supplies is recorded as agent_reported. Requires vulnerability:write and access to the finding.",
		ShortDescription: "Bind content-addressed, role-tagged evidence to a finding",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"vulnerability_id": map[string]interface{}{
					"type":        "string",
					"description": "The finding to bind the evidence to.",
				},
				"refs": map[string]interface{}{
					"type":        "array",
					"description": "One or more artifacts to append to the finding's evidence, in order.",
					"maxItems":    artifact.MaxRefsPerCall,
					"items": map[string]interface{}{
						"type": "object",
						"properties": map[string]interface{}{
							"kind": map[string]interface{}{
								"type":        "string",
								"enum":        artifact.Kinds(),
								"description": "What the capture is. Required when supplying content.",
							},
							"role": map[string]interface{}{
								"type":        "string",
								"enum":        artifact.Roles(),
								"description": "What the capture proves within the finding. Default: supporting.",
							},
							"note": map[string]interface{}{
								"type":        "string",
								"description": "A short single-line label for the capture.",
							},
							"content": map[string]interface{}{
								"type":        "string",
								"description": "The raw capture, stored verbatim (bounded). Provide this or tool_execution_id, not both.",
							},
							"tool_execution_id": map[string]interface{}{
								"type":        "string",
								"description": "Id of a recorded tool execution whose output should be bound as machine_observed evidence, instead of supplying content.",
							},
						},
					},
				},
			},
			"required": []string{"vulnerability_id", "refs"},
		},
	}

	mcpServer.RegisterTool(bindTool, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		vulnID := strArg(args, "vulnerability_id")
		if vulnID == "" {
			return textResult("error: vulnerability_id is required", true), nil
		}
		refs, _ := args["refs"].([]interface{})
		if len(refs) == 0 {
			return textResult("error: refs is required (at least one artifact)", true), nil
		}
		if len(refs) > artifact.MaxRefsPerCall {
			return textResult(fmt.Sprintf("error: too many refs (%d); at most %d per call", len(refs), artifact.MaxRefsPerCall), true), nil
		}

		vuln, err := db.GetVulnerability(vulnID)
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		if vuln == nil {
			return textResult(fmt.Sprintf("error: no such finding %q", vulnID), true), nil
		}
		convID := conversationIDFromToolCtx(ctx)
		if convID == "" {
			convID = vuln.ConversationID
		}

		bound := make([]*database.FindingEvidence, 0, len(refs))
		for i, raw := range refs {
			ref, ok := raw.(map[string]interface{})
			if !ok {
				return textResult(fmt.Sprintf("error: refs[%d] must be an object", i), true), nil
			}
			rec, err := evidenceFromRef(db, ref)
			if err != nil {
				return textResult(fmt.Sprintf("error: refs[%d]: %v", i, err), true), nil
			}
			rec.VulnerabilityID = vulnID
			rec.ProjectID = vuln.ProjectID
			rec.ConversationID = convID
			rec.Actor = "agent"
			saved, err := db.AddFindingEvidence(rec)
			if err != nil {
				return textResult(fmt.Sprintf("error: refs[%d]: %v", i, err), true), nil
			}
			bound = append(bound, saved)
		}

		if logger != nil {
			logger.Info("finding evidence bound",
				zap.String("vulnerability_id", vulnID),
				zap.Int("artifacts", len(bound)),
			)
		}
		return textResult(renderBoundEvidence(vulnID, bound), false), nil
	})

	getTool := mcp.Tool{
		Name: builtin.ToolGetFindingEvidence,
		Description: "Read the verifiable evidence bound to a finding: each artifact's role, kind, origin, SHA-256 and size, with a " +
			"`verified` flag re-computed from the stored bytes. Pass include_content=true to embed the raw capture. Requires " +
			"vulnerability:read and access to the finding.",
		ShortDescription: "Read a finding's bound, content-addressed evidence",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"vulnerability_id": map[string]interface{}{
					"type":        "string",
					"description": "The finding whose evidence to read.",
				},
				"include_content": map[string]interface{}{
					"type":        "boolean",
					"description": "Embed each artifact's raw content (bounded) in the result. Default false returns the manifest only.",
				},
			},
			"required": []string{"vulnerability_id"},
		},
	}

	mcpServer.RegisterTool(getTool, func(_ context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		vulnID := strArg(args, "vulnerability_id")
		if vulnID == "" {
			return textResult("error: vulnerability_id is required", true), nil
		}
		list, err := db.ListFindingEvidence(vulnID)
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		includeContent := boolArg(args, "include_content")
		return textResult(renderFindingEvidence(vulnID, list, includeContent), false), nil
	})
}

// evidenceFromRef turns one tool argument object into an artifact, without the
// finding binding (which the caller sets). It enforces the exactly-one-source
// rule and, for a machine-observed ref, reads the recorded output itself.
func evidenceFromRef(db *database.DB, ref map[string]interface{}) (*database.FindingEvidence, error) {
	content := strArg(ref, "content")
	execID := strArg(ref, "tool_execution_id")
	switch {
	case content == "" && execID == "":
		return nil, fmt.Errorf("a ref needs either content or tool_execution_id")
	case content != "" && execID != "":
		return nil, fmt.Errorf("a ref has either content or tool_execution_id, not both")
	}

	rec := &database.FindingEvidence{Role: strArg(ref, "role"), Note: strArg(ref, "note")}
	if execID != "" {
		exec, err := db.GetToolExecution(execID)
		if err != nil {
			return nil, fmt.Errorf("look up tool execution: %w", err)
		}
		if exec == nil {
			return nil, fmt.Errorf("no such tool execution %q", execID)
		}
		captured := mcp.ToolResultPlainText(exec.Result)
		if strings.TrimSpace(captured) == "" {
			return nil, fmt.Errorf("tool execution %q recorded no output to bind", execID)
		}
		rec.Content = captured
		rec.Origin = string(artifact.OriginMachineObserved)
		rec.SourceExecution = execID
		rec.Kind = strArg(ref, "kind")
		if rec.Kind == "" {
			rec.Kind = string(artifact.KindOutput)
		}
		if rec.Note == "" {
			rec.Note = "tool execution " + execID + " (" + exec.ToolName + ")"
		}
		return rec, nil
	}

	rec.Content = content
	rec.Origin = string(artifact.OriginAgentReported)
	rec.Kind = strArg(ref, "kind")
	if rec.Kind == "" {
		return nil, fmt.Errorf("kind is required when supplying content (want one of: %s)", strings.Join(artifact.Kinds(), ", "))
	}
	return rec, nil
}

// renderBoundEvidence summarizes what a bind call appended.
func renderBoundEvidence(vulnID string, bound []*database.FindingEvidence) string {
	var b strings.Builder
	fmt.Fprintf(&b, "bound %d evidence artifact(s) to finding %s:\n", len(bound), vulnID)
	for _, e := range bound {
		fmt.Fprintf(&b, "\n- %s [%s/%s, %s] sha256 %s (%d bytes)\n  %s\n",
			e.ID, e.Kind, e.Role, e.Origin, e.SHA256, e.Size, e.Note)
	}
	b.WriteString("\nEach artifact is re-verified against its hash whenever it is read or exported.")
	return b.String()
}

// renderFindingEvidence lists a finding's evidence with the verification result
// recomputed from the stored bytes, so a tampered or truncated capture shows as
// unverified rather than trusted.
func renderFindingEvidence(vulnID string, list []*database.FindingEvidence, includeContent bool) string {
	if len(list) == 0 {
		return fmt.Sprintf("finding %s has no bound evidence.", vulnID)
	}
	verified := 0
	var b strings.Builder
	fmt.Fprintf(&b, "finding %s has %d evidence artifact(s):\n", vulnID, len(list))
	for i, e := range list {
		ok := artifact.Verify(e.Content, e.SHA256)
		if ok {
			verified++
		}
		state := "UNVERIFIED (content does not match its recorded hash)"
		if ok {
			state = "verified"
		}
		fmt.Fprintf(&b, "\n%d. %s [%s/%s, %s] sha256 %s (%d bytes) — %s\n", i+1, e.ID, e.Kind, e.Role, e.Origin, e.SHA256, e.Size, state)
		if e.Note != "" {
			fmt.Fprintf(&b, "   note: %s\n", e.Note)
		}
		if includeContent {
			fmt.Fprintf(&b, "   content:\n%s\n", e.Content)
		}
	}
	fmt.Fprintf(&b, "\n%d of %d verified.", verified, len(list))
	return b.String()
}
