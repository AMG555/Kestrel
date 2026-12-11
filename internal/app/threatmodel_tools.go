package app

import (
	"context"
	"fmt"
	"strings"

	"kestrel/internal/database"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"
	"kestrel/internal/threatmodel"

	"go.uber.org/zap"
)

// registerThreatModelTools registers the threat-model store tools. A threat
// model is expensive to build and cheap to reuse: the trust boundaries, entry
// points, assets and threats for a target do not change between runs, so a
// fresh assessment reads the model a previous run left behind instead of
// reconstructing it. The store is keyed by a normalized target identity, so two
// runs that name the same target differently (trailing slash, explicit port,
// http vs https) resolve to one model.
func registerThreatModelTools(mcpServer *mcp.Server, db *database.DB, logger *zap.Logger) {
	if mcpServer == nil || db == nil {
		return
	}

	upsertTool := mcp.Tool{
		Name: builtin.ToolUpsertThreatModel,
		Description: "Write or update the project's threat model for a target so a later run reuses it instead of rebuilding it. " +
			"The model is keyed by the normalized identity of `target` (its host, or a CIDR's network), so http/https, a trailing slash or an explicit port all resolve to the same model. " +
			"Provide the structured shape (summary, assets, trust boundaries, entry points, threats with likelihood/impact/mitigations, assumptions); an update preserves the original creation time and advances the version. " +
			"Requires the current conversation to be bound to a project.",
		ShortDescription: "Write/update the reusable threat model for a target (keyed by normalized identity)",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"target": map[string]interface{}{
					"type":        "string",
					"description": "The target the model describes (URL, host or CIDR). Its normalized identity is the store key.",
				},
				"summary": map[string]interface{}{
					"type":        "string",
					"description": "A short statement of the target's purpose, exposure and overall risk posture.",
				},
				"assets": map[string]interface{}{
					"type":        "array",
					"items":       map[string]interface{}{"type": "string"},
					"description": "In-scope assets and components.",
				},
				"trust_boundaries": map[string]interface{}{
					"type":        "array",
					"items":       map[string]interface{}{"type": "string"},
					"description": "Trust boundaries crossed by the target.",
				},
				"entry_points": map[string]interface{}{
					"type":        "array",
					"items":       map[string]interface{}{"type": "string"},
					"description": "Reachable entry points and input surfaces.",
				},
				"threats": map[string]interface{}{
					"type": "array",
					"items": map[string]interface{}{
						"type": "object",
						"properties": map[string]interface{}{
							"title":       map[string]interface{}{"type": "string"},
							"category":    map[string]interface{}{"type": "string"},
							"component":   map[string]interface{}{"type": "string"},
							"likelihood":  map[string]interface{}{"type": "string", "enum": []string{"low", "medium", "high"}},
							"impact":      map[string]interface{}{"type": "string", "enum": []string{"low", "medium", "high"}},
							"mitigations": map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}},
						},
						"required": []string{"title"},
					},
					"description": "Named threats with their likelihood, impact and mitigations.",
				},
				"assumptions": map[string]interface{}{
					"type":        "array",
					"items":       map[string]interface{}{"type": "string"},
					"description": "Assumptions the model rests on.",
				},
			},
			"required": []string{"target", "summary"},
		},
	}
	mcpServer.RegisterTool(upsertTool, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		projectID, err := threatModelProject(db, ctx)
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		model, err := threatModelFromArgs(args)
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		model.ProjectID = projectID
		saved, err := db.UpsertThreatModel(model)
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		if logger != nil {
			logger.Info("threat model saved",
				zap.String("project_id", saved.ProjectID),
				zap.String("identity", saved.Identity),
				zap.Int("version", saved.Version),
				zap.Int("threats", len(saved.Threats)),
			)
		}
		return textResult(fmt.Sprintf("threat model saved.\nidentity: %s\nversion: %d\nthreats: %d\nReuse it in a later run with get_threat_model.",
			saved.Identity, saved.Version, len(saved.Threats)), false), nil
	})

	getTool := mcp.Tool{
		Name: builtin.ToolGetThreatModel,
		Description: "Read the project's stored threat model for a target, keyed by the target's normalized identity, so a run reuses the model a previous run recorded. " +
			"Returns the full model (summary, assets, trust boundaries, entry points, threats, assumptions) or states that none has been recorded yet.",
		ShortDescription: "Read the reusable threat model for a target",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"target": map[string]interface{}{
					"type":        "string",
					"description": "The target to look up (URL, host or CIDR).",
				},
			},
			"required": []string{"target"},
		},
	}
	mcpServer.RegisterTool(getTool, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		projectID, err := threatModelProject(db, ctx)
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		target := strArg(args, "target")
		if target == "" {
			return textResult("error: target is required", true), nil
		}
		model, err := db.GetThreatModel(projectID, threatmodel.Identity(target))
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		if model == nil {
			return textResult(fmt.Sprintf("No threat model is recorded for %s (identity %s). Build one with upsert_threat_model so later runs reuse it.",
				target, threatmodel.Identity(target)), false), nil
		}
		return textResult(renderThreatModel(model), false), nil
	})

	listTool := mcp.Tool{
		Name:             builtin.ToolListThreatModels,
		Description:      "List the project's stored threat models (one per normalized target identity) with their version and last update, so you can see what can be reused before rebuilding one.",
		ShortDescription: "List the project's reusable threat models",
		InputSchema: map[string]interface{}{
			"type":       "object",
			"properties": map[string]interface{}{},
		},
	}
	mcpServer.RegisterTool(listTool, func(ctx context.Context, _ map[string]interface{}) (*mcp.ToolResult, error) {
		projectID, err := threatModelProject(db, ctx)
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		models, err := db.ListThreatModels(projectID)
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		if len(models) == 0 {
			return textResult("No threat models are recorded for this project yet.", false), nil
		}
		var b strings.Builder
		fmt.Fprintf(&b, "%d threat model(s):\n", len(models))
		for _, m := range models {
			fmt.Fprintf(&b, "  - %s (v%d, %s): %s\n", m.Identity, m.Version, m.UpdatedAt.Format("2006-01-02"), m.Summary)
		}
		return textResult(strings.TrimRight(b.String(), "\n"), false), nil
	})
}

// threatModelProject resolves the project the current conversation is bound to.
// It accepts either the agent request context or the MCP run context so the
// tool works on both dispatch paths.
func threatModelProject(db *database.DB, ctx context.Context) (string, error) {
	convID := conversationIDFromToolCtx(ctx)
	if convID == "" {
		return "", fmt.Errorf("cannot resolve the current conversation; use this tool within a conversation bound to a project")
	}
	pid, err := db.GetConversationProjectID(convID)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(pid) == "" {
		return "", fmt.Errorf("the current conversation is not bound to a project; select a project in the conversation first")
	}
	return pid, nil
}

// threatModelFromArgs builds a threat model from the tool arguments.
func threatModelFromArgs(args map[string]interface{}) (*threatmodel.Model, error) {
	target := strArg(args, "target")
	if target == "" {
		return nil, fmt.Errorf("target is required")
	}
	model := &threatmodel.Model{
		Target:  target,
		Summary: strArg(args, "summary"),
	}
	var err error
	if model.Assets, err = threatModelListArg(args, "assets"); err != nil {
		return nil, fmt.Errorf("assets: %w", err)
	}
	if model.TrustBoundaries, err = threatModelListArg(args, "trust_boundaries"); err != nil {
		return nil, fmt.Errorf("trust_boundaries: %w", err)
	}
	if model.EntryPoints, err = threatModelListArg(args, "entry_points"); err != nil {
		return nil, fmt.Errorf("entry_points: %w", err)
	}
	if model.Assumptions, err = threatModelListArg(args, "assumptions"); err != nil {
		return nil, fmt.Errorf("assumptions: %w", err)
	}
	if model.Threats, err = threatModelThreatsArg(args["threats"]); err != nil {
		return nil, fmt.Errorf("threats: %w", err)
	}
	return model, nil
}

// threatModelListArg reads an optional array-of-strings argument. An absent
// value yields no items.
func threatModelListArg(args map[string]interface{}, key string) ([]string, error) {
	raw, ok := args[key]
	if !ok || raw == nil {
		return nil, nil
	}
	items, ok := raw.([]interface{})
	if !ok {
		if strs, ok := raw.([]string); ok {
			return strs, nil
		}
		return nil, fmt.Errorf("must be a string array")
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		s, ok := item.(string)
		if !ok {
			return nil, fmt.Errorf("must be a string array")
		}
		out = append(out, s)
	}
	return out, nil
}

// threatModelThreatsArg reads the optional array of threat objects.
func threatModelThreatsArg(raw interface{}) ([]threatmodel.Threat, error) {
	if raw == nil {
		return nil, nil
	}
	items, ok := raw.([]interface{})
	if !ok {
		return nil, fmt.Errorf("must be an array of threat objects")
	}
	out := make([]threatmodel.Threat, 0, len(items))
	for i, item := range items {
		obj, ok := item.(map[string]interface{})
		if !ok {
			return nil, fmt.Errorf("threat %d must be an object", i+1)
		}
		threat := threatmodel.Threat{
			Title:      strings.TrimSpace(tmStrAny(obj["title"])),
			Category:   strings.TrimSpace(tmStrAny(obj["category"])),
			Component:  strings.TrimSpace(tmStrAny(obj["component"])),
			Likelihood: strings.TrimSpace(tmStrAny(obj["likelihood"])),
			Impact:     strings.TrimSpace(tmStrAny(obj["impact"])),
		}
		if mit, err := threatModelListArg(obj, "mitigations"); err != nil {
			return nil, fmt.Errorf("threat %d mitigations: %w", i+1, err)
		} else {
			threat.Mitigations = mit
		}
		out = append(out, threat)
	}
	return out, nil
}

// renderThreatModel formats a stored model for the model.
func renderThreatModel(m *threatmodel.Model) string {
	if m == nil {
		return "No threat model."
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Threat model for %s (identity %s, v%d, updated %s)\n", m.Target, m.Identity, m.Version, m.UpdatedAt.Format("2006-01-02"))
	fmt.Fprintf(&b, "summary: %s\n", m.Summary)
	tmWriteList(&b, "assets", m.Assets)
	tmWriteList(&b, "trust boundaries", m.TrustBoundaries)
	tmWriteList(&b, "entry points", m.EntryPoints)
	tmWriteList(&b, "assumptions", m.Assumptions)
	if len(m.Threats) > 0 {
		fmt.Fprintf(&b, "threats (%d):\n", len(m.Threats))
		for i, t := range m.Threats {
			rating := ""
			if t.Likelihood != "" || t.Impact != "" {
				rating = fmt.Sprintf(" [likelihood %s, impact %s]", tmOrNone(t.Likelihood), tmOrNone(t.Impact))
			}
			fmt.Fprintf(&b, "  %d. %s%s\n", i+1, t.Title, rating)
			if t.Component != "" || t.Category != "" {
				fmt.Fprintf(&b, "     component %s category %s\n", tmOrNone(t.Component), tmOrNone(t.Category))
			}
			tmWriteList(&b, "     mitigations", t.Mitigations)
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

func tmWriteList(b *strings.Builder, label string, items []string) {
	if len(items) == 0 {
		return
	}
	fmt.Fprintf(b, "%s: %s\n", label, strings.Join(items, "; "))
}

func tmOrNone(s string) string {
	if strings.TrimSpace(s) == "" {
		return "none"
	}
	return s
}

// strAny coerces a JSON string value, empty when absent.
func tmStrAny(v interface{}) string {
	s, _ := v.(string)
	return s
}
