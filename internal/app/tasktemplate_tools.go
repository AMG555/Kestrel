package app

import (
	"context"
	"fmt"
	"strings"

	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"
	"kestrel/internal/tasktemplate"

	"go.uber.org/zap"
)

// registerTaskTemplateTools exposes Kestrel's reusable engagement task
// templates to the agent. Both tools are read-only: templates are inert
// methodology guidance that name existing tool recipes, wordlists, playbooks
// and scan modes, and never widen scope, install tools or execute anything
// themselves. The caller's normal permission, scope, egress, approval and
// budget rules still apply to every action the agent takes afterwards.
//
// The tools are registered only when task_templates.enabled is set, so the
// zero-config MCP tool inventory stays unchanged.
func registerTaskTemplateTools(mcpServer *mcp.Server, catalog *tasktemplate.Catalog, logger *zap.Logger) {
	if mcpServer == nil || catalog == nil {
		return
	}
	if logger == nil {
		logger = zap.NewNop()
	}

	mcpServer.RegisterTool(mcp.Tool{
		Name:             builtin.ToolListTaskTemplates,
		ShortDescription: "List engagement task templates and their categories",
		Description: "List Kestrel's reusable engagement task templates, optionally filtered to one category from the closed " +
			"vocabulary (recon, web, api, identity, network, cloud, code, triage, retest). Each row names the template id, " +
			"title, category, summary, tags, whether it came from an operator directory, and its typed relations to other " +
			"templates. Templates are recommendations only: they never widen scope or run tools on their own. Use " +
			"get_task_template to read the full instruction and recommended tools, wordlists, playbook and scan mode.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"category": map[string]interface{}{
					"type":        "string",
					"description": "Optional category id to filter by, for example web or triage.",
				},
			},
		},
	}, func(_ context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		category := browserStringArg(args, "category")
		templates, err := catalog.List(category)
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		rows := make([]map[string]interface{}, 0, len(templates))
		for _, tmpl := range templates {
			rows = append(rows, taskTemplateRow(tmpl, catalog))
		}
		payload := map[string]interface{}{
			"count":      len(rows),
			"category":   category,
			"categories": catalog.CategorySummaries(),
			"templates":  rows,
		}
		logger.Debug("list_task_templates served", zap.Int("count", len(rows)), zap.String("category", category))
		return jsonResult(payload, false), nil
	})

	mcpServer.RegisterTool(mcp.Tool{
		Name:             builtin.ToolGetTaskTemplate,
		ShortDescription: "Read one engagement task template",
		Description: "Return one task template by id: its summary and starting instruction, recommended existing tool recipes, " +
			"bundled wordlists, optional playbook and scan mode, and resolved relation targets (prerequisite, follow_up, " +
			"related). Guidance only — the template does not install tools, widen scope or run anything itself; scope, " +
			"egress, approval and budget rules still apply. Use list_task_templates for the available ids.",
		InputSchema: map[string]interface{}{
			"type":     "object",
			"required": []string{"id"},
			"properties": map[string]interface{}{
				"id": map[string]interface{}{
					"type":        "string",
					"description": "Task template id from list_task_templates, for example web-app-baseline.",
				},
			},
		},
	}, func(_ context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		id := browserStringArg(args, "id")
		if id == "" {
			return textResult("error: id is required; call list_task_templates for the available ids", true), nil
		}
		tmpl, ok := catalog.Get(id)
		if !ok {
			ids := make([]string, 0, len(catalog.Templates()))
			for _, item := range catalog.Templates() {
				ids = append(ids, item.ID)
			}
			return textResult(fmt.Sprintf("error: no such task template %q (available: %s)", id, strings.Join(ids, ", ")), true), nil
		}
		category, _ := tasktemplate.LookupCategory(tmpl.Category)
		relations := make([]map[string]interface{}, 0, len(tmpl.Relations))
		for _, rel := range tmpl.Relations {
			row := map[string]interface{}{"kind": rel.Kind, "target": rel.Target}
			if target, ok := catalog.Get(rel.Target); ok {
				row["title"] = target.Title
				row["category"] = target.Category
				row["operator"] = catalog.IsOperator(target.ID)
			}
			relations = append(relations, row)
		}
		payload := map[string]interface{}{
			"template":  tmpl,
			"category":  category,
			"operator":  catalog.IsOperator(tmpl.ID),
			"relations": relations,
		}
		return jsonResult(payload, false), nil
	})
}

func taskTemplateRow(tmpl tasktemplate.Template, catalog *tasktemplate.Catalog) map[string]interface{} {
	return map[string]interface{}{
		"id":        tmpl.ID,
		"title":     tmpl.Title,
		"category":  tmpl.Category,
		"summary":   tmpl.Summary,
		"tags":      tmpl.Tags,
		"operator":  catalog.IsOperator(tmpl.ID),
		"relations": tmpl.Relations,
	}
}
