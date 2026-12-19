package app

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"kestrel/internal/apispec"
	"kestrel/internal/config"
	"kestrel/internal/database"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"
	"kestrel/internal/project"
	"kestrel/internal/testcoverage"

	"go.uber.org/zap"
)

const (
	apiInventorySourceWorkspaceFile = "workspace_file"
	apiOperationListDefaultLimit    = 100
	apiOperationListMaxLimit        = 500
	apiIngestOperationPreviewLimit  = 25
	apiCoverageUntestedPreviewLimit = 100

	apiCoverageStateUntested      = "untested"
	apiCoverageStateTested        = "tested"
	apiCoverageStateBlocked       = "blocked"
	apiCoverageStateSkipped       = "skipped"
	apiCoverageStateNotApplicable = "not_applicable"
)

type apiRiskAreaCoverage struct {
	RiskArea        string `json:"risk_area"`
	Outcome         string `json:"outcome"`
	VulnerabilityID string `json:"vulnerability_id,omitempty"`
	EntryID         string `json:"entry_id,omitempty"`
}

type apiOperationCoverage struct {
	State           string                `json:"state"`
	Provenance      string                `json:"provenance"`
	FindingRecorded bool                  `json:"finding_recorded,omitempty"`
	RiskAreas       []apiRiskAreaCoverage `json:"risk_areas,omitempty"`
}

type apiOperationView struct {
	InventoryID string `json:"inventory_id"`
	Source      string `json:"source"`
	apispec.Operation
	Coverage apiOperationCoverage `json:"coverage"`
}

type apiCoverageCounts struct {
	DeclaredOperations      int `json:"declared_operations"`
	TestedOperations        int `json:"tested_operations"`
	UntestedOperations      int `json:"untested_operations"`
	BlockedOperations       int `json:"blocked_operations"`
	SkippedOperations       int `json:"skipped_operations"`
	NotApplicableOperations int `json:"not_applicable_operations"`
	OperationsWithFindings  int `json:"operations_with_findings"`
}

func (c *apiCoverageCounts) add(other apiCoverageCounts) {
	c.DeclaredOperations += other.DeclaredOperations
	c.TestedOperations += other.TestedOperations
	c.UntestedOperations += other.UntestedOperations
	c.BlockedOperations += other.BlockedOperations
	c.SkippedOperations += other.SkippedOperations
	c.NotApplicableOperations += other.NotApplicableOperations
	c.OperationsWithFindings += other.OperationsWithFindings
}

// registerAPITestingTools registers the opt-in operation-level OpenAPI/Swagger
// inventory and test coverage tools. Off by default: unless
// api_testing.enabled is true no tool is registered. Ingestion only reads a
// bounded, confined workspace file and stores declared metadata plus SHA-256
// (never raw specification bytes); coverage is derived by exact canonical
// operation key from the agent-reported coverage ledger, never from an
// untested declaration.
func registerAPITestingTools(mcpServer *mcp.Server, db *database.DB, cfg *config.Config, logger *zap.Logger) {
	if mcpServer == nil || db == nil || cfg == nil || !cfg.APITesting.Enabled {
		if logger != nil {
			logger.Debug("api testing tools not registered (not enabled)")
		}
		return
	}

	ingestTool := mcp.Tool{
		Name: builtin.ToolIngestAPISpec,
		Description: "Ingest an OpenAPI 3.x or Swagger 2.0 specification from the current project's session workspace into a persisted per-project operation inventory. " +
			"Reads a workspace-relative path (stage a server-local file first with stage_workspace_file); the read is confined to the workspace, refuses absolute paths, `..` escapes, symlink components, credential paths and files over api_testing.max_spec_bytes. " +
			"Persists declared operations (method, path, operationId, summary, tags, deprecation, merged parameters, request content types, declared security schemes) plus the title/version/base URLs and SHA-256; raw specification bytes are not stored and no network request is made. " +
			"Each source keeps one active inventory, replaced in place when re-ingested. Declared operations are what the specification says, not proof that an endpoint exists, is reachable, enforces authentication or was tested. Requires a project-bound conversation.",
		ShortDescription: "Ingest an OpenAPI spec from the workspace into a project inventory",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"path": map[string]interface{}{
					"type":        "string",
					"description": "Workspace-relative path of the OpenAPI/Swagger file (YAML or JSON), for example `openapi.yaml` after staging it with stage_workspace_file.",
				},
			},
			"required": []string{"path"},
		},
	}
	mcpServer.RegisterTool(ingestTool, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		projectID, convID, err := testCoverageProject(db, ctx)
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		name := strings.TrimSpace(strArg(args, "path"))
		if name == "" {
			return textResult("error: path is required (workspace-relative OpenAPI/Swagger file)", true), nil
		}
		root := project.WorkspaceRootDir(cfg.Agent.WorkspaceRootDir, projectID, convID)
		deniedPaths := []string{}
		if cfg.Security.PathGuardEffective() {
			deniedPaths = cfg.Security.DeniedPathsEffective()
		}
		input, err := project.ReadWorkspaceFile(root, name, project.WorkspaceReadOptions{
			MaxBytes:    int64(cfg.APITesting.EffectiveMaxSpecBytes()),
			DeniedPaths: deniedPaths,
		})
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		spec, err := apispec.ParseWithLimit(input.Data, cfg.APITesting.EffectiveMaxOperations())
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		saved, err := db.SaveAPISpecInventory(&apispec.Inventory{
			ProjectID:      projectID,
			ConversationID: convID,
			SourceKind:     apiInventorySourceWorkspaceFile,
			Source:         input.Relative,
			SpecSHA256:     input.SHA256,
			Title:          spec.Title,
			Version:        spec.Version,
			BaseURLs:       spec.BaseURLs,
			Unresolved:     spec.Unresolved,
			OperationCount: len(spec.Operations),
			Truncated:      spec.Truncated,
			UnresolvedRefs: spec.UnresolvedRefs,
			Operations:     spec.Operations,
		})
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		if logger != nil {
			logger.Info("api specification inventory saved",
				zap.String("project_id", projectID),
				zap.String("inventory_id", saved.ID),
				zap.String("source", saved.Source),
				zap.String("spec_sha256", saved.SpecSHA256),
				zap.Int("operation_count", saved.OperationCount),
				zap.Bool("truncated", saved.Truncated),
			)
		}
		preview := saved.Operations
		if len(preview) > apiIngestOperationPreviewLimit {
			preview = preview[:apiIngestOperationPreviewLimit]
		}
		return jsonResult(map[string]interface{}{
			"inventory_id":       saved.ID,
			"project_id":         saved.ProjectID,
			"source_kind":        saved.SourceKind,
			"source":             saved.Source,
			"spec_sha256":        saved.SpecSHA256,
			"title":              saved.Title,
			"version":            saved.Version,
			"base_urls":          saved.BaseURLs,
			"unresolved":         saved.Unresolved,
			"unresolved_refs":    saved.UnresolvedRefs,
			"operation_count":    saved.OperationCount,
			"truncated":          saved.Truncated,
			"ingested_at":        saved.IngestedAt,
			"operations_preview": preview,
			"limits": map[string]interface{}{
				"max_spec_bytes": cfg.APITesting.EffectiveMaxSpecBytes(),
				"max_operations": cfg.APITesting.EffectiveMaxOperations(),
				"preview_limit":  apiIngestOperationPreviewLimit,
			},
			"notes": []string{
				"Declared specification metadata only: an operation in this inventory is what the OpenAPI/Swagger document says, not proof that the endpoint exists, is reachable, enforces authentication or was tested.",
				"Raw specification bytes are not stored; only declared metadata and the source SHA-256 are persisted.",
				"Use list_api_operations to inspect the full operation inventory and get_api_coverage to see exact-match agent-reported coverage.",
			},
		}, false), nil
	})

	listTool := mcp.Tool{
		Name: builtin.ToolListAPIOperations,
		Description: "List declared operations from the current project's ingested OpenAPI/Swagger inventories, optionally filtered by inventory_id, HTTP method, path substring, query substring, tag, declared auth_required, or exact coverage state (untested, tested, blocked, skipped, not_applicable). " +
			"Each operation includes its declared metadata and a coverage summary computed by exact canonical match (`METHOD /path`) against the project's agent-reported coverage ledger; blocked/skipped/not_applicable entries are not counted as tested. " +
			"Declared metadata and agent-reported coverage are not machine-observed proof that an endpoint exists or was exercised. Requires a project-bound conversation.",
		ShortDescription: "List declared OpenAPI operations with agent-reported coverage",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"inventory_id": map[string]interface{}{"type": "string", "description": "Optional inventory id; omit to list operations across all current inventories in the project."},
				"method":       map[string]interface{}{"type": "string", "description": "Optional exact HTTP method filter (e.g. GET, POST)."},
				"path":         map[string]interface{}{"type": "string", "description": "Optional case-insensitive substring match over the declared path."},
				"query":        map[string]interface{}{"type": "string", "description": "Optional case-insensitive substring match over method, path, operationId, summary and tags."},
				"tag":          map[string]interface{}{"type": "string", "description": "Optional exact tag filter."},
				"auth_required": map[string]interface{}{
					"type":        "boolean",
					"description": "Optional filter on whether the specification declares a security requirement for the operation.",
				},
				"coverage_state": map[string]interface{}{
					"type":        "string",
					"description": "Optional exact coverage-state filter: untested | tested | blocked | skipped | not_applicable. States come from agent-reported ledger entries matched by exact `METHOD /path`.",
					"enum":        []string{apiCoverageStateUntested, apiCoverageStateTested, apiCoverageStateBlocked, apiCoverageStateSkipped, apiCoverageStateNotApplicable},
				},
				"limit": map[string]interface{}{"type": "integer", "description": "Maximum operations to return (default 100, max 500)."},
			},
		},
	}
	mcpServer.RegisterTool(listTool, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		projectID, _, err := testCoverageProject(db, ctx)
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		filter := apispec.OperationFilter{
			Method: strings.ToUpper(strings.TrimSpace(strArg(args, "method"))),
			Path:   strings.TrimSpace(strArg(args, "path")),
			Query:  strings.TrimSpace(strArg(args, "query")),
			Tag:    strings.TrimSpace(strArg(args, "tag")),
		}
		authRequired, err := optionalBoolArg(args, "auth_required")
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		filter.AuthRequired = authRequired
		coverageState := strings.ToLower(strings.TrimSpace(strArg(args, "coverage_state")))
		if coverageState != "" && !validAPICoverageState(coverageState) {
			return textResult(fmt.Sprintf("error: invalid coverage_state %q; allowed values: %s, %s, %s, %s, %s",
				coverageState, apiCoverageStateUntested, apiCoverageStateTested, apiCoverageStateBlocked,
				apiCoverageStateSkipped, apiCoverageStateNotApplicable), true), nil
		}
		limit := apiOperationListDefaultLimit
		if v, ok := args["limit"]; ok && v != nil {
			requested, convErr := optionalPositiveIntArg(v, "limit")
			if convErr != nil {
				return textResult("error: "+convErr.Error(), true), nil
			}
			if requested > 0 {
				limit = requested
			}
		}
		if limit > apiOperationListMaxLimit {
			limit = apiOperationListMaxLimit
		}
		inventoryID := strings.TrimSpace(strArg(args, "inventory_id"))
		inventories, err := loadProjectAPIInventories(db, projectID, inventoryID)
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		entries, err := db.ListTestCoverageEntries(projectID, testcoverage.Filter{})
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		index := buildAPICoverageIndex(entries)
		matched := 0
		views := make([]apiOperationView, 0, limit)
		for _, inv := range inventories {
			for _, op := range inv.Operations {
				if !matchesAPIOperationFilter(op, filter) {
					continue
				}
				coverage := apiCoverageForOperation(op, index)
				if coverageState != "" && coverage.State != coverageState {
					continue
				}
				matched++
				if len(views) < limit {
					views = append(views, apiOperationView{
						InventoryID: inv.ID,
						Source:      inv.Source,
						Operation:   op,
						Coverage:    coverage,
					})
				}
			}
		}
		payload := map[string]interface{}{
			"project_id":      projectID,
			"inventory_count": len(inventories),
			"inventories":     apiInventorySummaries(inventories),
			"matched":         matched,
			"count":           len(views),
			"truncated":       matched > len(views),
			"operations":      views,
			"filters": map[string]interface{}{
				"inventory_id":   inventoryID,
				"method":         filter.Method,
				"path":           filter.Path,
				"query":          filter.Query,
				"tag":            filter.Tag,
				"auth_required":  filter.AuthRequired,
				"coverage_state": coverageState,
				"limit":          limit,
			},
			"coverage_provenance": testcoverage.ProvenanceAgentReported,
			"note":                "Declared operations are specification metadata, not proof that an endpoint exists or was tested. Coverage states are exact canonical `METHOD /path` matches against the agent-reported test coverage ledger; they are claims, not machine-observed proof, and blocked/skipped/not_applicable entries are not counted as tested.",
		}
		if len(views) == 0 {
			if len(inventories) == 0 {
				payload["note"] = "No API specification inventory has been ingested for this project yet. Stage a specification into the workspace and call ingest_api_spec first."
			} else {
				payload["note"] = "No declared operations matched the filters. " + payload["note"].(string)
			}
		}
		return jsonResult(payload, false), nil
	})

	recordTool := mcp.Tool{
		Name: builtin.ToolRecordAPIOperationTest,
		Description: "Record one agent-reported coverage entry for a previously ingested declared API operation. " +
			"Verifies that method and path match a declared operation in the project's inventory (exact canonical `METHOD /path`, optionally narrowed by inventory_id), then writes to the same project coverage ledger as record_test_coverage using that canonical surface and agent_reported provenance. " +
			"Outcomes: tested_clean for a class actually exercised with no issue, finding_recorded with the vulnerability_id of a finding in this project, blocked, skipped or not_applicable. " +
			"This is the agent's claim and is reconciled in reports against machine-observed executions and findings; recording an outcome never proves an operation exists or was exercised. Requires a project-bound conversation and project:write.",
		ShortDescription: "Record agent-reported test coverage for a declared API operation",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"inventory_id": map[string]interface{}{"type": "string", "description": "Optional inventory id; when omitted the operation may come from any current inventory in the project."},
				"method":       map[string]interface{}{"type": "string", "description": "Declared HTTP method of the operation (e.g. GET, POST)."},
				"path":         map[string]interface{}{"type": "string", "description": "Declared path exactly as written in the specification, including template braces (e.g. /api/users/{id})."},
				"risk_area":    map[string]interface{}{"type": "string", "description": "Risk area or vulnerability class (same vocabulary/aliases as record_test_coverage, e.g. injection, authorization, xss, sqli, broken_access_control alias access_control)."},
				"outcome": map[string]interface{}{
					"type":        "string",
					"description": "tested_clean | finding_recorded | blocked | skipped | not_applicable. finding_recorded requires vulnerability_id.",
					"enum":        testcoverage.Outcomes,
				},
				"note": map[string]interface{}{"type": "string", "description": "Optional evidence or explanation for the outcome."},
				"vulnerability_id": map[string]interface{}{
					"type":        "string",
					"description": "Required when outcome is finding_recorded: the ID of a finding in this project returned by record_vulnerability.",
				},
			},
			"required": []string{"method", "path", "risk_area", "outcome"},
		},
	}
	mcpServer.RegisterTool(recordTool, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		projectID, convID, err := testCoverageProject(db, ctx)
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		method := strings.ToUpper(strings.TrimSpace(strArg(args, "method")))
		path := strings.TrimSpace(strArg(args, "path"))
		if method == "" || path == "" {
			return textResult("error: method and path are required (the declared operation)", true), nil
		}
		if !apispec.IsHTTPMethod(method) {
			return textResult(fmt.Sprintf("error: unsupported HTTP method %q", method), true), nil
		}
		if !strings.HasPrefix(path, "/") {
			return textResult("error: path must be the declared path starting with /", true), nil
		}
		key := apispec.OperationKey(method, path)
		inventories, err := loadProjectAPIInventories(db, projectID, strings.TrimSpace(strArg(args, "inventory_id")))
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		matchingInventories := make([]string, 0)
		for _, inv := range inventories {
			for _, op := range inv.Operations {
				if op.Key() == key {
					matchingInventories = append(matchingInventories, inv.ID)
					break
				}
			}
		}
		if len(matchingInventories) == 0 {
			if len(inventories) == 0 {
				return textResult("error: no API specification inventory has been ingested for this project; call ingest_api_spec before recording operation coverage", true), nil
			}
			return textResult(fmt.Sprintf("error: operation %q is not declared in the selected API specification inventory; use list_api_operations to see declared operations", key), true), nil
		}
		entry := &testcoverage.Entry{
			ProjectID:       projectID,
			ConversationID:  convID,
			Surface:         key,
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
			logger.Info("api operation test coverage saved",
				zap.String("project_id", saved.ProjectID),
				zap.String("surface", saved.Surface),
				zap.String("risk_area", saved.RiskArea),
				zap.String("outcome", saved.Outcome),
				zap.String("provenance", saved.Provenance),
			)
		}
		return jsonResult(map[string]interface{}{
			"project_id":    projectID,
			"operation":     key,
			"inventory_ids": matchingInventories,
			"entry":         saved,
			"provenance":    saved.Provenance,
			"note":          "Agent-reported coverage claim, reconciled in reports against machine-observed executions and findings; it is not proof that the operation exists or was exercised. Blocked/skipped/not_applicable entries are not counted as tested.",
		}, false), nil
	})

	coverageTool := mcp.Tool{
		Name: builtin.ToolGetAPICoverage,
		Description: "Summarize declared-vs-covered operations for the project's ingested OpenAPI/Swagger inventories. " +
			"Coverage is computed by exact canonical `METHOD /path` matching of declared operations to entries in the agent-reported test coverage ledger: tested_operations counts only operations with at least one tested_clean or finding_recorded claim; blocked, skipped, not_applicable and operations with no ledger entry are reported separately and never counted as tested. " +
			"The ledger is agent_reported, not machine-observed proof, and declared operations are specification metadata rather than proof of existence or testing. Requires a project-bound conversation.",
		ShortDescription: "Summarize declared API operation coverage from the agent-reported ledger",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"inventory_id": map[string]interface{}{"type": "string", "description": "Optional inventory id; omit to summarize all current inventories in the project."},
			},
		},
	}
	mcpServer.RegisterTool(coverageTool, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		projectID, _, err := testCoverageProject(db, ctx)
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		inventories, err := loadProjectAPIInventories(db, projectID, strings.TrimSpace(strArg(args, "inventory_id")))
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		entries, err := db.ListTestCoverageEntries(projectID, testcoverage.Filter{})
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		index := buildAPICoverageIndex(entries)
		var overall apiCoverageCounts
		inventoryViews := make([]map[string]interface{}, 0, len(inventories))
		for _, inv := range inventories {
			counts := apiCoverageCounts{}
			untested := make([]map[string]interface{}, 0)
			untestedTruncated := false
			for _, op := range inv.Operations {
				coverage := apiCoverageForOperation(op, index)
				counts.DeclaredOperations++
				if coverage.FindingRecorded {
					counts.OperationsWithFindings++
				}
				switch coverage.State {
				case apiCoverageStateTested:
					counts.TestedOperations++
				case apiCoverageStateBlocked:
					counts.BlockedOperations++
				case apiCoverageStateSkipped:
					counts.SkippedOperations++
				case apiCoverageStateNotApplicable:
					counts.NotApplicableOperations++
				default:
					counts.UntestedOperations++
					if len(untested) < apiCoverageUntestedPreviewLimit {
						untested = append(untested, map[string]interface{}{
							"method":         op.Method,
							"path":           op.Path,
							"operation_id":   op.OperationID,
							"summary":        op.Summary,
							"tags":           op.Tags,
							"auth_required":  op.AuthRequired,
							"coverage_state": coverage.State,
						})
					} else {
						untestedTruncated = true
					}
				}
			}
			overall.add(counts)
			inventoryViews = append(inventoryViews, map[string]interface{}{
				"inventory_id":         inv.ID,
				"source":               inv.Source,
				"source_kind":          inv.SourceKind,
				"spec_sha256":          inv.SpecSHA256,
				"title":                inv.Title,
				"version":              inv.Version,
				"operation_count":      inv.OperationCount,
				"truncated":            inv.Truncated,
				"coverage":             counts,
				"untested_operations":  untested,
				"untested_truncated":   untestedTruncated,
				"untested_preview_cap": apiCoverageUntestedPreviewLimit,
			})
		}
		payload := map[string]interface{}{
			"project_id":       projectID,
			"provenance":       testcoverage.ProvenanceAgentReported,
			"machine_observed": false,
			"inventory_count":  len(inventories),
			"summary":          overall,
			"inventories":      inventoryViews,
			"notes": []string{
				"Coverage is derived from the agent-reported test coverage ledger matched by exact canonical `METHOD /path`; it is a claim, not machine-observed proof that an operation exists or was exercised.",
				"Declared operations are OpenAPI/Swagger metadata. No ledger entry means untested; blocked, skipped and not_applicable entries are reported separately and are never counted as tested.",
				"This operation inventory and its agent-reported coverage do not replace the host-level machine-observed surface coverage ledger.",
			},
		}
		if len(inventories) == 0 {
			payload["note"] = "No API specification inventory has been ingested for this project yet. Stage a specification into the workspace and call ingest_api_spec first."
		}
		return jsonResult(payload, false), nil
	})
}

func validAPICoverageState(state string) bool {
	switch state {
	case apiCoverageStateUntested, apiCoverageStateTested, apiCoverageStateBlocked,
		apiCoverageStateSkipped, apiCoverageStateNotApplicable:
		return true
	default:
		return false
	}
}

func optionalBoolArg(args map[string]interface{}, key string) (*bool, error) {
	raw, ok := args[key]
	if !ok || raw == nil {
		return nil, nil
	}
	value, ok := raw.(bool)
	if !ok {
		return nil, fmt.Errorf("%s must be a boolean", key)
	}
	return &value, nil
}

func loadProjectAPIInventories(db *database.DB, projectID, inventoryID string) ([]*apispec.Inventory, error) {
	inventoryID = strings.TrimSpace(inventoryID)
	if inventoryID != "" {
		inv, err := db.GetAPISpecInventory(projectID, inventoryID)
		if err != nil {
			return nil, err
		}
		if inv == nil {
			return nil, fmt.Errorf("api specification inventory %q was not found in this project", inventoryID)
		}
		return []*apispec.Inventory{inv}, nil
	}
	listed, err := db.ListAPISpecInventories(projectID)
	if err != nil {
		return nil, err
	}
	out := make([]*apispec.Inventory, 0, len(listed))
	for _, meta := range listed {
		full, err := db.GetAPISpecInventory(projectID, meta.ID)
		if err != nil {
			return nil, err
		}
		if full != nil {
			out = append(out, full)
		}
	}
	return out, nil
}

func apiInventorySummaries(inventories []*apispec.Inventory) []map[string]interface{} {
	out := make([]map[string]interface{}, 0, len(inventories))
	for _, inv := range inventories {
		out = append(out, map[string]interface{}{
			"inventory_id":    inv.ID,
			"source":          inv.Source,
			"source_kind":     inv.SourceKind,
			"spec_sha256":     inv.SpecSHA256,
			"title":           inv.Title,
			"version":         inv.Version,
			"base_urls":       inv.BaseURLs,
			"unresolved":      inv.Unresolved,
			"unresolved_refs": inv.UnresolvedRefs,
			"operation_count": inv.OperationCount,
			"truncated":       inv.Truncated,
			"ingested_at":     inv.IngestedAt,
		})
	}
	return out
}

func matchesAPIOperationFilter(op apispec.Operation, filter apispec.OperationFilter) bool {
	if method := strings.ToUpper(strings.TrimSpace(filter.Method)); method != "" && op.Method != method {
		return false
	}
	if path := strings.TrimSpace(filter.Path); path != "" &&
		!strings.Contains(strings.ToLower(op.Path), strings.ToLower(path)) {
		return false
	}
	if query := strings.ToLower(strings.TrimSpace(filter.Query)); query != "" {
		haystack := strings.ToLower(strings.Join([]string{
			op.Method, op.Path, op.OperationID, op.Summary, strings.Join(op.Tags, " "),
		}, " "))
		if !strings.Contains(haystack, query) {
			return false
		}
	}
	if tag := strings.TrimSpace(filter.Tag); tag != "" {
		found := false
		for _, candidate := range op.Tags {
			if strings.EqualFold(candidate, tag) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	if filter.AuthRequired != nil && op.AuthRequired != *filter.AuthRequired {
		return false
	}
	return true
}

func buildAPICoverageIndex(entries []*testcoverage.Entry) map[string][]*testcoverage.Entry {
	index := make(map[string][]*testcoverage.Entry)
	for _, entry := range entries {
		if entry == nil {
			continue
		}
		key := apispec.NormalizeSurface(entry.Surface)
		if key == "" {
			continue
		}
		index[key] = append(index[key], entry)
	}
	for key := range index {
		sort.SliceStable(index[key], func(i, j int) bool {
			a, b := index[key][i], index[key][j]
			if a.RiskArea != b.RiskArea {
				return a.RiskArea < b.RiskArea
			}
			return a.ID < b.ID
		})
	}
	return index
}

func apiCoverageForOperation(op apispec.Operation, index map[string][]*testcoverage.Entry) apiOperationCoverage {
	entries := index[op.Key()]
	coverage := apiOperationCoverage{
		State:      apiCoverageStateUntested,
		Provenance: testcoverage.ProvenanceAgentReported,
	}
	if len(entries) == 0 {
		return coverage
	}
	hasTested := false
	hasBlocked := false
	hasSkipped := false
	hasNotApplicable := false
	coverage.RiskAreas = make([]apiRiskAreaCoverage, 0, len(entries))
	for _, entry := range entries {
		coverage.RiskAreas = append(coverage.RiskAreas, apiRiskAreaCoverage{
			RiskArea:        entry.RiskArea,
			Outcome:         entry.Outcome,
			VulnerabilityID: entry.VulnerabilityID,
			EntryID:         entry.ID,
		})
		switch entry.Outcome {
		case testcoverage.OutcomeTestedClean:
			hasTested = true
		case testcoverage.OutcomeFindingRecorded:
			hasTested = true
			coverage.FindingRecorded = true
		case testcoverage.OutcomeBlocked:
			hasBlocked = true
		case testcoverage.OutcomeSkipped:
			hasSkipped = true
		case testcoverage.OutcomeNotApplicable:
			hasNotApplicable = true
		}
	}
	switch {
	case hasTested:
		coverage.State = apiCoverageStateTested
	case hasBlocked:
		coverage.State = apiCoverageStateBlocked
	case hasSkipped:
		coverage.State = apiCoverageStateSkipped
	case hasNotApplicable:
		coverage.State = apiCoverageStateNotApplicable
	}
	return coverage
}
