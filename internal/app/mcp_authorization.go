package app

import (
	"context"
	"fmt"
	"strings"

	"kestrel/internal/agent"
	"kestrel/internal/authctx"
	"kestrel/internal/database"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"
)

func mcpToolAuthorizer(db *database.DB) func(context.Context, string, map[string]interface{}) error {
	return func(ctx context.Context, toolName string, args map[string]interface{}) error {
		principal, ok := authctx.PrincipalFromContext(ctx)
		if !ok {
			return fmt.Errorf("missing authenticated principal")
		}
		require := func(permission string) error {
			if !principal.HasPermission(permission) {
				return fmt.Errorf("missing permission %s", permission)
			}
			return nil
		}
		resource := func(permission, resourceType, argument string) error {
			if err := require(permission); err != nil {
				return err
			}
			id := mcpAuthorizationString(args, argument)
			if id == "" || db == nil || !db.UserCanAccessResource(principal.UserID, principal.ScopeFor(permission), resourceType, id) {
				return fmt.Errorf("no access to %s %s", resourceType, id)
			}
			if err := authorizeMCPProjectResourceBoundary(ctx, db, resourceType, id); err != nil {
				return err
			}
			return nil
		}
		toolExecutionResource := func(permission string) error {
			if err := require(permission); err != nil {
				return err
			}
			id := mcpAuthorizationString(args, "execution_id")
			if id == "" || db == nil || !db.UserCanAccessToolExecution(principal.UserID, principal.ScopeFor(permission), id) {
				return fmt.Errorf("no access to tool execution %s", id)
			}
			return nil
		}

		switch toolName {
		case builtin.ToolWebshellExec, builtin.ToolWebshellFileWrite:
			return resource("webshell:write", "webshell", "connection_id")
		case builtin.ToolWebshellFileList, builtin.ToolWebshellFileRead:
			return resource("webshell:read", "webshell", "connection_id")
		case builtin.ToolManageWebshellList:
			return require("webshell:read")
		case builtin.ToolManageWebshellAdd:
			return require("webshell:write")
		case builtin.ToolManageWebshellUpdate, builtin.ToolManageWebshellTest:
			return resource("webshell:write", "webshell", "connection_id")
		case builtin.ToolManageWebshellDelete:
			return resource("webshell:delete", "webshell", "connection_id")
		case builtin.ToolRecordVulnerability:
			if err := require("vulnerability:write"); err != nil {
				return err
			}
			if conversationID := mcpAuthorizationString(args, "conversation_id"); conversationID != "" {
				if err := requireMCPConversationAccess(principal, db, "vulnerability:write", conversationID); err != nil {
					return err
				}
				boundConv := mcpAuthorizationConversationID(ctx)
				if boundConv != "" && conversationID != boundConv {
					return fmt.Errorf("conversation_id %s does not match the conversation bound to this request (%s)", conversationID, boundConv)
				}
				if filter := mcpEffectiveProjectFilter(ctx, db); filter != "" && filter != database.ProjectFilterUnbound && db != nil {
					explicitProject, err := db.GetConversationProjectID(conversationID)
					if err != nil {
						return fmt.Errorf("failed to verify project for conversation %s: %w", conversationID, err)
					}
					explicitProject = strings.TrimSpace(explicitProject)
					if explicitProject != filter {
						return fmt.Errorf("conversation %s belongs to project %q, but this request is bound to project %q", conversationID, explicitProject, filter)
					}
				}
				return nil
			}
			_, err := authorizeMCPConversation(ctx, principal, db, "vulnerability:write")
			return err
		case builtin.ToolBrowserList, builtin.ToolBrowserNetwork:
			// Listing sessions and reading captured request metadata reveals
			// what a page loaded, but does not drive anything, so viewing is
			// enough. Live browser sessions are process-global with no per-user
			// ownership, so viewing also requires all scope for the permission.
			if err := require("browser:read"); err != nil {
				return err
			}
			if principal.ScopeFor("browser:read") != database.RBACScopeAll {
				return fmt.Errorf("browser:read with all scope is required to read shared live browser sessions")
			}
			return nil
		case builtin.ToolBrowserExportNetwork:
			// Export writes into the process-global traffic log, so it needs both
			// browser control and the traffic-log write permission, each with all
			// scope to cover shared browser sessions and global traffic records.
			if err := require("browser:control"); err != nil {
				return err
			}
			if principal.ScopeFor("browser:control") != database.RBACScopeAll {
				return fmt.Errorf("browser:control with all scope is required to use shared live browser sessions")
			}
			if err := require("audit:write"); err != nil {
				return err
			}
			if principal.ScopeFor("audit:write") != database.RBACScopeAll {
				return fmt.Errorf("audit:write with all scope is required to export into the global traffic log")
			}
			return nil
		case builtin.ToolBrowserOpen, builtin.ToolBrowserSnapshot, builtin.ToolBrowserAct, builtin.ToolBrowserClose:
			// Driving a browser is a tool-execution action on a live session
			// held in the process-global manager, so it needs all scope too.
			if err := require("browser:control"); err != nil {
				return err
			}
			if principal.ScopeFor("browser:control") != database.RBACScopeAll {
				return fmt.Errorf("browser:control with all scope is required to use shared live browser sessions")
			}
			return nil
		case builtin.ToolBrowserCaptureAuthenticated:
			// Authenticated capture drives a browser with the saved session.
			// Exporting observed traffic also writes the audit-visible store.
			if err := require("browser:control"); err != nil {
				return err
			}
			if principal.ScopeFor("browser:control") != database.RBACScopeAll {
				return fmt.Errorf("browser:control with all scope is required to use shared live browser sessions")
			}
			if mcpAuthorizationBool(args, "export") {
				if err := require("audit:write"); err != nil {
					return err
				}
				if principal.ScopeFor("audit:write") != database.RBACScopeAll {
					return fmt.Errorf("audit:write with all scope is required to export into the global traffic log")
				}
			}
			return nil
		case builtin.ToolWordlistList, builtin.ToolWordlistGet:
			// The lists are bundled content, but handing them to a run is part
			// of executing a tool, so it needs the same permission as a run.
			return require("agent:execute")
		case builtin.ToolListCompanies:
			return require("company:read")
		case builtin.ToolGetCompany, builtin.ToolGetCompanyOverview:
			return resource("company:read", "company", "company_id")
		case builtin.ToolQueryCompanyAssets:
			if err := require("company:read"); err != nil {
				return err
			}
			if err := require("asset:read"); err != nil {
				return err
			}
			return resource("company:read", "company", "company_id")
		case builtin.ToolListTraffic, builtin.ToolGetTraffic:
			// The traffic log is a process-global audit artifact of the
			// platform's own requests with no per-user ownership. Reading it
			// therefore needs audit:read with all scope.
			if err := require("audit:read"); err != nil {
				return err
			}
			if principal.ScopeFor("audit:read") != database.RBACScopeAll {
				return fmt.Errorf("audit:read with all scope is required to read recorded traffic")
			}
			return nil
		case builtin.ToolReplayTraffic:
			// A replay issues a real outbound request against a process-global
			// recorded exchange, so it needs mcp:execute with all scope, not
			// just an assigned-scope execute grant.
			if err := require("mcp:execute"); err != nil {
				return err
			}
			if principal.ScopeFor("mcp:execute") != database.RBACScopeAll {
				return fmt.Errorf("mcp:execute with all scope is required to replay recorded traffic")
			}
			return nil
		case builtin.ToolListVulnerabilities:
			if err := require("vulnerability:read"); err != nil {
				return err
			}
			_, err := authorizeMCPConversation(ctx, principal, db, "vulnerability:read")
			return err
		case builtin.ToolGetVulnerability:
			return resource("vulnerability:read", "vulnerability", "id")
		case builtin.ToolConfirmFinding:
			if err := require("vulnerability:read"); err != nil {
				return err
			}
			if id := mcpAuthorizationString(args, "vulnerability_id"); id != "" {
				if db == nil || !db.UserCanAccessResource(principal.UserID, principal.ScopeFor("vulnerability:read"), "vulnerability", id) {
					return fmt.Errorf("no access to vulnerability %s", id)
				}
				if err := authorizeMCPProjectResourceBoundary(ctx, db, "vulnerability", id); err != nil {
					return err
				}
			}
			// Persisting the verdict is a write to the finding's verification
			// history, so it needs the write permission too. A read-only
			// negotiation (the default) needs only read.
			if record, _ := args["record"].(bool); record {
				if err := require("vulnerability:write"); err != nil {
					return err
				}
			}
			return nil
		case builtin.ToolBindFindingEvidence:
			if err := require("vulnerability:write"); err != nil {
				return err
			}
			if id := mcpAuthorizationString(args, "vulnerability_id"); id != "" {
				if db == nil || !db.UserCanAccessResource(principal.UserID, principal.ScopeFor("vulnerability:write"), "vulnerability", id) {
					return fmt.Errorf("no access to vulnerability %s", id)
				}
				if err := authorizeMCPProjectResourceBoundary(ctx, db, "vulnerability", id); err != nil {
					return err
				}
			}
			return nil
		case builtin.ToolGetFindingEvidence:
			if err := require("vulnerability:read"); err != nil {
				return err
			}
			if id := mcpAuthorizationString(args, "vulnerability_id"); id != "" {
				if db == nil || !db.UserCanAccessResource(principal.UserID, principal.ScopeFor("vulnerability:read"), "vulnerability", id) {
					return fmt.Errorf("no access to vulnerability %s", id)
				}
				if err := authorizeMCPProjectResourceBoundary(ctx, db, "vulnerability", id); err != nil {
					return err
				}
			}
			return nil
		case builtin.ToolDedupeFindings:
			if err := require("vulnerability:read"); err != nil {
				return err
			}
			// A project may be named directly or derived from the current
			// conversation; either way it must be one the caller can read.
			if projectID := mcpAuthorizationString(args, "project_id"); projectID != "" {
				if db == nil || !db.UserCanAccessResource(principal.UserID, principal.ScopeFor("vulnerability:read"), "project", projectID) {
					return fmt.Errorf("no access to project %s", projectID)
				}
				return nil
			}
			return authorizeProjectTool(ctx, principal, db, "vulnerability:read")
		case builtin.ToolListPlaybooks, builtin.ToolGetPlaybook:
			return require("workflow:read")
		case builtin.ToolListTaskTemplates, builtin.ToolGetTaskTemplate:
			// Task templates are inert methodology guidance, readable by anyone
			// who can already read workflows and playbooks.
			return require("workflow:read")
		case builtin.ToolInstallPlaybook:
			// Installing a playbook writes a shared workflow definition, which
			// has no per-user owner. Match the HTTP workflow-definition write
			// boundary by requiring workflow:write with global scope.
			if err := require("workflow:write"); err != nil {
				return err
			}
			if principal.ScopeFor("workflow:write") != database.RBACScopeAll {
				return fmt.Errorf("workflow:write with all scope is required to install playbooks into global workflow definitions")
			}
			return nil
		case builtin.ToolStageWorkspaceFile:
			// Staging reads a server-local file and writes it into the session
			// workspace, so it needs the agent local-filesystem permission, and
			// it is scoped to the conversation that owns the workspace.
			if err := require("agent:local-execute"); err != nil {
				return err
			}
			_, err := authorizeMCPConversation(ctx, principal, db, "agent:local-execute")
			return err
		case builtin.ToolUpsertThreatModel:
			return authorizeProjectTool(ctx, principal, db, "project:write")
		case builtin.ToolGetThreatModel, builtin.ToolListThreatModels:
			return authorizeProjectTool(ctx, principal, db, "project:read")
		case builtin.ToolSendAgentMessage, builtin.ToolCheckAgentMessages, builtin.ToolAckAgentMessage,
			builtin.ToolViewAgentGraph, builtin.ToolRecordAgentStatus,
			builtin.ToolCheckSteeringDirectives:
			if err := require("agent:execute"); err != nil {
				return err
			}
			_, err := authorizeMCPConversation(ctx, principal, db, "agent:execute")
			return err
		case builtin.ToolQueryAssets:
			return require("asset:read")
		case builtin.ToolGetAsset:
			return resource("asset:read", "asset", "id")
		case builtin.ToolCreateAsset:
			if err := require("asset:write"); err != nil {
				return err
			}
			if projectID := mcpAuthorizationString(args, "project_id"); projectID != "" && (db == nil || !db.UserCanAccessResource(principal.UserID, principal.ScopeFor("asset:write"), "project", projectID)) {
				return fmt.Errorf("no access to project %s", projectID)
			}
			return nil
		case builtin.ToolUpdateAsset, builtin.ToolCompleteAssetScan:
			if err := resource("asset:write", "asset", "id"); err != nil {
				return err
			}
			if toolName == builtin.ToolCompleteAssetScan {
				_, err := authorizeMCPConversation(ctx, principal, db, "asset:write")
				return err
			}
			if projectID := mcpAuthorizationString(args, "project_id"); projectID != "" && (db == nil || !db.UserCanAccessResource(principal.UserID, principal.ScopeFor("asset:write"), "project", projectID)) {
				return fmt.Errorf("no access to project %s", projectID)
			}
			return nil
		case builtin.ToolDeleteAsset:
			return resource("asset:delete", "asset", "id")
		case builtin.ToolRecordDecision:
			_, err := authorizeMCPConversation(ctx, principal, db, "agent:execute")
			return err
		case builtin.ToolRegisterTestObject, builtin.ToolListTestObjects:
			_, err := authorizeMCPConversation(ctx, principal, db, "agent:execute")
			return err
		case builtin.ToolUpdateTestObjectStatus:
			conversationID, err := authorizeMCPConversation(ctx, principal, db, "agent:execute")
			if err != nil {
				return err
			}
			id := mcpAuthorizationString(args, "id")
			if id == "" {
				return fmt.Errorf("test object id is required")
			}
			if db == nil {
				return fmt.Errorf("cannot verify test object %s: database unavailable", id)
			}
			obj, err := db.GetTestObject(id)
			if err != nil || obj == nil {
				return fmt.Errorf("no access to test object %s", id)
			}
			if strings.TrimSpace(obj.ConversationID) != conversationID {
				return fmt.Errorf("test object %s does not belong to the current conversation", id)
			}
			return nil
		case builtin.ToolUpsertProjectFact, builtin.ToolDeprecateProjectFact, builtin.ToolRestoreProjectFact:
			return authorizeProjectTool(ctx, principal, db, "project:write")
		case builtin.ToolGetProjectFact, builtin.ToolListProjectFacts, builtin.ToolSearchProjectFacts:
			return authorizeProjectTool(ctx, principal, db, "project:read")
		case builtin.ToolRecordTestCoverage:
			return authorizeProjectTool(ctx, principal, db, "project:write")
		case builtin.ToolListTestCoverage:
			return authorizeProjectTool(ctx, principal, db, "project:read")
		case builtin.ToolCrawlSurface:
			return authorizeProjectTool(ctx, principal, db, "project:write")
		case builtin.ToolListSurfaceNodes, builtin.ToolGetSurfaceGraph:
			return authorizeProjectTool(ctx, principal, db, "project:read")
		case builtin.ToolRecordExplorationNode, builtin.ToolLinkExplorationNodes,
			builtin.ToolAddExplorationIntent, builtin.ToolClaimExplorationIntent,
			builtin.ToolUpdateExplorationIntent:
			return authorizeProjectTool(ctx, principal, db, "project:write")
		case builtin.ToolGetExplorationGraph:
			return authorizeProjectTool(ctx, principal, db, "project:read")
		case builtin.ToolAnalyzeHTTPFingerprint, builtin.ToolAnalyzeJavaScriptCapture, builtin.ToolAnalyzeJWTCapture, builtin.ToolAnalyzeReflectionCapture, builtin.ToolAnalyzeHTTPHeaders, builtin.ToolAnalyzeWordPressCapture, builtin.ToolReviewCodeDiff, builtin.ToolScanSource, builtin.ToolProposeFix:
			return require("agent:execute")
		case builtin.ToolCompareIdentityAccess:
			return authorizeProjectTool(ctx, principal, db, "project:write")
		case builtin.ToolIngestAPISpec, builtin.ToolRecordAPIOperationTest:
			return authorizeProjectTool(ctx, principal, db, "project:write")
		case builtin.ToolListAPIOperations, builtin.ToolGetAPICoverage,
			builtin.ToolReviewAPISpec, builtin.ToolPlanAPITests:
			return authorizeProjectTool(ctx, principal, db, "project:read")
		case builtin.ToolListKnowledgeRiskTypes, builtin.ToolSearchKnowledgeBase:
			return require("knowledge:read")
		case builtin.ToolAnalyzeImage:
			return require("agent:execute")
		case builtin.ToolWebSearch:
			return require("agent:execute")
		case builtin.ToolGetToolExecution, builtin.ToolWaitToolExecution:
			return toolExecutionResource("monitor:read")
		case builtin.ToolSearchToolTraces:
			if err := require("agent:execute"); err != nil {
				return err
			}
			if _, err := authorizeMCPConversation(ctx, principal, db, "agent:execute"); err != nil {
				return err
			}
			if obj, _ := args["project_wide"].(bool); obj {
				return authorizeProjectTool(ctx, principal, db, "project:read")
			}
			return nil
		case builtin.ToolCancelToolExecution:
			return toolExecutionResource("monitor:write")
		case builtin.ToolBatchTaskList:
			return require("tasks:read")
		case builtin.ToolBatchTaskGet:
			return resource("tasks:read", "batch_task", "queue_id")
		case builtin.ToolBatchTaskCreate:
			if err := require("tasks:write"); err != nil {
				return err
			}
			if projectID := mcpAuthorizationString(args, "project_id"); projectID != "" && (db == nil || !db.UserCanAccessResource(principal.UserID, principal.ScopeFor("tasks:write"), "project", projectID)) {
				return fmt.Errorf("no access to project %s", projectID)
			}
			return nil
		case builtin.ToolBatchTaskDelete, builtin.ToolBatchTaskRemove:
			return resource("tasks:delete", "batch_task", "queue_id")
		case builtin.ToolBatchTaskStart, builtin.ToolBatchTaskRerun, builtin.ToolBatchTaskPause,
			builtin.ToolBatchTaskUpdateMetadata, builtin.ToolBatchTaskUpdateSchedule,
			builtin.ToolBatchTaskScheduleEnabled, builtin.ToolBatchTaskAdd, builtin.ToolBatchTaskUpdate:
			return resource("tasks:write", "batch_task", "queue_id")
		case builtin.ToolC2Listener:
			return authorizeC2Action(ctx, principal, db, args, "c2_listener", "listener_id")
		case builtin.ToolC2Session, builtin.ToolC2Task, builtin.ToolC2File:
			if toolName == builtin.ToolC2File && mcpAuthorizationString(args, "action") == "get_result" {
				return authorizeC2Action(ctx, principal, db, args, "c2_task", "task_id")
			}
			return authorizeC2Action(ctx, principal, db, args, "c2_session", "session_id")
		case builtin.ToolC2TaskManage:
			return authorizeC2Action(ctx, principal, db, args, "c2_task", "task_id")
		case builtin.ToolC2Payload:
			return resource("c2:write", "c2_listener", "listener_id")
		case builtin.ToolC2Event:
			if id := mcpAuthorizationString(args, "session_id"); id != "" {
				return resource("c2:read", "c2_session", "session_id")
			}
			if id := mcpAuthorizationString(args, "task_id"); id != "" {
				return resource("c2:read", "c2_task", "task_id")
			}
			if filter := mcpEffectiveProjectFilter(ctx, db); filter != "" {
				return require("c2:read")
			}
			if principal.ScopeFor("c2:read") != database.RBACScopeAll {
				return fmt.Errorf("unfiltered C2 event list requires global scope")
			}
			return require("c2:read")
		case builtin.ToolC2Profile:
			// Profiles are process-global and do not yet have an owner. Writes are
			// therefore reserved for global scope; reads require c2:read.
			if mcpAuthorizationString(args, "action") == "list" || mcpAuthorizationString(args, "action") == "get" {
				return require("c2:read")
			}
			permission := "c2:write"
			if mcpAuthorizationString(args, "action") == "delete" {
				permission = "c2:delete"
			}
			if principal.ScopeFor(permission) != database.RBACScopeAll {
				return fmt.Errorf("C2 profile mutation requires global scope")
			}
			if mcpAuthorizationString(args, "action") == "delete" {
				return require("c2:delete")
			}
			return require("c2:write")
		default:
			if builtin.IsBuiltinTool(toolName) {
				return fmt.Errorf("no authorization policy registered for builtin tool %s", toolName)
			}
			if principal.HasPermission("agent:local-execute") {
				return nil
			}
			return fmt.Errorf("missing agent:local-execute")
		}
	}
}

func externalMCPToolAuthorizer() func(context.Context, string, map[string]interface{}) error {
	return func(ctx context.Context, toolName string, _ map[string]interface{}) error {
		principal, ok := authctx.PrincipalFromContext(ctx)
		if !ok {
			return fmt.Errorf("missing authenticated principal")
		}
		if !principal.HasPermission("mcp:external:execute") {
			return fmt.Errorf("missing permission mcp:external:execute")
		}
		if principal.ScopeFor("mcp:external:execute") != database.RBACScopeAll {
			return fmt.Errorf("external MCP invocation requires global scope")
		}
		if strings.TrimSpace(toolName) == "" {
			return fmt.Errorf("missing external tool name")
		}
		return nil
	}
}

func authorizeC2Action(ctx context.Context, principal authctx.Principal, db *database.DB, args map[string]interface{}, resourceType, argument string) error {
	action := mcpAuthorizationString(args, "action")
	permission := "c2:write"
	if action == "list" || action == "get" || action == "get_result" || action == "wait" {
		permission = "c2:read"
	} else if action == "delete" || action == "delete_batch" {
		permission = "c2:delete"
	}
	if !principal.HasPermission(permission) {
		return fmt.Errorf("missing permission %s", permission)
	}
	id := mcpAuthorizationString(args, argument)
	if action == "delete_batch" {
		ids := mcpAuthorizationStrings(args, argument+"s")
		if len(ids) == 0 {
			return fmt.Errorf("missing resource identifiers %ss", argument)
		}
		for _, candidate := range ids {
			if db == nil || !db.UserCanAccessResource(principal.UserID, principal.ScopeFor(permission), resourceType, candidate) {
				return fmt.Errorf("no access to %s %s", resourceType, candidate)
			}
			if err := authorizeMCPProjectResourceBoundary(ctx, db, resourceType, candidate); err != nil {
				return err
			}
		}
		return nil
	}
	if id == "" {
		if action == "create" {
			projectID := mcpAuthorizationString(args, "project_id")
			if projectID == "" {
				projectID = mcpEffectiveProjectFilter(ctx, db)
				if projectID == database.ProjectFilterUnbound {
					projectID = ""
				}
			}
			if projectID != "" && (db == nil || !db.UserCanAccessResource(principal.UserID, principal.ScopeFor(permission), "project", projectID)) {
				return fmt.Errorf("no access to project %s", projectID)
			}
			return nil
		}
		if action == "list" {
			return nil
		}
		return fmt.Errorf("missing resource identifier %s", argument)
	}
	if db == nil || !db.UserCanAccessResource(principal.UserID, principal.ScopeFor(permission), resourceType, id) {
		return fmt.Errorf("no access to %s %s", resourceType, id)
	}
	if err := authorizeMCPProjectResourceBoundary(ctx, db, resourceType, id); err != nil {
		return err
	}
	return nil
}

func authorizeMCPProjectResourceBoundary(ctx context.Context, db *database.DB, resourceType, resourceID string) error {
	filter := mcpEffectiveProjectFilter(ctx, db)
	if filter == "" || db == nil {
		return nil
	}
	projectID, ok, err := mcpResourceProjectID(db, resourceType, resourceID)
	if err != nil {
		return err
	}
	if !ok {
		return nil
	}
	if filter == database.ProjectFilterUnbound {
		if projectID != "" {
			return fmt.Errorf("resource %s %s belongs to project %s, current conversation is unbound", resourceType, resourceID, projectID)
		}
		return nil
	}
	if projectID != filter {
		if projectID == "" {
			return fmt.Errorf("resource %s %s is unbound, current conversation project is %s", resourceType, resourceID, filter)
		}
		return fmt.Errorf("resource %s %s belongs to project %s, current conversation project is %s", resourceType, resourceID, projectID, filter)
	}
	return nil
}

func mcpResourceProjectID(db *database.DB, resourceType, resourceID string) (string, bool, error) {
	switch resourceType {
	case "webshell":
		conn, err := db.GetWebshellConnection(resourceID)
		if err != nil {
			return "", true, err
		}
		if conn == nil {
			return "", true, fmt.Errorf("webshell not found")
		}
		return strings.TrimSpace(conn.ProjectID), true, nil
	case "c2_listener":
		listener, err := db.GetC2Listener(resourceID)
		if err != nil {
			return "", true, err
		}
		if listener == nil {
			return "", true, fmt.Errorf("listener not found")
		}
		return strings.TrimSpace(listener.ProjectID), true, nil
	case "c2_session":
		session, err := db.GetC2Session(resourceID)
		if err != nil {
			return "", true, err
		}
		if session == nil {
			return "", true, fmt.Errorf("session not found")
		}
		return mcpResourceProjectID(db, "c2_listener", session.ListenerID)
	case "c2_task":
		task, err := db.GetC2Task(resourceID)
		if err != nil {
			return "", true, err
		}
		if task == nil {
			return "", true, fmt.Errorf("task not found")
		}
		return mcpResourceProjectIDFromC2Session(db, task.SessionID)
	default:
		return "", false, nil
	}
}

func mcpResourceProjectIDFromC2Session(db *database.DB, sessionID string) (string, bool, error) {
	session, err := db.GetC2Session(sessionID)
	if err != nil {
		return "", true, err
	}
	if session == nil {
		return "", true, fmt.Errorf("session not found")
	}
	return mcpResourceProjectID(db, "c2_listener", session.ListenerID)
}

func mcpAuthorizationStrings(args map[string]interface{}, key string) []string {
	values := []string{}
	switch raw := args[key].(type) {
	case []string:
		for _, value := range raw {
			if value = strings.TrimSpace(value); value != "" {
				values = append(values, value)
			}
		}
	case []interface{}:
		for _, item := range raw {
			if value, ok := item.(string); ok {
				if value = strings.TrimSpace(value); value != "" {
					values = append(values, value)
				}
			}
		}
	}
	return values
}

// requireMCPConversationAccess verifies that an explicit conversation exists
// and is visible to the principal's RBAC scope for permission. Missing context
// gets an actionable header hint rather than a blank "no access" refusal.
func requireMCPConversationAccess(principal authctx.Principal, db *database.DB, permission, conversationID string) error {
	if !principal.HasPermission(permission) {
		return fmt.Errorf("missing permission %s", permission)
	}
	conversationID = strings.TrimSpace(conversationID)
	if conversationID == "" {
		return fmt.Errorf("missing conversation context: send the %s HTTP header with a conversation visible to your RBAC scope, or invoke the tool from an agent conversation", mcp.ConversationIDHeader)
	}
	if db == nil {
		return fmt.Errorf("cannot verify conversation %s: database unavailable", conversationID)
	}
	exists, err := db.ConversationExists(conversationID)
	if err != nil {
		return fmt.Errorf("failed to verify conversation %s: %w", conversationID, err)
	}
	if !exists {
		return fmt.Errorf("conversation %s does not exist; provide a valid %s header or use an agent conversation", conversationID, mcp.ConversationIDHeader)
	}
	if !db.UserCanAccessResource(principal.UserID, principal.ScopeFor(permission), "conversation", conversationID) {
		return fmt.Errorf("no access to conversation %s: it is outside your RBAC scope", conversationID)
	}
	return nil
}

func authorizeMCPConversation(ctx context.Context, principal authctx.Principal, db *database.DB, permission string) (string, error) {
	conversationID := mcpAuthorizationConversationID(ctx)
	if err := requireMCPConversationAccess(principal, db, permission, conversationID); err != nil {
		return "", err
	}
	return conversationID, nil
}

func authorizeProjectTool(ctx context.Context, principal authctx.Principal, db *database.DB, permission string) error {
	if !principal.HasPermission(permission) {
		return fmt.Errorf("missing permission %s", permission)
	}
	conversationID, err := authorizeMCPConversation(ctx, principal, db, permission)
	if err != nil {
		return err
	}
	projectID, err := db.GetConversationProjectID(conversationID)
	if err != nil {
		return fmt.Errorf("no access to project: %w", err)
	}
	if strings.TrimSpace(projectID) == "" {
		return fmt.Errorf("the current conversation is not bound to a project; cannot use the project blackboard tool; please select a project in the conversation or create a conversation with a project")
	}
	if !db.UserCanAccessResource(principal.UserID, principal.ScopeFor(permission), "project", projectID) {
		return fmt.Errorf("no access to project %s", projectID)
	}
	return nil
}

func mcpAuthorizationConversationID(ctx context.Context) string {
	if id := strings.TrimSpace(agent.ConversationIDFromContext(ctx)); id != "" {
		return id
	}
	return strings.TrimSpace(mcp.MCPConversationIDFromContext(ctx))
}

func mcpAuthorizationString(args map[string]interface{}, key string) string {
	value, _ := args[key].(string)
	return strings.TrimSpace(value)
}

func mcpAuthorizationBool(args map[string]interface{}, key string) bool {
	switch value := args[key].(type) {
	case bool:
		return value
	case string:
		normalized := strings.ToLower(strings.TrimSpace(value))
		return normalized == "true" || normalized == "1" || normalized == "yes"
	default:
		return false
	}
}
