package builtin

// Built-in tool name constants.
// All places in the code that use built-in tool names should use these constants instead of hardcoded strings.
const (
	// Vulnerability management tools
	ToolRecordVulnerability = "record_vulnerability"
	ToolListVulnerabilities = "list_vulnerabilities"
	ToolGetVulnerability    = "get_vulnerability"

	// Asset management tools
	ToolCreateAsset       = "create_asset"
	ToolGetAsset          = "get_asset"
	ToolQueryAssets       = "query_assets"
	ToolUpdateAsset       = "update_asset"
	ToolDeleteAsset       = "delete_asset"
	ToolCompleteAssetScan = "complete_asset_scan"

	// Project blackboard (facts) tools
	ToolUpsertProjectFact    = "upsert_project_fact"
	ToolGetProjectFact       = "get_project_fact"
	ToolListProjectFacts     = "list_project_facts"
	ToolSearchProjectFacts   = "search_project_facts"
	ToolDeprecateProjectFact = "deprecate_project_fact"
	ToolRestoreProjectFact   = "restore_project_fact"

	// Agent-reported endpoint/component x risk-area coverage ledger (opt-in)
	ToolRecordTestCoverage = "record_test_coverage"
	ToolListTestCoverage   = "list_test_coverage"

	// Bounded surface crawler and project exploration graph (opt-in)
	ToolCrawlSurface     = "crawl_surface"
	ToolListSurfaceNodes = "list_surface_nodes"
	ToolGetSurfaceGraph  = "get_surface_graph"

	// Persistent per-task exploration graph and intent queue (opt-in)
	ToolRecordExplorationNode   = "record_exploration_node"
	ToolLinkExplorationNodes    = "link_exploration_nodes"
	ToolAddExplorationIntent    = "add_exploration_intent"
	ToolClaimExplorationIntent  = "claim_exploration_intent"
	ToolUpdateExplorationIntent = "update_exploration_intent"
	ToolGetExplorationGraph     = "get_exploration_graph"

	// Multi-identity access comparison (opt-in)
	ToolCompareIdentityAccess = "compare_identity_access"

	// ToolTechFingerprint tools (opt-in)
	ToolAnalyzeHTTPFingerprint   = "analyze_http_fingerprint"
	ToolAnalyzeJavaScriptCapture = "analyze_javascript_capture"
	ToolAnalyzeJWTCapture        = "analyze_jwt_capture"
	ToolAnalyzeReflectionCapture = "analyze_reflection_capture"
	ToolAnalyzeHTTPHeaders       = "analyze_http_headers"
	ToolAnalyzeWordPressCapture  = "analyze_wordpress_capture"
	ToolReviewCodeDiff           = "review_code_diff"
	ToolScanSource               = "scan_source"
	ToolProposeFix               = "propose_fix"

	// Operation-level OpenAPI/Swagger/Postman inventory and test coverage (opt-in).
	ToolIngestAPISpec          = "ingest_api_spec"
	ToolListAPIOperations      = "list_api_operations"
	ToolRecordAPIOperationTest = "record_api_operation_test"
	ToolGetAPICoverage         = "get_api_coverage"
	ToolReviewAPISpec          = "review_api_spec"
	ToolPlanAPITests           = "plan_api_tests"

	// Structured decision log
	ToolRecordDecision = "record_decision"

	// Confirmation/negotiation agent: adversarially confirm or refute a claim
	ToolConfirmFinding = "confirm_finding"

	// Semantic dedupe: cluster near-duplicate findings before reporting
	ToolDedupeFindings = "dedupe_findings"

	// Threat-model store keyed by normalized target identity
	ToolUpsertThreatModel = "upsert_threat_model"
	ToolGetThreatModel    = "get_threat_model"
	ToolListThreatModels  = "list_threat_models"

	// Agent-to-agent mailbox with wait semantics
	ToolSendAgentMessage   = "send_agent_message"
	ToolCheckAgentMessages = "check_agent_messages"
	ToolAckAgentMessage    = "ack_agent_message"

	// Resumable agent-graph snapshot
	ToolViewAgentGraph    = "view_agent_graph"
	ToolRecordAgentStatus = "record_agent_status"

	// Live steering of a running scan
	ToolCheckSteeringDirectives = "check_steering_directives"

	// Test-object registry (stateful objects created on a target during a run)
	ToolRegisterTestObject     = "register_test_object"
	ToolUpdateTestObjectStatus = "update_test_object_status"
	ToolListTestObjects        = "list_test_objects"

	// Named workflow presets (playbooks): discover, read and seed a built-in graph
	ToolListPlaybooks   = "list_playbooks"
	ToolGetPlaybook     = "get_playbook"
	ToolInstallPlaybook = "install_playbook"

	// Workspace file staging: bring an operator-supplied input (wordlist, spec)
	// into the session workspace under the workspace path-safety guards
	ToolStageWorkspaceFile = "stage_workspace_file"

	// Content-addressed, role-tagged evidence bound to a finding
	ToolBindFindingEvidence = "bind_finding_evidence"
	ToolGetFindingEvidence  = "get_finding_evidence"

	// Knowledge base tools
	ToolListKnowledgeRiskTypes = "list_knowledge_risk_types"
	ToolSearchKnowledgeBase    = "search_knowledge_base"

	// Vision analysis (local image → VL model → text summary)
	ToolAnalyzeImage = "analyze_image"

	// Long-running tool execution control (background execution query/wait/cancel)
	ToolGetToolExecution    = "get_tool_execution"
	ToolWaitToolExecution   = "wait_tool_execution"
	ToolCancelToolExecution = "cancel_tool_execution"
	// Search recorded execution output across the current run/project.
	ToolSearchToolTraces = "search_tool_traces"

	// WebShell assistant tools (used by AI in the WebShell management - AI assistant)
	ToolWebshellExec      = "webshell_exec"
	ToolWebshellFileList  = "webshell_file_list"
	ToolWebshellFileRead  = "webshell_file_read"
	ToolWebshellFileWrite = "webshell_file_write"

	// WebShell connection management tools (for managing webshell connections via MCP)
	ToolManageWebshellList   = "manage_webshell_list"
	ToolManageWebshellAdd    = "manage_webshell_add"
	ToolManageWebshellUpdate = "manage_webshell_update"
	ToolManageWebshellDelete = "manage_webshell_delete"
	ToolManageWebshellTest   = "manage_webshell_test"

	// Batch task queue (consistent with the web-side batch task; for the model to create/start-stop/query queues)
	ToolBatchTaskList            = "batch_task_list"
	ToolBatchTaskGet             = "batch_task_get"
	ToolBatchTaskCreate          = "batch_task_create"
	ToolBatchTaskStart           = "batch_task_start"
	ToolBatchTaskRerun           = "batch_task_rerun"
	ToolBatchTaskPause           = "batch_task_pause"
	ToolBatchTaskDelete          = "batch_task_delete"
	ToolBatchTaskUpdateMetadata  = "batch_task_update_metadata"
	ToolBatchTaskUpdateSchedule  = "batch_task_update_schedule"
	ToolBatchTaskScheduleEnabled = "batch_task_schedule_enabled"
	ToolBatchTaskAdd             = "batch_task_add_task"
	ToolBatchTaskUpdate          = "batch_task_update_task"
	ToolBatchTaskRemove          = "batch_task_remove_task"

	// C2 tool set (8 unified tools)
	ToolC2Listener   = "c2_listener"    // Listener management (create/start/stop/list/get/update/delete)
	ToolC2Session    = "c2_session"     // Session management (list/get/set_sleep/kill/delete)
	ToolC2Task       = "c2_task"        // Task dispatch (unified task_type parameter)
	ToolC2TaskManage = "c2_task_manage" // Task management (get_result/wait/list/cancel)
	ToolC2Payload    = "c2_payload"     // Payload generation (oneliner/build)
	ToolC2Event      = "c2_event"       // Event query
	ToolC2Profile    = "c2_profile"     // Malleable Profile management (list/get/create/update/delete)
	ToolC2File       = "c2_file"        // File management (list/get_result)

	// Opt-in web search provider tool (see internal/websearch)
	ToolWebSearch = "web_search"

	// Recorded outbound HTTP traffic (see internal/traffic)
	ToolListTraffic   = "list_traffic"
	ToolGetTraffic    = "get_traffic"
	ToolReplayTraffic = "replay_traffic"

	// Live operator-visible browser (see internal/livebrowser)
	ToolBrowserOpen                 = "browser_open"
	ToolBrowserSnapshot             = "browser_snapshot"
	ToolBrowserAct                  = "browser_act"
	ToolBrowserClose                = "browser_close"
	ToolBrowserList                 = "browser_list"
	ToolBrowserNetwork              = "browser_network"
	ToolBrowserExportNetwork        = "browser_export_network"
	ToolBrowserCaptureAuthenticated = "browser_capture_authenticated"

	// Bundled wordlists (see internal/wordlist)
	ToolWordlistList = "wordlist_list"
	ToolWordlistGet  = "wordlist_get"

	// Opt-in engagement task templates (see internal/tasktemplate). Registered
	// only when task_templates.enabled is set.
	ToolListTaskTemplates = "list_task_templates"
	ToolGetTaskTemplate   = "get_task_template"

	// Cross-task company / project hierarchy (read-only aggregation)
	ToolListCompanies      = "list_companies"
	ToolGetCompany         = "get_company"
	ToolGetCompanyOverview = "get_company_overview"
	ToolQueryCompanyAssets = "query_company_assets"
)

// IsBuiltinTool checks whether a tool name is a built-in tool.
func IsBuiltinTool(toolName string) bool {
	switch toolName {
	case ToolRecordVulnerability,
		ToolListVulnerabilities,
		ToolGetVulnerability,
		ToolConfirmFinding,
		ToolDedupeFindings,
		ToolUpsertThreatModel,
		ToolGetThreatModel,
		ToolListThreatModels,
		ToolSendAgentMessage,
		ToolCheckAgentMessages,
		ToolAckAgentMessage,
		ToolViewAgentGraph,
		ToolRecordAgentStatus,
		ToolCheckSteeringDirectives,
		ToolCreateAsset,
		ToolGetAsset,
		ToolQueryAssets,
		ToolUpdateAsset,
		ToolDeleteAsset,
		ToolCompleteAssetScan,
		ToolUpsertProjectFact,
		ToolGetProjectFact,
		ToolListProjectFacts,
		ToolSearchProjectFacts,
		ToolDeprecateProjectFact,
		ToolRestoreProjectFact,
		ToolRecordDecision,
		ToolRegisterTestObject,
		ToolUpdateTestObjectStatus,
		ToolListTestObjects,
		ToolRecordTestCoverage,
		ToolListTestCoverage,
		ToolCrawlSurface,
		ToolListSurfaceNodes,
		ToolGetSurfaceGraph,
		ToolRecordExplorationNode,
		ToolLinkExplorationNodes,
		ToolAddExplorationIntent,
		ToolClaimExplorationIntent,
		ToolUpdateExplorationIntent,
		ToolGetExplorationGraph,
		ToolAnalyzeHTTPFingerprint,
		ToolAnalyzeJavaScriptCapture,
		ToolAnalyzeJWTCapture,
		ToolAnalyzeReflectionCapture,
		ToolAnalyzeHTTPHeaders,
		ToolAnalyzeWordPressCapture,
		ToolReviewCodeDiff,
		ToolScanSource,
		ToolProposeFix,
		ToolCompareIdentityAccess,
		ToolIngestAPISpec,
		ToolListAPIOperations,
		ToolRecordAPIOperationTest,
		ToolGetAPICoverage,
		ToolReviewAPISpec,
		ToolPlanAPITests,
		ToolListPlaybooks,
		ToolGetPlaybook,
		ToolInstallPlaybook,
		ToolStageWorkspaceFile,
		ToolBindFindingEvidence,
		ToolGetFindingEvidence,
		ToolListKnowledgeRiskTypes,
		ToolSearchKnowledgeBase,
		ToolAnalyzeImage,
		ToolGetToolExecution,
		ToolWaitToolExecution,
		ToolCancelToolExecution,
		ToolSearchToolTraces,
		ToolWebshellExec,
		ToolWebshellFileList,
		ToolWebshellFileRead,
		ToolWebshellFileWrite,
		ToolManageWebshellList,
		ToolManageWebshellAdd,
		ToolManageWebshellUpdate,
		ToolManageWebshellDelete,
		ToolManageWebshellTest,
		ToolBatchTaskList,
		ToolBatchTaskGet,
		ToolBatchTaskCreate,
		ToolBatchTaskStart,
		ToolBatchTaskRerun,
		ToolBatchTaskPause,
		ToolBatchTaskDelete,
		ToolBatchTaskUpdateMetadata,
		ToolBatchTaskUpdateSchedule,
		ToolBatchTaskScheduleEnabled,
		ToolBatchTaskAdd,
		ToolBatchTaskUpdate,
		ToolBatchTaskRemove,
		// C2 tool
		ToolC2Listener,
		ToolC2Session,
		ToolC2Task,
		ToolC2TaskManage,
		ToolC2Payload,
		ToolC2Event,
		ToolC2Profile,
		ToolC2File,
		ToolWebSearch,
		ToolListTraffic,
		ToolGetTraffic,
		ToolReplayTraffic,
		ToolBrowserOpen,
		ToolBrowserSnapshot,
		ToolBrowserAct,
		ToolBrowserClose,
		ToolBrowserList,
		ToolBrowserNetwork,
		ToolBrowserExportNetwork,
		ToolBrowserCaptureAuthenticated,
		ToolWordlistList,
		ToolWordlistGet,
		ToolListTaskTemplates,
		ToolGetTaskTemplate,
		ToolListCompanies,
		ToolGetCompany,
		ToolGetCompanyOverview,
		ToolQueryCompanyAssets:
		return true
	default:
		return false
	}
}

// GetAllBuiltinTools returns all built-in tool names.
func GetAllBuiltinTools() []string {
	return []string{
		ToolRecordVulnerability,
		ToolListVulnerabilities,
		ToolGetVulnerability,
		ToolConfirmFinding,
		ToolDedupeFindings,
		ToolUpsertThreatModel,
		ToolGetThreatModel,
		ToolListThreatModels,
		ToolSendAgentMessage,
		ToolCheckAgentMessages,
		ToolAckAgentMessage,
		ToolViewAgentGraph,
		ToolRecordAgentStatus,
		ToolCheckSteeringDirectives,
		ToolCreateAsset,
		ToolGetAsset,
		ToolQueryAssets,
		ToolUpdateAsset,
		ToolDeleteAsset,
		ToolCompleteAssetScan,
		ToolUpsertProjectFact,
		ToolGetProjectFact,
		ToolListProjectFacts,
		ToolSearchProjectFacts,
		ToolDeprecateProjectFact,
		ToolRestoreProjectFact,
		ToolRecordDecision,
		ToolRegisterTestObject,
		ToolUpdateTestObjectStatus,
		ToolListTestObjects,
		ToolRecordTestCoverage,
		ToolListTestCoverage,
		ToolCrawlSurface,
		ToolListSurfaceNodes,
		ToolGetSurfaceGraph,
		ToolRecordExplorationNode,
		ToolLinkExplorationNodes,
		ToolAddExplorationIntent,
		ToolClaimExplorationIntent,
		ToolUpdateExplorationIntent,
		ToolGetExplorationGraph,
		ToolAnalyzeHTTPFingerprint,
		ToolAnalyzeJavaScriptCapture,
		ToolAnalyzeJWTCapture,
		ToolAnalyzeReflectionCapture,
		ToolAnalyzeHTTPHeaders,
		ToolAnalyzeWordPressCapture,
		ToolReviewCodeDiff,
		ToolScanSource,
		ToolProposeFix,
		ToolCompareIdentityAccess,
		ToolIngestAPISpec,
		ToolListAPIOperations,
		ToolRecordAPIOperationTest,
		ToolGetAPICoverage,
		ToolReviewAPISpec,
		ToolPlanAPITests,
		ToolListPlaybooks,
		ToolGetPlaybook,
		ToolInstallPlaybook,
		ToolStageWorkspaceFile,
		ToolBindFindingEvidence,
		ToolGetFindingEvidence,
		ToolListKnowledgeRiskTypes,
		ToolSearchKnowledgeBase,
		ToolAnalyzeImage,
		ToolGetToolExecution,
		ToolWaitToolExecution,
		ToolCancelToolExecution,
		ToolSearchToolTraces,
		ToolWebshellExec,
		ToolWebshellFileList,
		ToolWebshellFileRead,
		ToolWebshellFileWrite,
		ToolManageWebshellList,
		ToolManageWebshellAdd,
		ToolManageWebshellUpdate,
		ToolManageWebshellDelete,
		ToolManageWebshellTest,
		ToolBatchTaskList,
		ToolBatchTaskGet,
		ToolBatchTaskCreate,
		ToolBatchTaskStart,
		ToolBatchTaskRerun,
		ToolBatchTaskPause,
		ToolBatchTaskDelete,
		ToolBatchTaskUpdateMetadata,
		ToolBatchTaskUpdateSchedule,
		ToolBatchTaskScheduleEnabled,
		ToolBatchTaskAdd,
		ToolBatchTaskUpdate,
		ToolBatchTaskRemove,
		// C2 tool
		ToolC2Listener,
		ToolC2Session,
		ToolC2Task,
		ToolC2TaskManage,
		ToolC2Payload,
		ToolC2Event,
		ToolC2Profile,
		ToolC2File,
		// Recorded outbound HTTP traffic
		ToolWebSearch,
		ToolListTraffic,
		ToolGetTraffic,
		ToolReplayTraffic,
		// Live operator-visible browser
		ToolBrowserOpen,
		ToolBrowserSnapshot,
		ToolBrowserAct,
		ToolBrowserClose,
		ToolBrowserList,
		ToolBrowserNetwork,
		ToolBrowserExportNetwork,
		ToolBrowserCaptureAuthenticated,
		// Bundled wordlists
		ToolWordlistList,
		ToolWordlistGet,
		// Opt-in engagement task templates
		ToolListTaskTemplates,
		ToolGetTaskTemplate,
		// Cross-task company hierarchy
		ToolListCompanies,
		ToolGetCompany,
		ToolGetCompanyOverview,
		ToolQueryCompanyAssets,
	}
}
