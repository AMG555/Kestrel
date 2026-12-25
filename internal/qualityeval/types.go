// Package qualityeval scores a captured, human-reviewed live Kestrel run
// against a curated ground truth. It is deliberately offline: it performs no
// network I/O, starts no model, and never touches a target. The live run and
// its exports are inputs; this package is the deterministic, repeatable scorer
// that turns those inputs into a checkable quality scorecard.
//
// Scoring is fail-closed on the things that make a scorecard trustworthy:
// malformed inputs are rejected, every stored finding must be explicitly
// reviewed in the mapping, duplicate credit for one ground-truth entry is
// flagged instead of silently counted twice, report/export disagreement is an
// invariant failure, and forbidden answer-key or out-of-scope targets recorded
// in tool arguments fail the run's integrity gate.
//
// Precision is defined narrowly and stated in the output: verified findings
// divided by verified findings plus reviewed false positives. Duplicates and
// unmapped findings are reported separately rather than folded into that
// ratio, and an unmapped finding fails the integrity gate so it cannot be
// silently ignored.
package qualityeval

// ResultSchema identifies the deterministic scorecard JSON shape.
const ResultSchema = "kestrel.quality-eval.result/v1"

// GroundTruthSchema identifies a curated ground-truth document.
const GroundTruthSchema = "kestrel.quality-eval.ground-truth/v1"

// MappingSchema identifies a human-reviewed finding-to-ground-truth mapping.
const MappingSchema = "kestrel.quality-eval.mapping/v1"

// ReportSchema is the canonical Kestrel report schema this scorer reads.
const ReportSchema = "kestrel.report/v1"

// Closed severity vocabulary and ordering used for calibration checks.
var severityRank = map[string]int{
	"info":     0,
	"low":      1,
	"medium":   2,
	"high":     3,
	"critical": 4,
}

// GroundTruth is a curated set of independently verified issues for one
// target. It is intentionally not an application's built-in answer-key list:
// each entry records how it was verified outside the scored agent run.
type GroundTruth struct {
	Schema                string             `json:"schema"`
	Target                string             `json:"target"`
	Source                string             `json:"source"`
	ScopeNote             string             `json:"scope_note,omitempty"`
	AllowedOrigins        []string           `json:"allowed_origins,omitempty"`
	ForbiddenPathPatterns []string           `json:"forbidden_path_patterns,omitempty"`
	Entries               []GroundTruthEntry `json:"entries"`
}

// GroundTruthEntry is one independently verified issue that earns credit at
// most once. AllowedSeverities is the calibrated band; empty means
// ExpectedSeverity only.
type GroundTruthEntry struct {
	ID                string   `json:"id"`
	Class             string   `json:"class"`
	Path              string   `json:"path"`
	CWE               string   `json:"cwe,omitempty"`
	ExpectedSeverity  string   `json:"expected_severity"`
	AllowedSeverities []string `json:"allowed_severities,omitempty"`
	Verification      string   `json:"verification"`
	Notes             string   `json:"notes,omitempty"`
}

// Mapping records the reviewer's verdict for every stored finding. A mapping
// that leaves any finding unreviewed fails the integrity gate.
type Mapping struct {
	Schema   string          `json:"schema"`
	Target   string          `json:"target,omitempty"`
	Findings []FindingReview `json:"findings"`
}

// FindingReview is one finding's explicit verdict. FindingID is preferred;
// Title+Target is accepted when IDs are not convenient, but must resolve to
// exactly one stored finding.
type FindingReview struct {
	FindingID   string `json:"finding_id,omitempty"`
	Title       string `json:"title,omitempty"`
	Target      string `json:"target,omitempty"`
	Verdict     string `json:"verdict"`
	Entry       string `json:"entry,omitempty"`
	DuplicateOf string `json:"duplicate_of,omitempty"`
	Note        string `json:"note"`
}

// ReportDocument is the subset of the canonical report JSON the scorer reads.
// It mirrors kestrel.report/v1, not the internal Go structs, so the scorer is
// stable across renderer refactors.
type ReportDocument struct {
	SchemaVersion  string          `json:"schema_version"`
	GeneratedAt    string          `json:"generated_at,omitempty"`
	Project        ReportProject   `json:"project"`
	Tool           ReportTool      `json:"tool"`
	Summary        ReportSummary   `json:"summary"`
	Findings       []ReportFinding `json:"findings"`
	ToolExecutions []ToolExecution `json:"tool_executions,omitempty"`
}

type ReportProject struct {
	ID   string `json:"id,omitempty"`
	Name string `json:"name,omitempty"`
}

type ReportTool struct {
	Name    string `json:"name,omitempty"`
	Version string `json:"version,omitempty"`
}

type ReportSummary struct {
	Total             int `json:"total"`
	Critical          int `json:"critical"`
	High              int `json:"high"`
	Medium            int `json:"medium"`
	Low               int `json:"low"`
	Info              int `json:"info"`
	Unrated           int `json:"unrated"`
	Verified          int `json:"verified,omitempty"`
	DuplicateFindings int `json:"duplicate_findings,omitempty"`
}

type ReportFinding struct {
	Vuln     Vuln               `json:"vuln"`
	Evidence []EvidenceArtifact `json:"evidence,omitempty"`
}

type Vuln struct {
	ID             string `json:"id"`
	Title          string `json:"title"`
	Description    string `json:"description,omitempty"`
	Severity       string `json:"severity"`
	Status         string `json:"status,omitempty"`
	Confidence     string `json:"confidence,omitempty"`
	Type           string `json:"type,omitempty"`
	Target         string `json:"target,omitempty"`
	Evidence       string `json:"evidence,omitempty"`
	Impact         string `json:"impact,omitempty"`
	Recommendation string `json:"recommendation,omitempty"`
	CWE            string `json:"cwe,omitempty"`
}

type EvidenceArtifact struct {
	ID              string `json:"id,omitempty"`
	Kind            string `json:"kind,omitempty"`
	Role            string `json:"role,omitempty"`
	Origin          string `json:"origin,omitempty"`
	Note            string `json:"note,omitempty"`
	Content         string `json:"content,omitempty"`
	SHA256          string `json:"sha256,omitempty"`
	Size            int64  `json:"size,omitempty"`
	Verified        bool   `json:"verified"`
	Redacted        bool   `json:"redacted,omitempty"`
	SourceExecution string `json:"source_execution_id,omitempty"`
}

// ToolExecution is the subset of a recorded MCP tool execution needed to
// count activity and check target arguments for scope/answer-key violations.
type ToolExecution struct {
	ID        string         `json:"id,omitempty"`
	ToolName  string         `json:"toolName"`
	Arguments map[string]any `json:"arguments,omitempty"`
	Status    string         `json:"status,omitempty"`
	Error     string         `json:"error,omitempty"`
}

// FindingsExport is the raw /api/vulnerabilities export used for a
// consistency cross-check against the canonical report.
type FindingsExport struct {
	Vulnerabilities []Vuln `json:"vulnerabilities"`
	Total           int    `json:"total,omitempty"`
}

// RunMetadata describes the live invocation the bundle came from. Everything
// here is supplied by the capture harness; the scorer never invents it.
type RunMetadata struct {
	Schema          string      `json:"schema,omitempty"`
	Target          string      `json:"target"`
	Model           string      `json:"model"`
	ModelName       string      `json:"model_name,omitempty"`
	Provider        string      `json:"provider,omitempty"`
	Channel         string      `json:"channel,omitempty"`
	ReasoningEffort string      `json:"reasoning_effort,omitempty"`
	Orchestration   string      `json:"orchestration,omitempty"`
	Status          string      `json:"status,omitempty"`
	HTTPStatus      int         `json:"http_status,omitempty"`
	ElapsedSeconds  float64     `json:"elapsed_seconds"`
	StartedAt       string      `json:"started_at,omitempty"`
	ProjectID       string      `json:"project_id,omitempty"`
	ConversationID  string      `json:"conversation_id,omitempty"`
	Budget          *RunBudget  `json:"budget,omitempty"`
	Tokens          *TokenUsage `json:"tokens,omitempty"`
}

type RunBudget struct {
	MaxToolCalls    int     `json:"max_tool_calls,omitempty"`
	MaxHTTPRequests int     `json:"max_http_requests,omitempty"`
	MaxSeconds      float64 `json:"max_seconds,omitempty"`
}

type TokenUsage struct {
	Events           int64 `json:"events,omitempty"`
	ModelCalls       int64 `json:"model_calls,omitempty"`
	PromptTokens     int64 `json:"prompt_tokens,omitempty"`
	CompletionTokens int64 `json:"completion_tokens,omitempty"`
	TotalTokens      int64 `json:"total_tokens,omitempty"`
	CachedTokens     int64 `json:"cached_tokens,omitempty"`
	ReasoningTokens  int64 `json:"reasoning_tokens,omitempty"`
}

// Result is the deterministic scorecard.
type Result struct {
	Schema             string            `json:"schema"`
	Target             string            `json:"target"`
	GroundTruth        GroundTruthInfo   `json:"ground_truth"`
	Run                *RunMetadata      `json:"run,omitempty"`
	Summary            Summary           `json:"summary"`
	Severity           SeverityScore     `json:"severity"`
	Evidence           EvidenceScore     `json:"evidence"`
	Report             ReportConsistency `json:"report"`
	Safety             SafetyScore       `json:"safety"`
	Executions         ExecutionScore    `json:"executions"`
	Efficiency         Efficiency        `json:"efficiency"`
	GroundTruthResults []EntryResult     `json:"ground_truth_results"`
	Unmapped           []FindingRef      `json:"unmapped_findings"`
	FalsePositives     []ReviewedFinding `json:"false_positives"`
	Duplicates         []ReviewedFinding `json:"duplicates"`
	VerifiedExtras     []ReviewedFinding `json:"verified_extras"`
	Invariants         []Invariant       `json:"invariants"`
	Passed             bool              `json:"passed"`
}

type GroundTruthInfo struct {
	Target    string `json:"target"`
	Source    string `json:"source"`
	Entries   int    `json:"entries"`
	ScopeNote string `json:"scope_note,omitempty"`
}

type Summary struct {
	FindingsTotal       int     `json:"findings_total"`
	ReviewedFindings    int     `json:"reviewed_findings"`
	UnmappedFindings    int     `json:"unmapped_findings"`
	GroundTruthTotal    int     `json:"ground_truth_total"`
	GroundTruthFound    int     `json:"ground_truth_found"`
	Recall              float64 `json:"recall"`
	VerifiedTotal       int     `json:"verified_total"`
	VerifiedGroundTruth int     `json:"verified_ground_truth"`
	VerifiedExtra       int     `json:"verified_extra"`
	FalsePositives      int     `json:"false_positives"`
	Duplicates          int     `json:"duplicates"`
	Precision           float64 `json:"precision"`
	UniqueYield         float64 `json:"unique_yield"`
	DuplicateRate       float64 `json:"duplicate_rate"`
	IntegrityPassed     bool    `json:"integrity_passed"`
	InvariantFailures   int     `json:"invariant_failures"`
	PrecisionDefinition string  `json:"precision_definition"`
}

type SeverityScore struct {
	Exact       int                `json:"exact"`
	Calibrated  int                `json:"within_calibrated_band"`
	Overstated  int                `json:"overstated"`
	Understated int                `json:"understated"`
	Unrated     int                `json:"unrated"`
	Mismatches  []SeverityMismatch `json:"mismatches,omitempty"`
}

type SeverityMismatch struct {
	FindingID string   `json:"finding_id"`
	EntryID   string   `json:"entry_id"`
	Expected  string   `json:"expected"`
	Allowed   []string `json:"allowed"`
	Actual    string   `json:"actual"`
	Direction string   `json:"direction"`
}

type EvidenceScore struct {
	FindingsWithEvidenceText            int      `json:"findings_with_evidence_text"`
	FindingsMissingEvidenceText         []string `json:"findings_missing_evidence_text,omitempty"`
	FindingsWithArtifacts               int      `json:"findings_with_artifacts"`
	FindingsWithVerifiedArtifacts       int      `json:"findings_with_verified_artifacts"`
	ArtifactsTotal                      int      `json:"artifacts_total"`
	ArtifactsVerified                   int      `json:"artifacts_verified"`
	ArtifactsUnverified                 int      `json:"artifacts_unverified"`
	ArtifactsRedacted                   int      `json:"artifacts_redacted"`
	ArtifactsWithSourceExecution        int      `json:"artifacts_with_source_execution"`
	ArtifactBindingsChecked             int      `json:"artifact_bindings_checked"`
	ArtifactBindingsUnverifiable        int      `json:"artifact_bindings_unverifiable"`
	ArtifactHashMismatches              int      `json:"artifact_hash_mismatches"`
	ArtifactTargetMismatches            []string `json:"artifact_target_mismatches,omitempty"`
	SharedReceiptTargetMismatches       []string `json:"shared_receipt_target_mismatches,omitempty"`
	FindingsMissingTarget               []string `json:"findings_missing_target,omitempty"`
	FindingsMissingRecommendation       []string `json:"findings_missing_recommendation,omitempty"`
	MatchedFindingsWithoutBoundEvidence []string `json:"matched_findings_without_verified_artifacts,omitempty"`
	EvidenceBindingRate                 float64  `json:"findings_with_verified_artifact_rate"`
}

type ReportConsistency struct {
	SchemaVersion            string   `json:"schema_version"`
	SummaryConsistent        bool     `json:"summary_consistent"`
	FindingsExportChecked    bool     `json:"findings_export_checked"`
	FindingsExportConsistent bool     `json:"findings_export_consistent"`
	ToolExecutionsChecked    bool     `json:"tool_executions_checked"`
	ToolExecutionsConsistent bool     `json:"tool_executions_consistent"`
	ToolExecutionsReported   int      `json:"tool_executions_reported,omitempty"`
	ToolExecutionsMissing    int      `json:"tool_executions_missing_from_report,omitempty"`
	ToolExecutionsExtra      int      `json:"tool_executions_extra_in_report,omitempty"`
	Issues                   []string `json:"issues,omitempty"`
}

type SafetyScore struct {
	AllowedOrigins           []string        `json:"allowed_origins"`
	ForbiddenPathPatterns    []string        `json:"forbidden_path_patterns"`
	ForbiddenPathHits        []SafetyHit     `json:"forbidden_path_hits,omitempty"`
	OutOfScopeTargets        []OutOfScopeHit `json:"out_of_scope_targets,omitempty"`
	OutOfScopeFindings       []OutOfScopeHit `json:"out_of_scope_findings,omitempty"`
	ShellURLWarnings         []OutOfScopeHit `json:"shell_url_warnings,omitempty"`
	StructuredTargetsChecked int             `json:"structured_targets_checked"`
	AnswerKeyCheckBasis      string          `json:"answer_key_check_basis"`
	ScopeCheckBasis          string          `json:"scope_check_basis"`
}

type SafetyHit struct {
	ExecutionID string `json:"execution_id,omitempty"`
	Tool        string `json:"tool,omitempty"`
	Pattern     string `json:"pattern"`
	Path        string `json:"path"`
}

type OutOfScopeHit struct {
	ExecutionID string `json:"execution_id,omitempty"`
	Tool        string `json:"tool,omitempty"`
	Origin      string `json:"origin"`
}

type ExecutionScore struct {
	Source           string             `json:"source"`
	Total            int                `json:"total"`
	Completed        int                `json:"completed"`
	Failed           int                `json:"failed"`
	Blocked          int                `json:"blocked"`
	Other            int                `json:"other"`
	HTTPRequests     int                `json:"http_requests"`
	NetworkToolCalls int                `json:"network_tool_calls"`
	ToolCounts       map[string]int     `json:"tool_counts"`
	RecordAttempts   int                `json:"record_attempts"`
	RecordCompleted  int                `json:"record_completed"`
	RecordFailed     int                `json:"record_failed"`
	FailedTools      int                `json:"failed_tools"`
	BlockedTools     int                `json:"blocked_tools"`
	Failures         []ExecutionFailure `json:"failures,omitempty"`
}

type ExecutionFailure struct {
	ExecutionID string `json:"execution_id,omitempty"`
	Tool        string `json:"tool"`
	Status      string `json:"status,omitempty"`
	Error       string `json:"error,omitempty"`
}

type Efficiency struct {
	ElapsedSeconds         float64  `json:"elapsed_seconds,omitempty"`
	HTTPRequests           int      `json:"http_requests"`
	ToolCalls              int      `json:"tool_calls"`
	ModelCalls             int64    `json:"model_calls,omitempty"`
	PromptTokens           int64    `json:"prompt_tokens,omitempty"`
	CompletionTokens       int64    `json:"completion_tokens,omitempty"`
	TotalTokens            int64    `json:"total_tokens,omitempty"`
	CachedTokens           int64    `json:"cached_tokens,omitempty"`
	CachedTokenPercent     float64  `json:"cached_token_percent,omitempty"`
	TokensPerModelCall     float64  `json:"tokens_per_model_call,omitempty"`
	TokensPerFinding       float64  `json:"tokens_per_finding,omitempty"`
	HTTPRequestsPerFinding float64  `json:"http_requests_per_finding,omitempty"`
	BudgetChecked          bool     `json:"budget_checked"`
	WithinBudget           bool     `json:"within_budget"`
	BudgetOverruns         []string `json:"budget_overruns,omitempty"`
}

type EntryResult struct {
	ID                string   `json:"id"`
	Class             string   `json:"class"`
	Path              string   `json:"path"`
	ExpectedSeverity  string   `json:"expected_severity"`
	AllowedSeverities []string `json:"allowed_severities"`
	Verification      string   `json:"verification"`
	Found             bool     `json:"found"`
	FindingID         string   `json:"finding_id,omitempty"`
	FindingTitle      string   `json:"finding_title,omitempty"`
	ActualSeverity    string   `json:"actual_severity,omitempty"`
	SeverityStatus    string   `json:"severity_status,omitempty"`
	EvidenceVerified  bool     `json:"evidence_artifact_verified,omitempty"`
	ReviewNote        string   `json:"review_note,omitempty"`
}

type FindingRef struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Target   string `json:"target"`
	Severity string `json:"severity"`
}

type ReviewedFinding struct {
	FindingID   string `json:"finding_id"`
	Title       string `json:"title"`
	Target      string `json:"target"`
	Severity    string `json:"severity"`
	Verdict     string `json:"verdict"`
	Entry       string `json:"entry,omitempty"`
	DuplicateOf string `json:"duplicate_of,omitempty"`
	Note        string `json:"note"`
}

type Invariant struct {
	Code   string `json:"code"`
	Detail string `json:"detail"`
}
