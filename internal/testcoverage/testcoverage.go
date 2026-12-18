// Package testcoverage models the agent-reported endpoint/component x risk-area
// coverage ledger and reconciles it against machine-observed project state.
//
// Entries in this ledger are agent narration: recording "tested_clean" is a
// claim that a class was exercised on a surface, not proof that it was. The
// ledger therefore marks its provenance explicitly and keeps machine-derived
// facts (recorded tool executions and findings, and whether each finding is
// linked by an entry) in a separate reconciliation block. Host-level coverage
// in internal/report/surface_coverage.go remains machine-observed and separate.
package testcoverage

import (
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	ProvenanceAgentReported = "agent_reported"

	OutcomeTestedClean     = "tested_clean"
	OutcomeFindingRecorded = "finding_recorded"
	OutcomeBlocked         = "blocked"
	OutcomeSkipped         = "skipped"
	OutcomeNotApplicable   = "not_applicable"
	maxSurfaceRunes        = 300
	maxNoteRunes           = 2000
)

// RiskAreas is the closed vocabulary of risk areas (routine vulnerability
// classes) the ledger accepts. Canonical names are snake_case; a small set of
// familiar aliases is normalized before validation.
var RiskAreas = []string{
	"authentication",
	"session_management",
	"authorization",
	"injection",
	"cross_site_scripting",
	"cross_site_request_forgery",
	"server_side_request_forgery",
	"xml_external_entity",
	"deserialization",
	"file_handling",
	"business_logic",
	"cryptography",
	"configuration",
	"information_disclosure",
	"client_side",
	"other",
}

// Outcomes is the closed vocabulary of ledger outcomes.
var Outcomes = []string{
	OutcomeTestedClean,
	OutcomeFindingRecorded,
	OutcomeBlocked,
	OutcomeSkipped,
	OutcomeNotApplicable,
}

var riskAreaAliases = map[string]string{
	"auth":                        "authentication",
	"authn":                       "authentication",
	"session":                     "session_management",
	"sessions":                    "session_management",
	"authz":                       "authorization",
	"access_control":              "authorization",
	"sql_injection":               "injection",
	"sqli":                        "injection",
	"command_injection":           "injection",
	"xss":                         "cross_site_scripting",
	"csrf":                        "cross_site_request_forgery",
	"ssrf":                        "server_side_request_forgery",
	"xxe":                         "xml_external_entity",
	"file_upload":                 "file_handling",
	"path_traversal":              "file_handling",
	"crypto":                      "cryptography",
	"info_disclosure":             "information_disclosure",
	"information_disclosure_leak": "information_disclosure",
	"client":                      "client_side",
	"dom":                         "client_side",
}

var outcomeAliases = map[string]string{
	"tested":          OutcomeTestedClean,
	"tested_no_issue": OutcomeTestedClean,
	"clean":           OutcomeTestedClean,
	"finding":         OutcomeFindingRecorded,
	"issue":           OutcomeFindingRecorded,
	"vulnerability":   OutcomeFindingRecorded,
	"blocked":         OutcomeBlocked,
	"skipped":         OutcomeSkipped,
	"not_tested":      OutcomeSkipped,
	"not_applicable":  OutcomeNotApplicable,
	"n/a":             OutcomeNotApplicable,
}

var riskAreaSet = func() map[string]bool {
	m := make(map[string]bool, len(RiskAreas))
	for _, v := range RiskAreas {
		m[v] = true
	}
	return m
}()

var outcomeSet = func() map[string]bool {
	m := make(map[string]bool, len(Outcomes))
	for _, v := range Outcomes {
		m[v] = true
	}
	return m
}()

// Entry is one persisted endpoint/component x risk-area ledger record.
type Entry struct {
	ID              string    `json:"id"`
	ProjectID       string    `json:"project_id"`
	ConversationID  string    `json:"conversation_id,omitempty"`
	Surface         string    `json:"surface"`
	RiskArea        string    `json:"risk_area"`
	Outcome         string    `json:"outcome"`
	Note            string    `json:"note,omitempty"`
	VulnerabilityID string    `json:"vulnerability_id,omitempty"`
	Provenance      string    `json:"provenance"`
	CreatedAt       time.Time `json:"created_at,omitempty"`
	UpdatedAt       time.Time `json:"updated_at,omitempty"`
}

// Filter narrows a ledger listing. Empty fields match everything.
type Filter struct {
	Surface  string
	RiskArea string
	Outcome  string
}

// NormalizeSurface trims a surface label and enforces a bounded length. Case
// and path/query spelling are preserved because endpoints can be case-sensitive.
func NormalizeSurface(raw string) (string, error) {
	raw = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(raw, "\n", " "), "\r", " "))
	if raw == "" {
		return "", fmt.Errorf("surface is required (endpoint, parameter, component or other tested surface)")
	}
	if utf8.RuneCountInString(raw) > maxSurfaceRunes {
		return "", fmt.Errorf("surface is too long (max %d characters)", maxSurfaceRunes)
	}
	return raw, nil
}

// NormalizeRiskArea maps aliases and verifies the closed risk-area vocabulary.
func NormalizeRiskArea(raw string) (string, error) {
	value := strings.ToLower(strings.TrimSpace(raw))
	value = strings.NewReplacer("-", "_", " ", "_", "/", "_").Replace(value)
	value = strings.Join(strings.FieldsFunc(value, func(r rune) bool { return r == '_' }), "_")
	if alias, ok := riskAreaAliases[value]; ok {
		value = alias
	}
	if value == "" {
		return "", fmt.Errorf("risk_area is required; allowed values: %s", strings.Join(RiskAreas, ", "))
	}
	if !riskAreaSet[value] {
		return "", fmt.Errorf("invalid risk_area %q; allowed values: %s", raw, strings.Join(RiskAreas, ", "))
	}
	return value, nil
}

// NormalizeOutcome maps a small set of aliases and verifies the closed outcome
// vocabulary.
func NormalizeOutcome(raw string) (string, error) {
	value := strings.ToLower(strings.TrimSpace(raw))
	value = strings.NewReplacer("-", "_", " ", "_").Replace(value)
	if alias, ok := outcomeAliases[value]; ok {
		value = alias
	}
	if value == "" {
		return "", fmt.Errorf("outcome is required; allowed values: %s", strings.Join(Outcomes, ", "))
	}
	if !outcomeSet[value] {
		return "", fmt.Errorf("invalid outcome %q; allowed values: %s", raw, strings.Join(Outcomes, ", "))
	}
	return value, nil
}

// NormalizeEntry normalizes and validates an entry in place. It forces the
// agent-reported provenance: only the agent writes this ledger.
func NormalizeEntry(e *Entry) error {
	if e == nil {
		return fmt.Errorf("coverage entry is nil")
	}
	e.ProjectID = strings.TrimSpace(e.ProjectID)
	if e.ProjectID == "" {
		return fmt.Errorf("project id is required")
	}
	e.ConversationID = strings.TrimSpace(e.ConversationID)
	surface, err := NormalizeSurface(e.Surface)
	if err != nil {
		return err
	}
	e.Surface = surface
	riskArea, err := NormalizeRiskArea(e.RiskArea)
	if err != nil {
		return err
	}
	e.RiskArea = riskArea
	outcome, err := NormalizeOutcome(e.Outcome)
	if err != nil {
		return err
	}
	e.Outcome = outcome
	e.Note = strings.TrimSpace(e.Note)
	if utf8.RuneCountInString(e.Note) > maxNoteRunes {
		return fmt.Errorf("note is too long (max %d characters)", maxNoteRunes)
	}
	e.VulnerabilityID = strings.TrimSpace(e.VulnerabilityID)
	if e.Outcome == OutcomeFindingRecorded && e.VulnerabilityID == "" {
		return fmt.Errorf("outcome %s requires vulnerability_id of the recorded finding", OutcomeFindingRecorded)
	}
	if e.VulnerabilityID != "" && e.Outcome != OutcomeFindingRecorded {
		return fmt.Errorf("vulnerability_id may only be set when outcome is %s", OutcomeFindingRecorded)
	}
	e.Provenance = ProvenanceAgentReported
	return nil
}

// FindingRef is the minimal finding projection reconciliation needs.
type FindingRef struct {
	ID       string `json:"id"`
	Title    string `json:"title,omitempty"`
	Severity string `json:"severity,omitempty"`
}

// ReconcileInput carries recorded project facts that were not authored by the
// ledger tool: machine-observed executions and the project's findings.
type ReconcileInput struct {
	Findings              []FindingRef
	MachineToolExecutions int
}

// Reconciliation compares the agent-reported ledger with machine-observed
// state. Counts and warnings are computed, never narrated.
type Reconciliation struct {
	MachineToolExecutions        int          `json:"machine_tool_executions"`
	MachineFindings              int          `json:"machine_findings"`
	AgentEntries                 int          `json:"agent_entries"`
	LinkedFindings               int          `json:"linked_findings"`
	UnlinkedFindings             []FindingRef `json:"unlinked_findings,omitempty"`
	MissingLinkedFindings        []string     `json:"missing_linked_findings,omitempty"`
	MachineActivityWithoutLedger bool         `json:"machine_activity_without_ledger,omitempty"`
	Warnings                     []string     `json:"warnings,omitempty"`
}

// Ledger is the report-shaped view of the agent-reported ledger plus its
// machine reconciliation.
type Ledger struct {
	Provenance     string          `json:"provenance"`
	Total          int             `json:"total"`
	Tested         int             `json:"tested"`
	OutcomeCounts  map[string]int  `json:"outcome_counts"`
	Entries        []*Entry        `json:"entries"`
	Reconciliation *Reconciliation `json:"reconciliation,omitempty"`
}

// BuildLedger orders entries deterministically, tallies outcomes and computes
// the reconciliation block. It does not mutate the caller's entries.
func BuildLedger(entries []*Entry, input ReconcileInput) *Ledger {
	if len(entries) == 0 {
		// The ledger is opt-in: an empty ledger must leave a default report
		// byte-identical, so no reconciliation section is invented unless the
		// agent actually recorded entries.
		return nil
	}
	copied := make([]*Entry, 0, len(entries))
	for _, e := range entries {
		if e == nil {
			continue
		}
		cp := *e
		copied = append(copied, &cp)
	}
	sort.SliceStable(copied, func(i, j int) bool {
		a, b := copied[i], copied[j]
		if strings.ToLower(a.Surface) != strings.ToLower(b.Surface) {
			return strings.ToLower(a.Surface) < strings.ToLower(b.Surface)
		}
		if a.Surface != b.Surface {
			return a.Surface < b.Surface
		}
		if a.RiskArea != b.RiskArea {
			return a.RiskArea < b.RiskArea
		}
		return a.ID < b.ID
	})

	counts := make(map[string]int, len(Outcomes))
	for _, o := range Outcomes {
		counts[o] = 0
	}
	tested := 0
	linkedIDs := make(map[string]bool)
	for _, e := range copied {
		outcome, err := NormalizeOutcome(e.Outcome)
		if err != nil {
			outcome = e.Outcome
		}
		counts[outcome]++
		if outcome == OutcomeTestedClean || outcome == OutcomeFindingRecorded {
			tested++
		}
		if e.VulnerabilityID != "" {
			linkedIDs[e.VulnerabilityID] = true
		}
	}

	findingByID := make(map[string]FindingRef, len(input.Findings))
	for _, f := range input.Findings {
		if strings.TrimSpace(f.ID) != "" {
			findingByID[f.ID] = f
		}
	}
	recon := &Reconciliation{
		MachineToolExecutions:        input.MachineToolExecutions,
		MachineFindings:              len(findingByID),
		AgentEntries:                 len(copied),
		MachineActivityWithoutLedger: input.MachineToolExecutions > 0 && len(copied) == 0,
	}
	var unlinked []FindingRef
	for id, f := range findingByID {
		if linkedIDs[id] {
			recon.LinkedFindings++
			continue
		}
		unlinked = append(unlinked, f)
	}
	sort.Slice(unlinked, func(i, j int) bool { return unlinked[i].ID < unlinked[j].ID })
	recon.UnlinkedFindings = unlinked

	var missing []string
	for id := range linkedIDs {
		if _, ok := findingByID[id]; !ok {
			missing = append(missing, id)
		}
	}
	sort.Strings(missing)
	recon.MissingLinkedFindings = missing

	if recon.MachineActivityWithoutLedger {
		recon.Warnings = append(recon.Warnings, fmt.Sprintf("%d machine-observed tool execution(s) exist but the agent-reported coverage ledger is empty", input.MachineToolExecutions))
	}
	if len(unlinked) > 0 {
		recon.Warnings = append(recon.Warnings, fmt.Sprintf("%d recorded finding(s) are not linked by any coverage entry", len(unlinked)))
	}
	if len(missing) > 0 {
		recon.Warnings = append(recon.Warnings, fmt.Sprintf("%d ledger entr(y/ies) reference vulnerability IDs that do not exist in this project", len(missing)))
	}

	return &Ledger{
		Provenance:     ProvenanceAgentReported,
		Total:          len(copied),
		Tested:         tested,
		OutcomeCounts:  counts,
		Entries:        copied,
		Reconciliation: recon,
	}
}

// Summary is one sentence a report can print about the ledger and its
// reconciliation. It always names the agent-reported provenance.
func (l *Ledger) Summary() string {
	if l == nil || l.Total == 0 {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Agent-reported test coverage ledger: %d surface x risk-area entr(y/ies), %d recorded as tested (clean or linked to a finding). Provenance is agent_reported: these entries are the agent's claims, not machine-verified proof that a class was exercised.", l.Total, l.Tested)
	if r := l.Reconciliation; r != nil {
		fmt.Fprintf(&b, " Machine reconciliation: %d completed non-bookkeeping tool execution(s), %d recorded finding(s), %d linked by an entry.", r.MachineToolExecutions, r.MachineFindings, r.LinkedFindings)
	}
	return b.String()
}

// IsBookkeepingToolName reports whether a tool records or reads findings,
// facts, decisions, notifications or coverage without probing the target. Those
// calls are excluded from the machine-observed execution count used in
// reconciliation, matching the host-level surface coverage ledger.
func IsBookkeepingToolName(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "record_vulnerability", "list_vulnerabilities", "get_vulnerability",
		"update_vulnerability", "delete_vulnerability", "record_test_coverage",
		"list_test_coverage", "confirm_finding", "dedupe_findings",
		"bind_finding_evidence", "get_finding_evidence",
		"upsert_project_fact", "get_project_fact", "list_project_facts",
		"search_project_facts", "deprecate_project_fact", "restore_project_fact",
		"record_decision", "record_agent_status", "view_agent_graph",
		"list_test_objects", "register_test_object", "update_test_object_status",
		"send_agent_message", "check_agent_messages", "ack_agent_message",
		"exit", "transfer_to_agent":
		return true
	default:
		return false
	}
}
