// Package runstate defines Kestrel's closed-vocabulary assessment-completeness
// contract.
//
// A run is either complete (every intended action was attempted and its outcome
// recorded) or incomplete for one or more enumerated reasons. The vocabulary is
// closed and every code maps to a pre-written, client-safe display string, so an
// incomplete assessment can never be presented as a clean one and no free-form
// agent text ever reaches a client deliverable.
package runstate

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"unicode"
)

// Code is a closed-vocabulary identifier for why an assessment is incomplete.
// Additions must be reflected in codeMeta; UnmarshalJSON/Valid reject unknown
// codes so a serialized record cannot smuggle an unrecognized value back in.
type Code string

const (
	// CodeToolExecutionFailed — one or more tool executions returned a failure.
	// Treated as a soft caveat: transient tool failures are common during a run.
	CodeToolExecutionFailed Code = "tool_execution_failed"
	// CodeToolExecutionTimeout — a tool exceeded its hard timeout and was killed.
	CodeToolExecutionTimeout Code = "tool_execution_timeout"
	// CodeToolExecutionOrphaned — a tool was still running when the run ended.
	CodeToolExecutionOrphaned Code = "tool_execution_orphaned"
	// CodeOperationBlocked — an operation was blocked by policy or an operator
	// decision, so the associated surface was not exercised.
	CodeOperationBlocked Code = "operation_blocked"
	// CodeRunNotCompleted — an agent run did not reach a terminal state.
	CodeRunNotCompleted Code = "run_not_completed"
	// CodeRunStalled — an agent run went silent (no activity and no work in
	// flight) for its configured idle window without completing planned work.
	CodeRunStalled Code = "run_stalled"
	// CodeBudgetExhausted — an agent run reached its configured per-run spend
	// ceiling and was stopped before completing its planned work.
	CodeBudgetExhausted Code = "budget_exhausted"
	// CodeCoverageGap — one or more intended test surfaces were not assessed.
	CodeCoverageGap Code = "coverage_gap"
	// CodeManual — an operator or agent explicitly recorded incompleteness.
	CodeManual Code = "manual"
)

// Severity classifies a reason: Hard reasons make the assessment "incomplete"
// (a client must not read the result as clean); Soft reasons are advisory
// caveats that are recorded but do not by themselves block a CI pass.
type Severity int

const (
	// Soft marks an advisory caveat.
	Soft Severity = iota
	// Hard marks a reason that makes the assessment incomplete.
	Hard
)

type codeMeta struct {
	severity Severity
	message  string
	order    int
}

// safeMessage is the pre-written, client-safe sentence for a code. It must never
// contain free-form input.
var codeMetaTable = map[Code]codeMeta{
	CodeToolExecutionFailed: {
		severity: Soft,
		order:    0,
		message:  "One or more tool executions failed. Part of the target surface may not have been exercised successfully; review the tool execution log.",
	},
	CodeToolExecutionTimeout: {
		severity: Hard,
		order:    1,
		message:  "One or more tool executions exceeded their hard timeout and were terminated before completing.",
	},
	CodeToolExecutionOrphaned: {
		severity: Hard,
		order:    2,
		message:  "One or more tool executions were still running when the run ended, so their results are incomplete.",
	},
	CodeOperationBlocked: {
		severity: Hard,
		order:    3,
		message:  "One or more operations were blocked by policy or operator decision, so the associated surface was not tested.",
	},
	CodeRunNotCompleted: {
		severity: Hard,
		order:    4,
		message:  "One or more agent runs did not reach a terminal state, so their planned work may be unfinished.",
	},
	CodeRunStalled: {
		severity: Hard,
		order:    5,
		message:  "One or more agent runs went silent without completing their planned work, so the target surface may not have been assessed.",
	},
	CodeBudgetExhausted: {
		severity: Hard,
		order:    6,
		message:  "One or more agent runs reached their configured spend ceiling and were stopped before completing their planned work, so the target surface may not have been fully assessed.",
	},
	CodeCoverageGap: {
		severity: Hard,
		order:    7,
		message:  "One or more intended test surfaces were not assessed.",
	},
	CodeManual: {
		severity: Hard,
		order:    8,
		message:  "An explicit record marks this assessment as incomplete.",
	},
}

// Valid reports whether c is a recognized code.
func (c Code) Valid() bool {
	_, ok := codeMetaTable[c]
	return ok
}

// Hard reports whether c makes an assessment incomplete.
func (c Code) Hard() bool {
	return codeMetaTable[c].severity == Hard
}

// SafeMessage returns the pre-written, client-safe sentence for c. Unknown codes
// fall back to the manual message so output is never empty.
func (c Code) SafeMessage() string {
	if m, ok := codeMetaTable[c]; ok {
		return m.message
	}
	return codeMetaTable[CodeManual].message
}

// AllCodes returns every known code in presentation order.
func AllCodes() []Code {
	codes := make([]Code, 0, len(codeMetaTable))
	for c := range codeMetaTable {
		codes = append(codes, c)
	}
	sort.Slice(codes, func(i, j int) bool {
		return codeMetaTable[codes[i]].order < codeMetaTable[codes[j]].order
	})
	return codes
}

const (
	maxSamples     = 5
	maxSampleRunes = 80
	maxDetailRunes = 400
)

// PartialReason is a durable, bounded record of one cause of incompleteness.
type PartialReason struct {
	Code    Code     `json:"code"`
	Count   int      `json:"count,omitempty"`
	Samples []string `json:"samples,omitempty"`
	Detail  string   `json:"detail,omitempty"`
}

// Assessment accumulates the completeness record for one export or run.
type Assessment struct {
	reasons map[Code]*PartialReason
}

// NewAssessment returns an empty, complete assessment.
func NewAssessment() *Assessment {
	return &Assessment{reasons: make(map[Code]*PartialReason)}
}

// Observe records count occurrences of code, merging with any prior record.
// samples are bounded and sanitized; blank samples are ignored. Unknown codes
// are recorded as CodeManual so nothing is silently dropped.
func (a *Assessment) Observe(code Code, count int, samples ...string) {
	if a == nil {
		return
	}
	if !code.Valid() {
		code = CodeManual
	}
	if count < 0 {
		count = 0
	}
	if a.reasons == nil {
		a.reasons = make(map[Code]*PartialReason)
	}
	r := a.reasons[code]
	if r == nil {
		r = &PartialReason{Code: code}
		a.reasons[code] = r
	}
	r.Count += count
	for _, s := range samples {
		if len(r.Samples) >= maxSamples {
			break
		}
		clean := sanitize(s, maxSampleRunes)
		if clean == "" || containsString(r.Samples, clean) {
			continue
		}
		r.Samples = append(r.Samples, clean)
	}
}

// AddReason merges a pre-built reason (e.g. hydrated from durable state).
func (a *Assessment) AddReason(r PartialReason) {
	a.Observe(r.Code, r.Count, r.Samples...)
	if r.Detail != "" {
		a.SetDetail(r.Code, r.Detail)
	}
}

// SetDetail attaches a bounded, sanitized diagnostic string to code.
func (a *Assessment) SetDetail(code Code, detail string) {
	if a == nil || a.reasons == nil {
		return
	}
	if !code.Valid() {
		code = CodeManual
	}
	clean := sanitize(detail, maxDetailRunes)
	if clean == "" {
		return
	}
	if r := a.reasons[code]; r != nil {
		r.Detail = clean
	}
}

// HasAny reports whether any reason was recorded (hard or soft).
func (a *Assessment) HasAny() bool {
	return a != nil && len(a.reasons) > 0
}

// Incomplete reports whether a hard reason was recorded.
func (a *Assessment) Incomplete() bool {
	if a == nil {
		return false
	}
	for code := range a.reasons {
		if code.Hard() {
			return true
		}
	}
	return false
}

// Reasons returns all recorded reasons in presentation order.
func (a *Assessment) Reasons() []PartialReason {
	if a == nil {
		return nil
	}
	out := make([]PartialReason, 0, len(a.reasons))
	for _, code := range AllCodes() {
		if r, ok := a.reasons[code]; ok {
			out = append(out, *r)
		}
	}
	return out
}

// Codes returns the recorded codes in presentation order.
func (a *Assessment) Codes() []Code {
	if a == nil {
		return nil
	}
	out := make([]Code, 0, len(a.reasons))
	for _, code := range AllCodes() {
		if _, ok := a.reasons[code]; ok {
			out = append(out, code)
		}
	}
	return out
}

// Summary is a one-line, client-safe description of the assessment state.
func (a *Assessment) Summary() string {
	if !a.HasAny() {
		return "Assessment complete: no incompleteness conditions were recorded."
	}
	var parts []string
	for _, r := range a.Reasons() {
		if r.Count > 0 {
			parts = append(parts, string(r.Code)+" ("+itoa(r.Count)+")")
		} else {
			parts = append(parts, string(r.Code))
		}
	}
	if a.Incomplete() {
		return "Assessment INCOMPLETE: " + strings.Join(parts, ", ")
	}
	return "Assessment complete with advisory conditions: " + strings.Join(parts, ", ")
}

// Map returns a JSON-serializable view of the assessment for run properties.
func (a *Assessment) Map() map[string]interface{} {
	if a == nil {
		return nil
	}
	return map[string]interface{}{
		"complete": !a.Incomplete(),
		"summary":  a.Summary(),
		"reasons":  a.Reasons(),
	}
}

// Clone returns an independent copy of the assessment, so a caller can annotate
// a derived view (for example a report document) without mutating the record the
// caller still holds.
func (a *Assessment) Clone() *Assessment {
	if a == nil {
		return nil
	}
	c := NewAssessment()
	for code, r := range a.reasons {
		cp := *r
		if r.Samples != nil {
			cp.Samples = append([]string(nil), r.Samples...)
		}
		c.reasons[code] = &cp
	}
	return c
}

// AssessmentFromMap rebuilds an assessment from its Map view, so a report
// document round-tripped through JSON can be re-rendered without the original
// in-memory record. An unknown reason code is rejected: the vocabulary is closed
// here too, so a tampered document cannot smuggle in an unrecognized
// incompleteness reason. A nil map yields a nil assessment.
func AssessmentFromMap(m map[string]interface{}) (*Assessment, error) {
	if m == nil {
		return nil, nil
	}
	a := NewAssessment()
	raw, ok := m["reasons"]
	if !ok || raw == nil {
		return a, nil
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return nil, fmt.Errorf("assessment reasons: %w", err)
	}
	var reasons []PartialReason
	if err := json.Unmarshal(b, &reasons); err != nil {
		return nil, fmt.Errorf("assessment reasons: %w", err)
	}
	for i := range reasons {
		r := reasons[i]
		if !r.Code.Valid() {
			return nil, fmt.Errorf("assessment reasons: unknown code %q", r.Code)
		}
		cp := r
		a.reasons[r.Code] = &cp
	}
	return a, nil
}

func sanitize(s string, maxRunes int) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	// Collapse control characters and newlines into single spaces.
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' || unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if maxRunes > 0 {
		runes := []rune(s)
		if len(runes) > maxRunes {
			s = strings.TrimSpace(string(runes[:maxRunes])) + "…"
		}
	}
	return s
}

func containsString(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
