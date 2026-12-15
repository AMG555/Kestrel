// Package findings is the fail-closed gate between the findings store and every
// surface that counts, renders or gates findings.
//
// A pentest deliverable is only as trustworthy as its reading of the findings
// store, and two failure modes are worse than a missing finding:
//
//   - a read error rendered as "no findings" — a scan whose store could not be
//     read looks clean, and a clean run passes CI;
//   - a finding whose severity is outside the closed vocabulary silently not
//     counting toward a threshold, so an unrated critical fails to fail a build.
//
// Load reads the store once and returns a typed error instead of an empty slice,
// so a read failure can never be laundered into an empty ("clean") result.
// Validate classifies each finding against the closed severity vocabulary, so an
// invalid finding is reported rather than dropped in silence. Nothing here hides
// a finding from a report: an invalid finding is still exported and is surfaced
// with its issues; callers that must decide something (a badge count, a CI gate)
// use the Valid subset and treat the invalid remainder explicitly.
package findings

import (
	"errors"
	"fmt"
	"strings"

	"kestrel/internal/database"
	"kestrel/internal/findingstore"
)

// Validation issue codes. The set is a closed vocabulary so a caller can branch
// on it without parsing prose.
const (
	// IssueMissingID marks a finding with no stable identifier, which cannot be
	// correlated with a report line, a suppression or a verdict.
	IssueMissingID = "missing_id"
	// IssueMissingTitle marks a finding with no title, which cannot be rendered.
	IssueMissingTitle = "missing_title"
	// IssueUnknownSeverity marks a severity outside database.FindingSeverityLevels
	// (including empty), which cannot be ranked, counted or gated.
	IssueUnknownSeverity = "unknown_severity"
)

// Issue is one validation problem with a finding.
type Issue struct {
	Code  string `json:"code"`
	Field string `json:"field"`
}

// Invalid pairs a finding with the validation issues that exclude it from the
// decision path. The finding itself is not dropped anywhere — this record makes
// the exclusion visible.
type Invalid struct {
	ID     string  `json:"id"`
	Title  string  `json:"title"`
	Issues []Issue `json:"issues"`
}

// Set is the outcome of a fail-closed load and validation. Items always holds
// every finding that was read (nothing is hidden); Invalid holds the subset that
// failed validation, each with its issues.
type Set struct {
	Items   []*database.Vulnerability
	Invalid []Invalid
}

// Valid returns the findings that passed validation. It is the subset a caller
// may count or gate on; it is never used to replace Items in a render.
func (s Set) Valid() []*database.Vulnerability {
	if len(s.Invalid) == 0 {
		return s.Items
	}
	out := make([]*database.Vulnerability, 0, len(s.Items))
	for _, v := range s.Items {
		if len(Validate(v)) == 0 {
			out = append(out, v)
		}
	}
	return out
}

// InvalidCount is the number of findings that failed validation.
func (s Set) InvalidCount() int { return len(s.Invalid) }

// UnratedCount is the number of findings whose severity could not be placed in
// the closed vocabulary. Such a finding cannot appear in a severity bucket or be
// compared against a severity threshold, so a surface that summarizes severity
// must account for it explicitly rather than treating it as absent.
func (s Set) UnratedCount() int {
	n := 0
	for _, inv := range s.Invalid {
		for _, iss := range inv.Issues {
			if iss.Code == IssueUnknownSeverity {
				n++
				break
			}
		}
	}
	return n
}

// Summary renders a bounded, deterministic one-line description of the invalid
// findings for a log or stderr warning.
func (s Set) Summary() string {
	if len(s.Invalid) == 0 {
		return ""
	}
	parts := make([]string, 0, len(s.Invalid))
	for i, inv := range s.Invalid {
		if i == 5 {
			parts = append(parts, fmt.Sprintf("and %d more", len(s.Invalid)-i))
			break
		}
		id := inv.ID
		if id == "" {
			id = "(no id)"
		}
		codes := make([]string, 0, len(inv.Issues))
		for _, iss := range inv.Issues {
			codes = append(codes, iss.Code)
		}
		parts = append(parts, fmt.Sprintf("%s: %s", id, strings.Join(codes, ",")))
	}
	return strings.Join(parts, "; ")
}

// Validate classifies a finding against the required-field and closed-vocabulary
// rules. An empty result means the finding is valid.
func Validate(v *database.Vulnerability) []Issue {
	if v == nil {
		return []Issue{{Code: IssueMissingID, Field: "id"}}
	}
	var issues []Issue
	if strings.TrimSpace(v.ID) == "" {
		issues = append(issues, Issue{Code: IssueMissingID, Field: "id"})
	}
	if strings.TrimSpace(v.Title) == "" {
		issues = append(issues, Issue{Code: IssueMissingTitle, Field: "title"})
	}
	if !database.IsKnownFindingSeverity(v.Severity) {
		issues = append(issues, Issue{Code: IssueUnknownSeverity, Field: "severity"})
	}
	return issues
}

// Classify validates every finding, returning a Set that keeps all items and
// records the invalid ones. It never returns nil for Items.
func Classify(items []*database.Vulnerability) Set {
	set := Set{Items: make([]*database.Vulnerability, 0, len(items))}
	for _, v := range items {
		set.Items = append(set.Items, v)
		if issues := Validate(v); len(issues) > 0 {
			invalid := Invalid{Issues: issues}
			if v != nil {
				invalid.ID = v.ID
				invalid.Title = v.Title
			}
			set.Invalid = append(set.Invalid, invalid)
		}
	}
	return set
}

// Load reads findings for a filter and access scope and classifies them. A read
// error is returned, never converted to an empty set: a store that could not be
// read must not be presented as a clean result. A nil store is an error for the
// same reason.
//
// The store is the finding store interface (internal/findingstore), so a caller
// may pass either the durable database — which satisfies it structurally — or a
// store fronted by the in-process hot backend; the gate is agnostic to which.
func Load(store findingstore.Store, filter database.VulnerabilityListFilter, access database.RBACListAccess) (Set, error) {
	if store == nil {
		return Set{}, errors.New("findings: nil database")
	}
	total, err := store.CountVulnerabilitiesForAccess(filter, access)
	if err != nil {
		return Set{}, fmt.Errorf("findings: count: %w", err)
	}
	if total <= 0 {
		return Set{Items: []*database.Vulnerability{}}, nil
	}
	items, err := store.ListVulnerabilitiesForAccess(total, 0, filter, access)
	if err != nil {
		return Set{}, fmt.Errorf("findings: list: %w", err)
	}
	return Classify(items), nil
}
