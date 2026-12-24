// Package evidence assembles the committed state a deliverable is built from.
//
// A deliverable — the published evidence bundle and the assessment it embeds —
// must be assembled from committed state: the store's findings, tool
// executions, decision log, verification verdicts, suppressions and test
// objects. It must never be assembled from a store it could only *partly*
// read, because an evidence set that is silently smaller than the truth reads
// exactly like a complete one.
//
// Load is that one fail-closed seam. Every component read returns an error
// rather than an empty slice, and a finding the reader cannot decode is an
// error rather than a row dropped from the set, so a corrupt or unreachable
// committed store can never be published as a clean-looking deliverable.
//
// The assembly is also content-addressed: Summary() records the exact finding
// set (with its verdicts) as a digest, so a delivered artifact can be
// correlated with the committed evidence it came from rather than merely
// described. The digest is a pure function of committed content — no
// timestamps — so re-assembling the same committed state yields the same
// digest.
package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"

	"kestrel/internal/database"
	"kestrel/internal/findings"
	"kestrel/internal/mcp"
	"kestrel/internal/testcoverage"
)

// Set is the committed state a deliverable is assembled from.
type Set struct {
	// Findings is the fail-closed finding set (every finding read, with those
	// that failed validation classified rather than hidden).
	Findings findings.Set
	// Executions is the recorded tool-execution history the assessment and
	// coverage ledger are derived from.
	Executions []*mcp.ToolExecution
	// Decisions is the structured decision log.
	Decisions []*database.DecisionLogEntry
	// Verdicts maps a finding id to its non-LLM verification verdict.
	Verdicts map[string]string
	// Suppressions maps a finding fingerprint to its acknowledgement reason.
	Suppressions map[string]string
	// TestObjects is the registry of what the engagement created on the target.
	TestObjects []*database.TestObject
	// TestCoverage is the opt-in agent-reported endpoint/component x risk-area
	// coverage ledger. It rides the same fail-closed load as the other committed
	// components and remains labelled agent_reported in the deliverable.
	TestCoverage []*testcoverage.Entry
	// Artifacts maps a finding id to its bound, content-addressed evidence,
	// oldest first. It rides the same fail-closed load as everything else, so a
	// deliverable never publishes a finding set whose evidence was only partly
	// read.
	Artifacts map[string][]*database.FindingEvidence
}

// Load reads every component of a deliverable's evidence from the committed
// store. The first read that fails stops the load: there is no "partial
// evidence" outcome, because a partial set is indistinguishable from a
// complete one at the point it is published.
func Load(db *database.DB, projectID string) (Set, error) {
	projectID = strings.TrimSpace(projectID)

	findingSet, err := findings.Load(db,
		database.VulnerabilityListFilter{ProjectID: projectID},
		database.RBACListAccess{Scope: database.RBACScopeAll})
	if err != nil {
		// findings.Load already labels its error ("findings: …").
		return Set{}, err
	}

	executions, err := db.GetToolExecutionsForProject(projectID, 0)
	if err != nil {
		return Set{}, fmt.Errorf("tool executions: %w", err)
	}

	decisions, err := db.ListDecisions(database.DecisionLogFilter{ProjectID: projectID}, 500, 0)
	if err != nil {
		return Set{}, fmt.Errorf("decision log: %w", err)
	}

	verdicts, err := db.VerificationMap(projectID)
	if err != nil {
		return Set{}, fmt.Errorf("verification state: %w", err)
	}

	suppressions, err := db.SuppressionMap(projectID)
	if err != nil {
		return Set{}, fmt.Errorf("suppressions: %w", err)
	}

	testObjects, err := db.ListTestObjects(database.TestObjectFilter{ProjectID: projectID}, 500, 0)
	if err != nil {
		return Set{}, fmt.Errorf("test objects: %w", err)
	}

	artifacts, err := db.EvidenceByVulnerability(projectID)
	if err != nil {
		return Set{}, fmt.Errorf("finding evidence: %w", err)
	}

	var testCoverage []*testcoverage.Entry
	if projectID != "" {
		testCoverage, err = db.ListTestCoverageEntries(projectID, testcoverage.Filter{})
		if err != nil {
			return Set{}, fmt.Errorf("test coverage ledger: %w", err)
		}
	}

	return Set{
		Findings:     findingSet,
		Executions:   executions,
		Decisions:    decisions,
		Verdicts:     verdicts,
		Suppressions: suppressions,
		TestObjects:  testObjects,
		TestCoverage: testCoverage,
		Artifacts:    artifacts,
	}, nil
}

// Summary is the content-addressed record of the committed evidence a
// deliverable was assembled from. It is published alongside the artifacts (as
// evidence.json) so a reader can correlate a delivered finding set with the
// committed state it came from.
type Summary struct {
	Project         string         `json:"project"`
	Findings        int            `json:"findings"`
	FindingsUnrated int            `json:"findings_unrated"`
	Verdicts        map[string]int `json:"verdicts"`
	Suppressions    int            `json:"suppressions"`
	ToolExecutions  int            `json:"tool_executions"`
	Decisions       int            `json:"decisions"`
	TestObjects     int            `json:"test_objects"`
	TestCoverage    int            `json:"test_coverage,omitempty"`
	// EvidenceArtifacts counts the content-addressed artifacts bound to the
	// finding set. Only their count is recorded here; the artifacts themselves
	// ride the canonical report document.
	EvidenceArtifacts int `json:"evidence_artifacts,omitempty"`
	// Digest is a content address over the exact finding set and its verdicts.
	// It contains no timestamps, so the same committed state always digests the
	// same; a re-assembled deliverable can be proven to name the same evidence.
	Digest string `json:"digest"`
}

// Summary builds the evidence summary and its content address. project is the
// label recorded in the summary (the project name, when known).
func (s Set) Summary(project string) Summary {
	return Summary{
		Project:           strings.TrimSpace(project),
		Findings:          len(s.Findings.Items),
		FindingsUnrated:   s.Findings.UnratedCount(),
		Verdicts:          verdictTally(s.Verdicts),
		Suppressions:      len(s.Suppressions),
		ToolExecutions:    len(s.Executions),
		Decisions:         len(s.Decisions),
		TestObjects:       len(s.TestObjects),
		TestCoverage:      len(s.TestCoverage),
		EvidenceArtifacts: s.artifactCount(),
		Digest:            s.Digest(),
	}
}

// LatestTimestamp returns the newest non-zero timestamp recorded in the set's
// committed records. A bundle built from an unchanged store uses this instant
// as its reference time, so re-exporting the same committed state produces the
// same artifacts and an idempotent re-drive adopts instead of conflict-failing
// on a wall-clock tick. It returns the zero time when the set records none.
func (s Set) LatestTimestamp() time.Time {
	var latest time.Time
	observe := func(t time.Time) {
		if t.IsZero() {
			return
		}
		t = t.UTC()
		if latest.IsZero() || t.After(latest) {
			latest = t
		}
	}
	for _, v := range s.Findings.Items {
		if v != nil {
			observe(v.CreatedAt)
			observe(v.UpdatedAt)
		}
	}
	for _, e := range s.Executions {
		if e != nil {
			observe(e.StartTime)
			if e.EndTime != nil {
				observe(*e.EndTime)
			}
			if e.PartialOutputUpdatedAt != nil {
				observe(*e.PartialOutputUpdatedAt)
			}
		}
	}
	for _, d := range s.Decisions {
		if d != nil {
			observe(d.CreatedAt)
		}
	}
	for _, o := range s.TestObjects {
		if o != nil {
			observe(o.CreatedAt)
			if o.CleanedAt != nil {
				observe(*o.CleanedAt)
			}
		}
	}
	for _, list := range s.Artifacts {
		for _, a := range list {
			if a != nil {
				observe(a.CreatedAt)
			}
		}
	}
	for _, e := range s.TestCoverage {
		if e != nil {
			observe(e.CreatedAt)
			observe(e.UpdatedAt)
		}
	}
	return latest
}

// artifactCount is the total number of bound artifacts across every finding.
func (s Set) artifactCount() int {
	n := 0
	for _, list := range s.Artifacts {
		n += len(list)
	}
	return n
}

// Digest is a SHA-256 over the canonical, sorted content of the finding set and
// its verdicts: id, severity, fingerprint (falling back to the title when a row
// carries no fingerprint), status and verdict. It is stable for a given
// committed state and changes when a finding, its severity, its identity or its
// verdict changes.
func (s Set) Digest() string {
	type row struct {
		id, sev, fp, status, verdict string
	}
	rows := make([]row, 0, len(s.Findings.Items))
	for _, v := range s.Findings.Items {
		if v == nil {
			continue
		}
		fp := strings.TrimSpace(v.Fingerprint)
		if fp == "" {
			fp = strings.TrimSpace(v.Title)
		}
		rows = append(rows, row{
			id:      v.ID,
			sev:     strings.ToLower(strings.TrimSpace(v.Severity)),
			fp:      fp,
			status:  strings.TrimSpace(v.Status),
			verdict: strings.TrimSpace(s.Verdicts[v.ID]),
		})
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].id != rows[j].id {
			return rows[i].id < rows[j].id
		}
		return rows[i].fp < rows[j].fp
	})

	h := sha256.New()
	for _, r := range rows {
		fmt.Fprintf(h, "%s\t%s\t%s\t%s\t%s\n", r.id, r.sev, r.fp, r.status, r.verdict)
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

// verdictTally counts verdicts into a closed, deterministic map so the summary
// is stable regardless of insertion order. Every verdict seen is counted under
// its own key; the usual values are verified, refuted and inconclusive, but an
// unrecognized one is preserved rather than folded away.
func verdictTally(verdicts map[string]string) map[string]int {
	tally := map[string]int{}
	for _, v := range verdicts {
		key := strings.TrimSpace(v)
		if key == "" {
			continue
		}
		tally[key]++
	}
	return tally
}
