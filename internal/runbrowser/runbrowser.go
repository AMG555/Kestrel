// Package runbrowser reads exported run bundles off disk and summarizes them, so
// a headless CI run can be inspected without the server or a database.
//
// A run Kestrel exports is a content-addressed publication directory: a manifest
// plus the artifacts it names (report.md, findings.sarif, coverage.json,
// assessment.json, evidence.json) and a report checkpoint sidecar. The browser
// discovers those directories, re-verifies each against its own manifest, and
// pulls the completeness signal (were all coverage conditions met?) and the
// evidence signal (how many findings, how many unrated, how many verified) out
// of the published JSON — so "this run is clean" is read from the run's own
// committed output rather than taken on trust.
package runbrowser

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"kestrel/internal/publication"
	"kestrel/internal/reportcheckpoint"
)

// Run is a read-only summary of one exported run bundle on disk.
type Run struct {
	// Dir is the bundle directory.
	Dir string `json:"dir"`
	// Project is the manifest's root label (the project name when known).
	Project string `json:"project,omitempty"`
	// Digest is the publication's content address.
	Digest string `json:"digest,omitempty"`
	// CreatedAt is when the bundle was published.
	CreatedAt time.Time `json:"created_at,omitempty"`
	// Artifacts is the number of files the manifest names.
	Artifacts int `json:"artifacts"`
	// Verified is true when every artifact still matches its recorded hash.
	Verified bool `json:"verified"`
	// VerifyError names why verification failed, when it did.
	VerifyError string `json:"verify_error,omitempty"`
	// LoadError names a manifest that could not be read at all.
	LoadError string `json:"load_error,omitempty"`
	// Complete is the assessment's completeness verdict (nil when the bundle
	// carries no assessment.json).
	Complete *bool `json:"complete,omitempty"`
	// Reasons lists the recorded incompleteness conditions, code and count.
	Reasons []string `json:"incomplete_reasons,omitempty"`
	// Findings is the committed finding count (nil when there is no evidence.json).
	Findings *int `json:"findings,omitempty"`
	// FindingsUnrated is how many findings carry no severity in the vocabulary.
	FindingsUnrated *int `json:"findings_unrated,omitempty"`
	// Verdicts tallies verification verdicts by name.
	Verdicts map[string]int `json:"verdicts,omitempty"`
	// Checkpoint is the report checkpoint's sequence in its lineage (0 when the
	// bundle carries no checkpoint).
	Checkpoint int64 `json:"checkpoint_sequence,omitempty"`
}

// Inspect summarizes one bundle directory, re-verifying it against its manifest.
// It reports an error only for a directory that holds no readable publication;
// a bundle whose artifacts no longer match their hashes is returned with
// Verified false and VerifyError set, so a caller can still see what it claims
// to be.
func Inspect(dir string) (Run, error) {
	manifest, err := publication.Load(dir)
	if err != nil {
		return Run{}, err
	}
	if manifest == nil {
		return Run{}, fmt.Errorf("no %s in %q", publication.ManifestFilename, dir)
	}
	run := Run{
		Dir:       dir,
		Project:   manifest.Root,
		Digest:    manifest.Digest,
		CreatedAt: manifest.CreatedAt,
		Artifacts: len(manifest.Entries),
	}
	if _, err := publication.Verify(dir); err != nil {
		run.VerifyError = err.Error()
	} else {
		run.Verified = true
	}
	readEvidence(dir, &run)
	readAssessment(dir, &run)
	if cp, cerr := reportcheckpoint.LoadIfPresent(reportcheckpoint.Path(dir)); cerr == nil && cp != nil {
		run.Checkpoint = cp.Sequence
	}
	return run, nil
}

// Discover finds every publication directory at or under root and summarizes
// each. It does not descend into a bundle once found, and it skips hidden
// directories (a VCS or cache directory holds no run). A directory whose
// manifest cannot be read is reported as a Run carrying LoadError rather than
// aborting the listing, because a browser that hides a broken run is worse than
// one that shows it as broken.
func Discover(root string) ([]Run, error) {
	root = strings.TrimSpace(root)
	if root == "" {
		root = "."
	}
	info, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("runbrowser: %q is not a directory", root)
	}

	var dirs []string
	walkErr := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			return nil
		}
		if path != root && strings.HasPrefix(d.Name(), ".") {
			return fs.SkipDir
		}
		if _, statErr := os.Stat(filepath.Join(path, publication.ManifestFilename)); statErr == nil {
			dirs = append(dirs, path)
			return fs.SkipDir
		}
		return nil
	})
	if walkErr != nil {
		return nil, walkErr
	}

	runs := make([]Run, 0, len(dirs))
	for _, dir := range dirs {
		run, ierr := Inspect(dir)
		if ierr != nil {
			runs = append(runs, Run{Dir: dir, LoadError: ierr.Error()})
			continue
		}
		runs = append(runs, run)
	}
	sort.Slice(runs, func(i, j int) bool {
		if !runs[i].CreatedAt.Equal(runs[j].CreatedAt) {
			return runs[i].CreatedAt.After(runs[j].CreatedAt)
		}
		return runs[i].Dir < runs[j].Dir
	})
	return runs, nil
}

// evidenceSummary mirrors the subset of evidence.Summary a browser reads.
type evidenceSummary struct {
	Project         string         `json:"project"`
	Findings        int            `json:"findings"`
	FindingsUnrated int            `json:"findings_unrated"`
	Verdicts        map[string]int `json:"verdicts"`
}

func readEvidence(dir string, run *Run) {
	data, err := os.ReadFile(filepath.Join(dir, "evidence.json"))
	if err != nil {
		return
	}
	var s evidenceSummary
	if json.Unmarshal(data, &s) != nil {
		return
	}
	findings := s.Findings
	unrated := s.FindingsUnrated
	run.Findings = &findings
	run.FindingsUnrated = &unrated
	if len(s.Verdicts) > 0 {
		run.Verdicts = s.Verdicts
	}
}

// assessment mirrors the subset of runstate.Assessment.Map a browser reads.
type assessment struct {
	Complete bool `json:"complete"`
	Reasons  []struct {
		Code  string `json:"code"`
		Count int    `json:"count"`
	} `json:"reasons"`
}

func readAssessment(dir string, run *Run) {
	data, err := os.ReadFile(filepath.Join(dir, "assessment.json"))
	if err != nil {
		return
	}
	var a assessment
	if json.Unmarshal(data, &a) != nil {
		return
	}
	complete := a.Complete
	run.Complete = &complete
	for _, r := range a.Reasons {
		label := r.Code
		if r.Count > 0 {
			label = fmt.Sprintf("%s (%d)", r.Code, r.Count)
		}
		run.Reasons = append(run.Reasons, label)
	}
}
