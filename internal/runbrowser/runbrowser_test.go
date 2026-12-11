package runbrowser

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kestrel/internal/publication"
	"kestrel/internal/reportcheckpoint"
)

// writeBundle publishes a minimal but realistic run bundle under dir: the
// artifacts an export produces plus an evidence summary and an assessment.
func writeBundle(t *testing.T, dir, project string, evidence, assessment any, withCheckpoint bool) *publication.Manifest {
	t.Helper()
	artifacts := map[string][]byte{
		"report.md":      []byte("# Report\n"),
		"findings.sarif": []byte(`{"version":"2.1.0","runs":[]}` + "\n"),
	}
	if evidence != nil {
		data, err := json.MarshalIndent(evidence, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		artifacts["evidence.json"] = append(data, '\n')
	}
	if assessment != nil {
		data, err := json.MarshalIndent(assessment, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		artifacts["assessment.json"] = append(data, '\n')
	}
	manifest, _, err := publication.Publish(dir, artifacts, publication.Options{Root: project})
	if err != nil {
		t.Fatalf("publish %s: %v", dir, err)
	}
	if withCheckpoint {
		cp, err := reportcheckpoint.Next(nil, manifest.Version, manifest.Digest)
		if err != nil {
			t.Fatal(err)
		}
		if err := reportcheckpoint.Write(reportcheckpoint.Path(dir), cp); err != nil {
			t.Fatal(err)
		}
	}
	return manifest
}

func TestInspectSummarizesVerifiedBundle(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	evidence := map[string]any{
		"project":          "acme",
		"findings":         7,
		"findings_unrated": 2,
		"verdicts":         map[string]int{"confirmed": 5, "refuted": 2},
	}
	assessment := map[string]any{
		"complete": false,
		"summary":  "Assessment incomplete",
		"reasons":  []map[string]any{{"code": "tool_timeout", "count": 3}},
	}
	manifest := writeBundle(t, dir, "acme", evidence, assessment, true)

	run, err := Inspect(dir)
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if !run.Verified || run.VerifyError != "" {
		t.Fatalf("bundle should verify: %+v", run)
	}
	if run.Project != "acme" || run.Digest != manifest.Digest {
		t.Fatalf("identity = %q/%q, want acme/%q", run.Project, run.Digest, manifest.Digest)
	}
	if run.Artifacts != len(manifest.Entries) {
		t.Fatalf("artifacts = %d, want %d", run.Artifacts, len(manifest.Entries))
	}
	if run.Complete == nil || *run.Complete {
		t.Fatalf("complete = %v, want explicit false", run.Complete)
	}
	if len(run.Reasons) != 1 || run.Reasons[0] != "tool_timeout (3)" {
		t.Fatalf("reasons = %v", run.Reasons)
	}
	if run.Findings == nil || *run.Findings != 7 || run.FindingsUnrated == nil || *run.FindingsUnrated != 2 {
		t.Fatalf("findings = %v/%v", run.Findings, run.FindingsUnrated)
	}
	if run.Verdicts["confirmed"] != 5 || run.Verdicts["refuted"] != 2 {
		t.Fatalf("verdicts = %v", run.Verdicts)
	}
	if run.Checkpoint != 1 {
		t.Fatalf("checkpoint = %d, want 1", run.Checkpoint)
	}
}

func TestInspectReportsTamperedBundle(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeBundle(t, dir, "acme", map[string]any{"findings": 1, "findings_unrated": 0}, nil, false)

	// Corrupt an artifact after publication: the manifest still names the old
	// hash, so the bundle must be reported as tampered rather than trusted.
	if err := os.WriteFile(filepath.Join(dir, "report.md"), []byte("tampered\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run, err := Inspect(dir)
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if run.Verified || run.VerifyError == "" {
		t.Fatalf("tampered bundle must not verify: %+v", run)
	}
	// The read of the published evidence still works, so a caller can see what
	// the bundle claims even when it no longer holds together.
	if run.Findings == nil || *run.Findings != 1 {
		t.Fatalf("findings should still be readable: %v", run.Findings)
	}
}

func TestInspectWithoutPublicationIsAnError(t *testing.T) {
	t.Parallel()
	if _, err := Inspect(t.TempDir()); err == nil {
		t.Fatal("a directory with no manifest must be an error")
	}
}

func TestDiscoverFindsBundlesAndSkipsHidden(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeBundle(t, filepath.Join(root, "run-a"), "a", nil, nil, false)
	writeBundle(t, filepath.Join(root, "nested", "run-b"), "b", nil, nil, false)
	// A hidden directory holds no run and must be skipped.
	if err := os.MkdirAll(filepath.Join(root, ".cache"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeBundle(t, filepath.Join(root, ".cache", "run-x"), "x", nil, nil, false)

	runs, err := Discover(root)
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	got := map[string]bool{}
	for _, r := range runs {
		got[filepath.Base(r.Dir)] = true
	}
	if len(runs) != 2 || !got["run-a"] || !got["run-b"] {
		t.Fatalf("discovered %v, want run-a and run-b only", got)
	}
}

func TestDiscoverReportsUnreadableManifest(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	bad := filepath.Join(root, "broken")
	if err := os.MkdirAll(bad, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bad, publication.ManifestFilename), []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	runs, err := Discover(root)
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if len(runs) != 1 || runs[0].LoadError == "" {
		t.Fatalf("a broken manifest must surface as LoadError, got %+v", runs)
	}
}

func TestRenderHTMLEscapesAndSummarizes(t *testing.T) {
	t.Parallel()
	complete := true
	runs := []Run{{
		Dir:        "/runs/<script>",
		Project:    `evil"><script>alert(1)</script>`,
		Artifacts:  4,
		Verified:   true,
		Complete:   &complete,
		Findings:   intPtr(3),
		Checkpoint: 2,
	}}
	page, err := RenderHTML(runs)
	if err != nil {
		t.Fatalf("RenderHTML: %v", err)
	}
	out := string(page)
	if strings.Contains(out, "<script>alert(1)</script>") {
		t.Fatalf("HTML was not escaped: %s", out)
	}
	if !strings.Contains(out, "&lt;script&gt;") {
		t.Fatalf("escaped project name missing: %s", out)
	}
	for _, want := range []string{"ok", "complete", "1 run(s)"} {
		if !strings.Contains(out, want) {
			t.Fatalf("rendered page missing %q:\n%s", want, out)
		}
	}
}

func intPtr(n int) *int { return &n }
