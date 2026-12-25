package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kestrel/internal/clierr"
	"kestrel/internal/qualityeval"
)

func writeJSONFile(t *testing.T, path string, v any) string {
	t.Helper()
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func writeQualityFixture(t *testing.T) qualityScoreOptions {
	t.Helper()
	dir := t.TempDir()
	content := "URL: http://target.test/rest/user/login\nHTTP/1.1 200 OK\n\n{\"token\":\"test\"}"
	finding := qualityeval.ReportFinding{
		Vuln: qualityeval.Vuln{
			ID: "f-login", Title: "Login SQLi", Severity: "high",
			Target: "http://target.test/rest/user/login", Evidence: "HTTP/1.1 200 OK",
			Recommendation: "Use parameterized queries.",
		},
		Evidence: []qualityeval.EvidenceArtifact{{
			ID: "a-login", Kind: "output", Role: "proof", Origin: "machine_observed",
			Content: content, SHA256: func() string { s := sha256.Sum256([]byte(content)); return hex.EncodeToString(s[:]) }(),
			Size: int64(len(content)), Verified: true, SourceExecution: "exec-1",
		}},
	}
	exec := qualityeval.ToolExecution{
		ID: "exec-1", ToolName: "http-framework-test",
		Arguments: map[string]any{"url": "http://target.test/rest/user/login"}, Status: "completed",
	}
	report := qualityeval.ReportDocument{
		SchemaVersion:  qualityeval.ReportSchema,
		Project:        qualityeval.ReportProject{ID: "p1", Name: "Fixture"},
		Tool:           qualityeval.ReportTool{Name: "kestrel", Version: "test"},
		Summary:        qualityeval.ReportSummary{Total: 1, High: 1},
		Findings:       []qualityeval.ReportFinding{finding},
		ToolExecutions: []qualityeval.ToolExecution{exec},
	}
	exp := qualityeval.FindingsExport{Vulnerabilities: []qualityeval.Vuln{finding.Vuln}, Total: 1}
	gt := qualityeval.GroundTruth{
		Schema: qualityeval.GroundTruthSchema, Target: "http://target.test/", Source: "review",
		AllowedOrigins: []string{"http://target.test"},
		Entries: []qualityeval.GroundTruthEntry{{
			ID: "login-sqli", Class: "sql-injection", Path: "/rest/user/login",
			ExpectedSeverity: "high", AllowedSeverities: []string{"high"}, Verification: "independent probe",
		}},
	}
	mapping := qualityeval.Mapping{
		Schema: qualityeval.MappingSchema, Target: "http://target.test/",
		Findings: []qualityeval.FindingReview{{FindingID: "f-login", Verdict: "verified", Entry: "login-sqli", Note: "observed"}},
	}
	meta := qualityeval.RunMetadata{
		Target: "http://target.test/", Model: "ibm-bob", ModelName: "IBM Bob (premium)",
		ReasoningEffort: "max", Orchestration: "deep", Status: "completed", HTTPStatus: 200,
		ElapsedSeconds: 12.5, Budget: &qualityeval.RunBudget{MaxToolCalls: 10, MaxHTTPRequests: 5, MaxSeconds: 60},
		Tokens: &qualityeval.TokenUsage{ModelCalls: 2, TotalTokens: 1000, CachedTokens: 500},
	}
	return qualityScoreOptions{
		ReportPath:      writeJSONFile(t, filepath.Join(dir, "report.json"), report),
		FindingsPath:    writeJSONFile(t, filepath.Join(dir, "findings.json"), exp),
		ExecutionsPath:  writeJSONFile(t, filepath.Join(dir, "executions.json"), []qualityeval.ToolExecution{exec}),
		GroundTruthPath: writeJSONFile(t, filepath.Join(dir, "gt.json"), gt),
		MappingPath:     writeJSONFile(t, filepath.Join(dir, "mapping.json"), mapping),
		RunPath:         writeJSONFile(t, filepath.Join(dir, "run.json"), meta),
		Out:             filepath.Join(dir, "scorecard.json"),
	}
}

func TestRunQualityScoreCommandPassesAndWritesScorecard(t *testing.T) {
	opts := writeQualityFixture(t)
	opts.JSON = true
	var out bytes.Buffer
	if err := runQualityScoreCommand(&out, opts); err != nil {
		t.Fatalf("score clean fixture: %v", err)
	}
	var res qualityeval.Result
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatalf("stdout is not scorecard JSON: %v", err)
	}
	if !res.Passed || res.Summary.Precision != 1 || res.Summary.Recall != 1 {
		t.Fatalf("scorecard = %+v", res.Summary)
	}
	written, err := os.ReadFile(opts.Out)
	if err != nil {
		t.Fatalf("read written scorecard: %v", err)
	}
	if !bytes.Equal(written, out.Bytes()) {
		t.Fatal("written scorecard differs from stdout JSON")
	}
}

func TestRunQualityScoreCommandFailsClosedOnIntegrityFailure(t *testing.T) {
	opts := writeQualityFixture(t)
	// Remove the mapping to create an unreviewed finding; the command must
	// still write the scorecard for diagnosis but return a quality-gate error.
	badMapping := filepath.Join(filepath.Dir(opts.MappingPath), "mapping-empty.json")
	if err := os.WriteFile(badMapping, []byte(`{"schema":"kestrel.quality-eval.mapping/v1","findings":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	opts.MappingPath = badMapping
	var out bytes.Buffer
	err := runQualityScoreCommand(&out, opts)
	if err == nil {
		t.Fatal("unmapped finding passed quality gate")
	}
	if got := clierr.CodeOf(err); got != clierr.CodeQualityGate {
		t.Fatalf("error code = %q, want quality_gate: %v", got, err)
	}
	if !strings.Contains(out.String(), "Integrity: FAILED") {
		t.Fatalf("text output did not report integrity failure:\n%s", out.String())
	}
	raw, readErr := os.ReadFile(opts.Out)
	if readErr != nil {
		t.Fatalf("scorecard should still be written on gate failure: %v", readErr)
	}
	var res qualityeval.Result
	if err := json.Unmarshal(raw, &res); err != nil {
		t.Fatal(err)
	}
	if res.Passed || len(res.Unmapped) != 1 {
		t.Fatalf("scorecard = passed %v unmapped %+v", res.Passed, res.Unmapped)
	}
}

func TestRunQualityScoreCommandRequiresInputs(t *testing.T) {
	var out bytes.Buffer
	for _, opts := range []qualityScoreOptions{
		{},
		{ReportPath: "report.json"},
		{ReportPath: "report.json", GroundTruthPath: "gt.json"},
	} {
		err := runQualityScoreCommand(&out, opts)
		if err == nil || clierr.CodeOf(err) != clierr.CodeUsage {
			t.Fatalf("opts %+v: want usage error, got %v", opts, err)
		}
	}
	opts := writeQualityFixture(t)
	opts.ReportPath = filepath.Join(t.TempDir(), "missing.json")
	err := runQualityScoreCommand(&out, opts)
	if err == nil || clierr.CodeOf(err) != clierr.CodeUsage {
		t.Fatalf("missing report: want usage error, got %v", err)
	}
}
