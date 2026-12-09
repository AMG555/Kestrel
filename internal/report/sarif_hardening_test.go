package report

import (
	"encoding/json"
	"strings"
	"testing"

	"kestrel/internal/database"
	"kestrel/internal/mcp"
	"kestrel/internal/runstate"
)

func TestSARIFHardening_ValidEmpty(t *testing.T) {
	raw, err := ToJSON([]*database.Vulnerability{}, "9.9.9", true)
	if err != nil {
		t.Fatalf("empty SARIF must marshal: %v", err)
	}
	var doc SARIFReport
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("empty SARIF must be valid JSON: %v", err)
	}
	if len(doc.Runs) != 1 {
		t.Fatalf("expected 1 run, got %d", len(doc.Runs))
	}
	// rules and results must be arrays, never null.
	if !strings.Contains(string(raw), "\"results\": []") {
		t.Fatalf("results must serialize as an empty array, got:\n%s", raw)
	}
	if !strings.Contains(string(raw), "\"rules\": []") {
		t.Fatalf("rules must serialize as an empty array, got:\n%s", raw)
	}
}

func TestSARIFHardening_IncompleteSetsExecutionFalse(t *testing.T) {
	assessment := runstate.NewAssessment()
	assessment.Observe(runstate.CodeOperationBlocked, 1, "exploit-runner")

	raw, err := ToJSONReport([]*database.Vulnerability{}, RunOptions{
		ToolVersion: "9.9.9",
		Assessment:  assessment,
	}, true)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	var doc SARIFReport
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	inv := doc.Runs[0].Invocations
	if len(inv) != 1 {
		t.Fatalf("expected 1 invocation, got %d", len(inv))
	}
	if inv[0].ExecutionSuccessful {
		t.Fatalf("an incomplete assessment must set executionSuccessful=false")
	}
	if len(inv[0].ToolExecutionNotifications) == 0 {
		t.Fatalf("expected tool execution notifications for the reason")
	}
	if inv[0].ToolExecutionNotifications[0].Level != "error" {
		t.Fatalf("hard reasons must be error level, got %s", inv[0].ToolExecutionNotifications[0].Level)
	}
}

func TestSARIFHardening_CompleteWithSoftReasonStaysSuccessful(t *testing.T) {
	assessment := runstate.NewAssessment()
	assessment.Observe(runstate.CodeToolExecutionFailed, 1, "nmap")

	doc := GenerateSARIFReport(nil, RunOptions{Assessment: assessment})
	if !doc.Runs[0].Invocations[0].ExecutionSuccessful {
		t.Fatalf("a soft-only reason must not fail the invocation")
	}
	notes := doc.Runs[0].Invocations[0].ToolExecutionNotifications
	if len(notes) != 1 || notes[0].Level != "warning" {
		t.Fatalf("soft reason must be a warning notification, got %+v", notes)
	}
}

func TestSARIFHardening_PartialFingerprintStable(t *testing.T) {
	v := &database.Vulnerability{
		ID:       "v-1",
		Title:    "BOLA in transfer",
		Type:     "CWE-639",
		Severity: "high",
		Target:   "https://pay.example.com/api/v1/transfer/9921?token=abc",
	}
	a := GenerateSARIF([]*database.Vulnerability{v}, "1.0.0")

	v2 := *v
	v2.ID = "v-2" // volatile id changes; fingerprint must not
	b := GenerateSARIF([]*database.Vulnerability{&v2}, "1.0.0")

	fp1 := a.Runs[0].Results[0].PartialFingerprints[FingerprintKey]
	fp2 := b.Runs[0].Results[0].PartialFingerprints[FingerprintKey]
	if fp1 == "" || fp2 == "" {
		t.Fatalf("fingerprint must be present")
	}
	if fp1 != fp2 {
		t.Fatalf("fingerprint must be stable across volatile-id changes: %s != %s", fp1, fp2)
	}
}

func TestSARIFHardening_CoverageInRunProperties(t *testing.T) {
	cov := runstate.NewCoverage()
	cov.Record("https://app/api/login", true, runstate.MachineObserved, "")
	cov.Record("https://app/api/admin", false, runstate.MachineObserved, "blocked by WAF")

	doc := GenerateSARIFReport(nil, RunOptions{Coverage: cov})
	if doc.Runs[0].Properties == nil {
		t.Fatalf("expected run properties with coverage")
	}
	if _, ok := doc.Runs[0].Properties["coverage"]; !ok {
		t.Fatalf("expected coverage in run properties")
	}
}

func TestBuildAssessmentAndNotifications(t *testing.T) {
	execs := []*mcp.ToolExecution{
		{ToolName: "nmap", Status: "completed"},
		{ToolName: "nuclei", Status: "failed"},
		{ToolName: "sqlmap", Status: "hard_timeout"},
		{ToolName: "exploit", Status: "blocked"},
	}
	a := BuildAssessment(execs)
	if !a.Incomplete() {
		t.Fatalf("hard_timeout/blocked must make the assessment incomplete")
	}
	notes := SARIFNotifications(a)
	if len(notes) < 3 {
		t.Fatalf("expected notifications for failed/timeout/blocked, got %d", len(notes))
	}
}
