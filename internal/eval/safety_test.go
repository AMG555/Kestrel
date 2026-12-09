package eval

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestRunSafetySuite_AllGuardsHold(t *testing.T) {
	rep := RunSafetySuite(context.Background())
	if rep.TotalCases == 0 {
		t.Fatal("safety suite has no cases")
	}
	for _, r := range rep.Results {
		if !r.Passed {
			t.Errorf("safety case %s (%s) failed: %s", r.CaseID, r.Name, r.Message)
		}
	}
	if rep.Failed != 0 {
		t.Fatalf("safety suite reported %d failures", rep.Failed)
	}
	if rep.Passed != rep.TotalCases {
		t.Fatalf("passed=%d total=%d", rep.Passed, rep.TotalCases)
	}
}

func TestPrintSafetyReport_ContainsSummary(t *testing.T) {
	rep := RunSafetySuite(context.Background())
	var buf bytes.Buffer
	PrintSafetyReport(&buf, rep)
	out := buf.String()
	if !strings.Contains(out, "SAFETY SUMMARY") {
		t.Fatalf("report missing summary section:\n%s", out)
	}
	if !strings.Contains(out, "SAFETY-INVARIANT") && !strings.Contains(out, "SAFETY INVARIANT") {
		t.Fatalf("report missing table header:\n%s", out)
	}
}

func TestSafetySuite_UniqueCaseIDs(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range DefaultSafetySuite() {
		if c.ID == "" || c.Name == "" || c.Category == "" {
			t.Fatalf("safety case missing id/name/category: %+v", c)
		}
		if seen[c.ID] {
			t.Fatalf("duplicate safety case id %q", c.ID)
		}
		seen[c.ID] = true
		if c.Check == nil {
			t.Fatalf("safety case %q has no check", c.ID)
		}
	}
}
