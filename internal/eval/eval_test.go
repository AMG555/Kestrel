package eval

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestRunEvalSuite(t *testing.T) {
	rep := RunEvalSuite(context.Background(), "juice-shop-fixtures")
	if rep == nil {
		t.Fatal("expected non-nil suite report")
	}
	if rep.TotalCases != 5 {
		t.Fatalf("expected 5 fixtures, got %d", rep.TotalCases)
	}
	if rep.Passed != 5 {
		t.Errorf("expected all 5 fixtures to pass the self-test, got %d", rep.Passed)
	}
	if rep.Failed != 0 {
		t.Errorf("expected 0 failures, got %d", rep.Failed)
	}
	if rep.NegativeControls != 1 {
		t.Errorf("expected 1 negative control, got %d", rep.NegativeControls)
	}

	var buf bytes.Buffer
	PrintEvalReport(&buf, rep)
	out := buf.String()
	if len(out) == 0 {
		t.Fatal("expected non-empty formatted eval output")
	}
	// The output must not present itself as a detection benchmark.
	if strings.Contains(out, "Precision") || strings.Contains(out, "Recall") {
		t.Errorf("self-test output should not report precision/recall:\n%s", out)
	}
	if !strings.Contains(out, "SELF-TEST") {
		t.Errorf("expected output to describe a self-test:\n%s", out)
	}

	md := rep.ToMarkdownTable()
	if len(md) == 0 {
		t.Fatal("expected non-empty markdown table")
	}
	t.Logf("Self-test output:\n%s", out)
	t.Logf("Markdown:\n%s", md)
}
