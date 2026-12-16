package multiagent

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/cloudwego/eino/compose"
)

func TestToolCallBudgetMiddlewareBlocksAssessmentAfterLimit(t *testing.T) {
	mw := newToolCallBudgetMiddleware(2, nil, "test")
	var executed atomic.Int32
	next := func(ctx context.Context, input *compose.ToolInput) (*compose.ToolOutput, error) {
		executed.Add(1)
		return &compose.ToolOutput{Result: "ok:" + input.Name}, nil
	}
	run := mw.Invokable(next)
	ctx := context.Background()

	for _, name := range []string{"http-framework-test", "browser_snapshot"} {
		out, err := run(ctx, &compose.ToolInput{Name: name})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if out.Result != "ok:"+name {
			t.Fatalf("%s: result = %q", name, out.Result)
		}
	}

	out, err := run(ctx, &compose.ToolInput{Name: "shell"})
	if err != nil {
		t.Fatalf("blocked call returned error: %v", err)
	}
	if !strings.Contains(out.Result, "tool-call budget of 2") {
		t.Fatalf("blocked call result = %q, want budget refusal", out.Result)
	}
	if got := executed.Load(); got != 2 {
		t.Fatalf("next executed %d calls, want 2", got)
	}

	// Recording a finding is bookkeeping and stays available after the cap.
	out, err = run(ctx, &compose.ToolInput{Name: "record_vulnerability"})
	if err != nil {
		t.Fatalf("exempt call: %v", err)
	}
	if out.Result != "ok:record_vulnerability" {
		t.Fatalf("record_vulnerability result = %q", out.Result)
	}
	if got := executed.Load(); got != 3 {
		t.Fatalf("next executed %d calls, want 3 after exempt call", got)
	}
}

func TestToolCallBudgetMiddlewareCanBeDisabled(t *testing.T) {
	if isToolCallBudgetExempt("http-framework-test") {
		t.Fatal("assessment tool must not be exempt")
	}
	if !isToolCallBudgetExempt("record_vulnerability") {
		t.Fatal("record_vulnerability must be exempt")
	}
}
