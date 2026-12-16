package mcp

import (
	"context"
	"strings"
	"testing"

	"kestrel/internal/loopguard"
)

// A run that asks the same read-only question until the round cap is the most
// expensive way to learn nothing. The guard must answer the fourth identical
// call locally and leave the tool's own Run unexecuted.
func TestExecutionServiceAnswersRepeatedReadLocally(t *testing.T) {
	loopguard.SetGlobal(loopguard.New(3))
	t.Cleanup(func() { loopguard.SetGlobal(nil) })

	service := NewExecutionService(nil, nil)
	var executions int
	run := func(context.Context) (*ToolResult, error) {
		executions++
		return &ToolResult{Content: []Content{{Type: "text", Text: "same body"}}}, nil
	}
	args := map[string]interface{}{"url": "https://app.example.test/search?q=x"}

	for i := 0; i < 3; i++ {
		handle, err := service.Submit(context.Background(), ExecutionRequest{
			ToolName: "http_request", Arguments: args, ConversationID: "conv", Run: run,
		})
		if err != nil {
			t.Fatalf("submit %d: %v", i, err)
		}
		if _, err := service.Wait(context.Background(), handle.ID, 0); err != nil {
			t.Fatalf("wait %d: %v", i, err)
		}
	}
	if executions != 3 {
		t.Fatalf("executions = %d, want 3 before the guard fires", executions)
	}

	handle, err := service.Submit(context.Background(), ExecutionRequest{
		ToolName: "http_request", Arguments: args, ConversationID: "conv", Run: run,
	})
	if err != nil {
		t.Fatalf("submit repeated: %v", err)
	}
	snap, err := service.Wait(context.Background(), handle.ID, 0)
	if err != nil {
		t.Fatalf("wait repeated: %v", err)
	}
	if executions != 3 {
		t.Fatalf("the fourth identical call still executed (executions %d)", executions)
	}
	if snap.Execution.Status != ToolExecutionStatusCompleted {
		t.Errorf("status = %q, want completed: the refusal is an answer, not a failure", snap.Execution.Status)
	}
	if snap.Execution.Result == nil || len(snap.Execution.Result.Content) == 0 {
		t.Fatal("no result text")
	}
	if text := snap.Execution.Result.Content[0].Text; !strings.Contains(text, "not executed") {
		t.Errorf("refusal text = %q, want an explanation the agent can act on", text)
	}
}

// A write that returns the same confirmation twice is not a loop: the side
// effect matters even when the body matches.
func TestExecutionServiceDoesNotGuardWrites(t *testing.T) {
	loopguard.SetGlobal(loopguard.New(2))
	t.Cleanup(func() { loopguard.SetGlobal(nil) })

	service := NewExecutionService(nil, nil)
	var executions int
	args := map[string]interface{}{"method": "POST", "url": "https://app.example.test/api/basket"}
	for i := 0; i < 4; i++ {
		handle, err := service.Submit(context.Background(), ExecutionRequest{
			ToolName: "http_request", Arguments: args, ConversationID: "conv",
			Run: func(context.Context) (*ToolResult, error) {
				executions++
				return &ToolResult{Content: []Content{{Type: "text", Text: "created"}}}, nil
			},
		})
		if err != nil {
			t.Fatalf("submit %d: %v", i, err)
		}
		if _, err := service.Wait(context.Background(), handle.ID, 0); err != nil {
			t.Fatalf("wait %d: %v", i, err)
		}
	}
	if executions != 4 {
		t.Fatalf("executions = %d, want 4 (writes are never blocked)", executions)
	}
}
