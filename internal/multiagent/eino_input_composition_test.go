package multiagent

import (
	"testing"

	"github.com/cloudwego/eino/adk"
	"github.com/cloudwego/eino/schema"
)

func compSum(t *testing.T, c InputComposition) int {
	t.Helper()
	sum := c.SystemStaticTokens + c.SystemDynamicTokens + c.ToolsTokens
	for _, n := range c.MessagesTokensByRole {
		sum += n
	}
	return sum
}

func TestInputCompositionPartitionsExactly(t *testing.T) {
	t.Parallel()
	sys := &schema.Message{Role: schema.System, Content: "You are Kestrel, a pentest agent. Follow scope and rules of engagement at all times."}
	user := &schema.Message{Role: schema.User, Content: "Enumerate the target web app."}
	assistant := &schema.Message{Role: schema.Assistant, Content: "Running nmap.", ToolCalls: []schema.ToolCall{{ID: "c1", Function: schema.FunctionCall{Name: "exec", Arguments: `{"command":"nmap -sV 10.0.0.9"}`}}}}
	tool := &schema.Message{Role: schema.Tool, ToolName: "exec", ToolCallID: "c1", Content: "PORT     STATE SERVICE\n80/tcp   open  http\n443/tcp  open  https"}
	tools := []*schema.ToolInfo{{Name: "exec", Desc: "run a command"}, {Name: "read_file", Desc: "read a file"}}

	msgs := []adk.Message{sys, user, assistant, tool}
	got := EstimateInputComposition("gpt-4o", msgs, tools)

	if got.TotalTokens <= 0 || got.TotalBytes <= 0 {
		t.Fatalf("empty composition: %+v", got)
	}
	if s := compSum(t, got); s != got.TotalTokens {
		t.Fatalf("parts sum to %d, want total %d (%+v)", s, got.TotalTokens, got)
	}
	if got.Messages != 4 || got.Tools != 2 {
		t.Fatalf("counts = %d msgs / %d tools", got.Messages, got.Tools)
	}
	for _, role := range []string{"user", "assistant", "tool"} {
		if got.MessagesTokensByRole[role] <= 0 {
			t.Fatalf("role %q missing from breakdown: %+v", role, got.MessagesTokensByRole)
		}
	}
	if got.ToolsTokens <= 0 {
		t.Fatalf("tools tokens must be non-zero: %+v", got)
	}
	if got.ToolResultBytes != len(tool.Content) {
		t.Fatalf("tool_result_bytes = %d, want %d", got.ToolResultBytes, len(tool.Content))
	}
	if got.ToolResultTokens <= 0 || got.ToolResultTokens > got.MessagesTokensByRole["tool"] {
		t.Fatalf("tool_result_tokens = %d, must be in (0, tool role tokens %d]", got.ToolResultTokens, got.MessagesTokensByRole["tool"])
	}
	// A plain system prompt with no injected section is entirely static.
	if got.SystemDynamicTokens != 0 {
		t.Fatalf("static/dynamic split wrong for a plain prompt: %+v", got)
	}
}

func TestInputCompositionSplitsInjectedSystemContext(t *testing.T) {
	t.Parallel()
	base := "You are Kestrel."
	injected := "<!-- fact-index-start -->\n## Project Blackboard Index\nfinding/x | SQLI on /search\n<!-- fact-index-end -->\n"
	sys := &schema.Message{Role: schema.System, Content: base + "\n\n" + injected}
	got := EstimateInputComposition("gpt-4o", []adk.Message{sys}, nil)

	if got.SystemStaticBytes <= 0 || got.SystemDynamicBytes <= 0 {
		t.Fatalf("injected context not separated: %+v", got)
	}
	if got.SystemStaticBytes+got.SystemDynamicBytes == 0 {
		t.Fatal("system bytes vanished")
	}
	// The static part must be smaller than the whole (some context is dynamic).
	if got.SystemDynamicBytes >= got.SystemStaticBytes+got.SystemDynamicBytes {
		t.Fatalf("dynamic section swallowed the whole prompt: %+v", got)
	}
	if s := compSum(t, got); s != got.TotalTokens {
		t.Fatalf("parts sum to %d, want %d", s, got.TotalTokens)
	}
	// A scope block heading is also recognized as a dynamic section.
	sys2 := &schema.Message{Role: schema.System, Content: base + "\n\n## Project Test Scope (project: demo)\nallowed_cidrs: 10.0.0.0/24\n"}
	got2 := EstimateInputComposition("gpt-4o", []adk.Message{sys2}, nil)
	if got2.SystemDynamicBytes <= 0 {
		t.Fatalf("test-scope section not detected: %+v", got2)
	}
}

func TestInputCompositionEmptyAndDeterministic(t *testing.T) {
	t.Parallel()
	if got := EstimateInputComposition("gpt-4o", nil, nil); got.TotalTokens != 0 || got.TotalBytes != 0 {
		t.Fatalf("empty input = %+v", got)
	}
	sys := &schema.Message{Role: schema.System, Content: "sys"}
	user := &schema.Message{Role: schema.User, Content: "hello world"}
	a := EstimateInputComposition("gpt-4o", []adk.Message{sys, user}, nil)
	b := EstimateInputComposition("gpt-4o", []adk.Message{sys, user}, nil)
	if a.TotalTokens != b.TotalTokens || a.SystemStaticTokens != b.SystemStaticTokens {
		t.Fatalf("composition is not deterministic: %+v vs %+v", a, b)
	}
}

func TestAllocateTokensProRataSumsExactly(t *testing.T) {
	t.Parallel()
	// Equal byte buckets must still sum exactly to the total.
	out := allocateTokensProRata(10, map[string]int{"a": 1, "b": 1, "c": 1})
	sum := out["a"] + out["b"] + out["c"]
	if sum != 10 {
		t.Fatalf("sum = %d, want 10 (%v)", sum, out)
	}
	if out["a"] != 4 || out["b"] != 3 || out["c"] != 3 {
		t.Fatalf("largest-remainder allocation = %v, want a=4 b=3 c=3", out)
	}
	// Zero/empty inputs must not panic or invent tokens.
	if got := allocateTokensProRata(0, map[string]int{"a": 5}); len(got) != 0 {
		t.Fatalf("zero total = %v, want empty", got)
	}
	if got := allocateTokensProRata(10, nil); len(got) != 0 {
		t.Fatalf("no buckets = %v, want empty", got)
	}
}
