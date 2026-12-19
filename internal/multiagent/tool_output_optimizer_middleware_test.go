package multiagent

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"kestrel/internal/config"
	"kestrel/internal/untrusted"

	"github.com/cloudwego/eino/adk"
	"github.com/cloudwego/eino/schema"
)

func TestToolOutputOptimizerDisabledByDefault(t *testing.T) {
	t.Parallel()
	var zero config.MultiAgentEinoMiddlewareConfig
	if zero.TokenOptimizeEnable {
		t.Fatal("token optimization must default off")
	}
	if newToolOutputOptimizerMiddleware(nil, "test", nil) != nil {
		t.Fatal("nil config must not build classic optimizer")
	}
	if newAgenticToolOutputOptimizerMiddleware(nil, "test", nil) != nil {
		t.Fatal("nil config must not build agentic optimizer")
	}
	if newToolOutputOptimizerMiddleware(nil, "test", &zero) != nil {
		t.Fatal("zero config must not build classic optimizer")
	}
	if newAgenticToolOutputOptimizerMiddleware(nil, "test", &zero) != nil {
		t.Fatal("zero config must not build agentic optimizer")
	}
	on := &config.MultiAgentEinoMiddlewareConfig{TokenOptimizeEnable: true}
	if newToolOutputOptimizerMiddleware(nil, "test", on) == nil {
		t.Fatal("enabled config must build classic optimizer")
	}
	if newAgenticToolOutputOptimizerMiddleware(nil, "test", on) == nil {
		t.Fatal("enabled config must build agentic optimizer")
	}
}

func TestOptimizeToolOutputsStripsANSIAndCompactsJSON(t *testing.T) {
	t.Parallel()

	coloredJSON := "\x1b[32m{\n  \"b\": 2,\n  \"a\": \"x  y\\n\",\n  \"arr\": [1, 2, 3]\n}\x1b[0m"
	out, stats := optimizeToolOutputs([]string{coloredJSON}, 1024)
	want := "{\"b\":2,\"a\":\"x  y\\n\",\"arr\":[1,2,3]}"
	if out[0] != want {
		t.Fatalf("optimized JSON = %q, want %q", out[0], want)
	}
	if coloredJSON == out[0] {
		t.Fatal("original slice element must be returned separately")
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(out[0]), &decoded); err != nil {
		t.Fatalf("compacted output is not valid JSON: %v", err)
	}
	if decoded["a"] != "x  y\n" {
		t.Fatalf("string whitespace changed: %#v", decoded["a"])
	}
	if stats.ANSIStripped != 2 || stats.JSONMinified != 1 {
		t.Fatalf("stats = %+v, want 2 ANSI sequences and 1 minified JSON result", stats)
	}
	if stats.BytesAfter >= stats.BytesBefore {
		t.Fatalf("expected byte savings, before=%d after=%d", stats.BytesBefore, stats.BytesAfter)
	}

	samples := []struct {
		name     string
		in       string
		want     string
		ansi     int
		minified int
	}{
		{name: "osc bel and st", in: "\x1b]0;title\x07ok \x1b]2;t\x1b\\done", want: "ok done", ansi: 2},
		{name: "non-json ansi", in: "\x1b[1mhello\x1b[0m", want: "hello", ansi: 2},
		{name: "unterminated csi", in: "before \x1b[31", want: "before \x1b[31"},
		{name: "unterminated osc", in: "before \x1b]0;title", want: "before \x1b]0;title"},
		{name: "scalar json untouched", in: "  \"hello\"  ", want: "  \"hello\"  "},
		{name: "invalid json untouched", in: "{\n  bad json\n}", want: "{\n  bad json\n}"},
	}
	for _, tc := range samples {
		got, st := optimizeToolOutputs([]string{tc.in}, 1024)
		if got[0] != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got[0], tc.want)
		}
		if st.ANSIStripped != tc.ansi || st.JSONMinified != tc.minified {
			t.Errorf("%s: stats = %+v, want ansi=%d minified=%d", tc.name, st, tc.ansi, tc.minified)
		}
	}
}

func TestOptimizeToolOutputsCollapsesDuplicatesToLatest(t *testing.T) {
	t.Parallel()
	longA := `{"value":"` + strings.Repeat("a", 200) + `"}`
	prettyA := "{\n  \"value\": \"" + strings.Repeat("a", 200) + "\"\n}"
	longC := `{"value":"` + strings.Repeat("c", 200) + `"}`
	inputs := []string{longA, longC, prettyA, longA, "ok", "ok"}

	out, stats := optimizeToolOutputs(inputs, 64)
	if out[3] != longA {
		t.Fatalf("latest duplicate should retain full content, got %q", out[3])
	}
	if out[1] != longC {
		t.Fatalf("unique content should be unchanged, got %q", out[1])
	}
	if out[4] != "ok" || out[5] != "ok" {
		t.Fatalf("short duplicates below threshold must stay unchanged: %q %q", out[4], out[5])
	}
	for _, idx := range []int{0, 2} {
		if !strings.HasPrefix(out[idx], duplicateToolOutputMarkerPrefix) {
			t.Fatalf("output[%d] is not a duplicate marker: %q", idx, out[idx])
		}
		if !strings.Contains(out[idx], "(bytes="+strconv.Itoa(len(longA))+", sha256=") {
			t.Fatalf("marker should record retained size and hash: %q", out[idx])
		}
	}
	if out[0] != out[2] {
		t.Fatalf("markers for the same content should be identical: %q != %q", out[0], out[2])
	}
	if stats.DuplicatesCollapsed != 2 || stats.JSONMinified != 1 {
		t.Fatalf("stats = %+v, want 2 collapsed and 1 compacted", stats)
	}
	if stats.BytesAfter >= stats.BytesBefore {
		t.Fatalf("expected byte savings, before=%d after=%d", stats.BytesBefore, stats.BytesAfter)
	}

	again, againStats := optimizeToolOutputs(out, 64)
	for i := range out {
		if again[i] != out[i] {
			t.Fatalf("second pass changed output[%d]: %q -> %q", i, out[i], again[i])
		}
	}
	if againStats.DuplicatesCollapsed != 0 || againStats.JSONMinified != 0 || againStats.ANSIStripped != 0 {
		t.Fatalf("second pass should be idempotent, stats = %+v", againStats)
	}

	// A result at the threshold that is shorter than the marker itself must
	// never be replaced by something larger.
	short := strings.Repeat("x", 64)
	shortOut, shortStats := optimizeToolOutputs([]string{short, short}, 64)
	if shortOut[0] != short || shortOut[1] != short {
		t.Fatalf("marker that is not shorter should not replace content: %q %q", shortOut[0], shortOut[1])
	}
	if shortStats.DuplicatesCollapsed != 0 {
		t.Fatalf("short duplicate should not be collapsed: %+v", shortStats)
	}
}

func TestOptimizeToolOutputsPreservesUntrustedFrame(t *testing.T) {
	t.Parallel()
	b := untrusted.New("conv-optimizer", true)
	pretty := "{\n  \"token\": \"" + strings.Repeat("z", 120) + "\"\n}"
	framed := b.Mark(pretty)

	out, stats := optimizeToolOutputs([]string{framed, framed, b.Mark("\x1b[31mplain text\x1b[0m")}, 64)
	firstInner, firstPrefix, firstSuffix, framedOK := splitUntrustedOutputFrame(out[0])
	if !framedOK || !strings.HasPrefix(firstInner, duplicateToolOutputMarkerPrefix) {
		t.Fatalf("earlier framed duplicate should hold a framed marker: %q", out[0])
	}
	if firstPrefix+firstSuffix != framedPrefixSuffix(framed) {
		t.Fatalf("marker replacement lost the original boundary frame: %q", out[0])
	}
	lastInner, _, _, lastFramed := splitUntrustedOutputFrame(out[1])
	if !lastFramed || strings.Contains(lastInner, "\n  ") {
		t.Fatalf("latest framed duplicate should keep compact JSON in its frame: %q", out[1])
	}
	if b.Mark(out[0]) != out[0] || b.Mark(out[1]) != out[1] {
		t.Fatal("preserved frames must remain idempotent under the boundary")
	}
	plainInner, _, _, plainFramed := splitUntrustedOutputFrame(out[2])
	if !plainFramed || plainInner != "plain text" {
		t.Fatalf("ANSI inside frame not stripped: %q", out[2])
	}
	if stats.DuplicatesCollapsed != 1 || stats.JSONMinified != 2 || stats.ANSIStripped != 2 {
		t.Fatalf("stats = %+v", stats)
	}

	// Mixed framed/unframed duplicates followed by a boundary pass must also be
	// stable across calls.
	mixed := []string{b.Mark(pretty), "{\"token\":\"" + strings.Repeat("z", 120) + "\"}"}
	first, _ := optimizeToolOutputs(mixed, 64)
	inner0, _, _, _ := splitUntrustedOutputFrame(first[0])
	if !strings.HasPrefix(inner0, duplicateToolOutputMarkerPrefix) {
		t.Fatalf("framed earlier duplicate not replaced: %q", first[0])
	}
	if first[1] != "{\"token\":\""+strings.Repeat("z", 120)+"\"}" {
		t.Fatalf("latest unframed duplicate should be kept: %q", first[1])
	}
	for i := range first {
		first[i] = b.Mark(first[i])
	}
	second, secondStats := optimizeToolOutputs(first, 64)
	for i := range first {
		if second[i] != first[i] {
			t.Fatalf("mixed framed second pass changed output[%d]: %q -> %q", i, first[i], second[i])
		}
	}
	if secondStats.DuplicatesCollapsed != 0 {
		t.Fatalf("second mixed pass collapsed again: %+v", secondStats)
	}
}

func framedPrefixSuffix(framed string) string {
	_, prefix, suffix, ok := splitUntrustedOutputFrame(framed)
	if !ok {
		return ""
	}
	return prefix + suffix
}

func TestToolOutputOptimizerClassicMiddleware(t *testing.T) {
	t.Parallel()
	payload := `{"key":"` + strings.Repeat("v", 260) + `"}`
	pretty := "{\n  \"key\": \"" + strings.Repeat("v", 260) + "\"\n}"
	sys := &schema.Message{Role: schema.System, Content: "system"}
	tool1 := &schema.Message{Role: schema.Tool, ToolName: "exec", ToolCallID: "c1", Content: "\x1b[31m" + pretty + "\x1b[0m"}
	tool2 := &schema.Message{Role: schema.Tool, ToolName: "exec", ToolCallID: "c2", Content: pretty}
	search := &schema.Message{Role: schema.Tool, ToolName: toolSearchToolName, Content: "{\n  \"selectedTools\": []\n}"}
	user := &schema.Message{Role: schema.User, Content: pretty}
	state := &adk.ChatModelAgentState{Messages: []adk.Message{sys, tool1, tool2, search, user}}

	mw := newToolOutputOptimizerMiddleware(nil, "test", &config.MultiAgentEinoMiddlewareConfig{
		TokenOptimizeEnable:        true,
		TokenOptimizeMinDedupBytes: 64,
	})
	out, err := func() (*adk.ChatModelAgentState, error) {
		_, next, err := mw.BeforeModelRewriteState(context.Background(), state, nil)
		return next, err
	}()
	if err != nil {
		t.Fatalf("BeforeModelRewriteState: %v", err)
	}
	if out == state {
		t.Fatal("expected rewritten state")
	}
	if !strings.HasPrefix(out.Messages[1].Content, duplicateToolOutputMarkerPrefix) {
		t.Fatalf("earlier duplicate not collapsed: %q", out.Messages[1].Content)
	}
	if out.Messages[2].Content != payload {
		t.Fatalf("latest duplicate not compacted: %q", out.Messages[2].Content)
	}
	if out.Messages[3].Content != search.Content {
		t.Fatal("tool_search result must not be optimized")
	}
	if out.Messages[4] != user || out.Messages[0] != sys {
		t.Fatal("non-tool messages must not be changed")
	}
	if tool1.Content == out.Messages[1].Content || tool2.Content == out.Messages[2].Content {
		t.Fatal("original messages must not be mutated")
	}
	_, again, err := mw.BeforeModelRewriteState(context.Background(), out, nil)
	if err != nil {
		t.Fatalf("second BeforeModelRewriteState: %v", err)
	}
	if again != out {
		t.Fatal("idempotent pass should reuse the state")
	}
}

func TestAgenticToolOutputOptimizerMiddleware(t *testing.T) {
	t.Parallel()
	payload := `{"key":"` + strings.Repeat("v", 260) + `"}`
	pretty := "{\n  \"key\": \"" + strings.Repeat("v", 260) + "\"\n}"
	result1 := agenticToolResult("c1", "exec", "\x1b[32m"+pretty+"\x1b[0m")
	result2 := agenticToolResult("c2", "exec", pretty)
	search := agenticToolResult("c3", toolSearchToolName, "{\n  \"selectedTools\": []\n}")
	assistant := &schema.AgenticMessage{
		Role:          schema.AgenticRoleTypeAssistant,
		ContentBlocks: []*schema.ContentBlock{schema.NewContentBlock(&schema.AssistantGenText{Text: pretty})},
	}
	state := &adk.TypedChatModelAgentState[*schema.AgenticMessage]{
		Messages: []*schema.AgenticMessage{schema.SystemAgenticMessage("sys"), result1, result2, search, assistant},
	}
	mw := newAgenticToolOutputOptimizerMiddleware(nil, "test", &config.MultiAgentEinoMiddlewareConfig{
		TokenOptimizeEnable:        true,
		TokenOptimizeMinDedupBytes: 64,
	})
	_, out, err := mw.BeforeModelRewriteState(context.Background(), state, nil)
	if err != nil {
		t.Fatalf("BeforeModelRewriteState: %v", err)
	}
	if out == state {
		t.Fatal("expected rewritten agentic state")
	}
	first := out.Messages[1].ContentBlocks[0].FunctionToolResult.Content[0].Text.Text
	second := out.Messages[2].ContentBlocks[0].FunctionToolResult.Content[0].Text.Text
	if !strings.HasPrefix(first, duplicateToolOutputMarkerPrefix) {
		t.Fatalf("earlier agentic duplicate not collapsed: %q", first)
	}
	if second != payload {
		t.Fatalf("latest agentic duplicate not compacted: %q", second)
	}
	if got := out.Messages[3].ContentBlocks[0].FunctionToolResult.Content[0].Text.Text; got != search.ContentBlocks[0].FunctionToolResult.Content[0].Text.Text {
		t.Fatal("agentic tool_search result must not be optimized")
	}
	if out.Messages[4] != assistant {
		t.Fatal("assistant message must not be optimized")
	}
	if result1.ContentBlocks[0].FunctionToolResult.Content[0].Text.Text == first {
		t.Fatal("original agentic message must not be mutated")
	}
	_, again, err := mw.BeforeModelRewriteState(context.Background(), out, nil)
	if err != nil {
		t.Fatalf("second BeforeModelRewriteState: %v", err)
	}
	if again != out {
		t.Fatal("idempotent agentic pass should reuse the state")
	}
}

func TestAgenticToolOutputOptimizerOptimizesMultipleTextParts(t *testing.T) {
	t.Parallel()
	msg := &schema.AgenticMessage{
		Role: schema.AgenticRoleTypeUser,
		ContentBlocks: []*schema.ContentBlock{schema.NewContentBlock(&schema.FunctionToolResult{
			CallID: "c1",
			Name:   "exec",
			Content: []*schema.FunctionToolResultContentBlock{
				{Type: schema.FunctionToolResultContentBlockTypeText, Text: &schema.UserInputText{Text: "{\n  \"a\": 1\n}"}},
				{Type: schema.FunctionToolResultContentBlockTypeText, Text: &schema.UserInputText{Text: "\x1b[31mred\x1b[0m"}},
			},
		})},
	}
	mw := newAgenticToolOutputOptimizerMiddleware(nil, "test", &config.MultiAgentEinoMiddlewareConfig{TokenOptimizeEnable: true})
	state := &adk.TypedChatModelAgentState[*schema.AgenticMessage]{Messages: []*schema.AgenticMessage{msg}}
	_, out, err := mw.BeforeModelRewriteState(context.Background(), state, nil)
	if err != nil {
		t.Fatalf("BeforeModelRewriteState: %v", err)
	}
	parts := out.Messages[0].ContentBlocks[0].FunctionToolResult.Content
	if parts[0].Text.Text != `{"a":1}` || parts[1].Text.Text != "red" {
		t.Fatalf("multi-part result not optimized: %q %q", parts[0].Text.Text, parts[1].Text.Text)
	}
	if msg.ContentBlocks[0].FunctionToolResult.Content[0].Text.Text != "{\n  \"a\": 1\n}" {
		t.Fatal("multi-part original was mutated")
	}
}

func TestToolOutputOptimizerWiredIntoBothTailPipelines(t *testing.T) {
	t.Parallel()
	offCfg := &config.MultiAgentEinoMiddlewareConfig{}
	onCfg := &config.MultiAgentEinoMiddlewareConfig{TokenOptimizeEnable: true}

	classicOff := appendEinoChatModelTailMiddlewares(nil, einoChatModelTailConfig{phase: "test", middlewareConfig: offCfg})
	classicOn := appendEinoChatModelTailMiddlewares(nil, einoChatModelTailConfig{phase: "test", middlewareConfig: onCfg})
	if len(classicOn) != len(classicOff)+1 {
		t.Fatalf("classic handlers with optimizer = %d, want %d", len(classicOn), len(classicOff)+1)
	}
	agenticOff := appendEinoAgenticChatModelTailMiddlewares(nil, einoChatModelTailConfig{phase: "test", middlewareConfig: offCfg})
	agenticOn := appendEinoAgenticChatModelTailMiddlewares(nil, einoChatModelTailConfig{phase: "test", middlewareConfig: onCfg})
	if len(agenticOn) != len(agenticOff)+1 {
		t.Fatalf("agentic handlers with optimizer = %d, want %d", len(agenticOn), len(agenticOff)+1)
	}
}
