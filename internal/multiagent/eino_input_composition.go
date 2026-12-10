package multiagent

import (
	"sort"
	"strings"

	"kestrel/internal/agent"

	"github.com/bytedance/sonic"
	"github.com/cloudwego/eino/adk"
	"github.com/cloudwego/eino/schema"
)

// dynamicSystemSectionMarkers are headings/markers under which Kestrel appends
// runtime-injected context (project blackboard index, test scope) to the
// operator's base system prompt. A system message is split into a "static"
// prefix (the operator's prompt) and a "dynamic" suffix (the injected context)
// at the earliest marker, so the composition report separates what an operator
// wrote from what the platform injected.
var dynamicSystemSectionMarkers = []string{
	"<!-- fact-index-start -->",
	"## Project Blackboard Index",
	"## Project Test Scope",
}

// InputComposition is the byte- and token-weighted breakdown of one model input
// (system prompt, message history and tool definitions). Token counts are
// attributed pro-rata by byte share of the same text the tokenizer sees, so the
// parts always sum exactly to TotalTokens. It is advisory telemetry: it
// explains where context budget is going, it never changes what is sent.
type InputComposition struct {
	Model       string `json:"model,omitempty"`
	Messages    int    `json:"messages"`
	Tools       int    `json:"tools"`
	TotalBytes  int    `json:"total_bytes"`
	TotalTokens int    `json:"total_tokens"`

	SystemStaticBytes   int `json:"system_static_bytes"`
	SystemStaticTokens  int `json:"system_static_tokens"`
	SystemDynamicBytes  int `json:"system_dynamic_bytes"`
	SystemDynamicTokens int `json:"system_dynamic_tokens"`

	ToolsBytes  int `json:"tools_bytes"`
	ToolsTokens int `json:"tools_tokens"`
	// ToolResultBytes/Tokens are the portion of the tool-role messages that is
	// tool output (a subset of MessagesByRole["tool"], reported separately
	// because it is the part that grows fastest in a pentest run).
	ToolResultBytes  int `json:"tool_result_bytes"`
	ToolResultTokens int `json:"tool_result_tokens"`

	MessagesBytesByRole  map[string]int `json:"messages_bytes_by_role,omitempty"`
	MessagesTokensByRole map[string]int `json:"messages_tokens_by_role,omitempty"`
}

// compositionPart is one byte-attributed slice of the model input, tagged with
// the bucket it belongs to.
type compositionPart struct {
	bucket string
	text   string
}

// EstimateInputComposition splits a model input into buckets (system static,
// system dynamic, each non-system role, and tool definitions) and attributes
// the estimated token count pro-rata by byte share. The tokenizer is invoked
// exactly once, on the same concatenation the existing total estimate uses, so
// the breakdown cannot drift from the total.
func EstimateInputComposition(modelName string, messages []adk.Message, tools []*schema.ToolInfo) InputComposition {
	comp := InputComposition{
		Model:                strings.TrimSpace(modelName),
		Messages:             len(messages),
		Tools:                len(tools),
		MessagesBytesByRole:  map[string]int{},
		MessagesTokensByRole: map[string]int{},
	}
	var parts []compositionPart

	for _, msg := range messages {
		if msg == nil {
			continue
		}
		role := strings.TrimSpace(string(msg.Role))
		if role == "" {
			role = "unknown"
		}
		parts = appendSystemOrMessage(parts, role, msg)
		if msg.Role == schema.Tool {
			comp.ToolResultBytes += len(msg.Content)
		}
	}

	for _, tl := range tools {
		if tl == nil {
			continue
		}
		cp := *tl
		cp.Extra = nil
		text, err := sonic.MarshalString(cp)
		if err != nil {
			continue
		}
		text += "\n"
		comp.ToolsBytes += len(text)
		parts = append(parts, compositionPart{bucket: "tools", text: text})
	}

	// Concatenate exactly as the total estimate does, then tokenize once.
	var sb strings.Builder
	bucketBytes := map[string]int{}
	for _, p := range parts {
		sb.WriteString(p.text)
		bucketBytes[p.bucket] += len(p.text)
	}
	totalBytes := sb.Len()
	comp.TotalBytes = totalBytes

	totalTokens := 0
	if text := sb.String(); text != "" {
		tc := agent.NewTikTokenCounter()
		if n, err := tc.Count(comp.Model, text); err == nil {
			totalTokens = n
		} else {
			totalTokens = (len(text) + 3) / 4
		}
	}
	comp.TotalTokens = totalTokens

	// Attribute tokens pro-rata by byte share, with largest-remainder rounding
	// so the buckets sum exactly to the total.
	tokens := allocateTokensProRata(totalTokens, bucketBytes)
	for bucket, n := range tokens {
		switch {
		case bucket == "system_static":
			comp.SystemStaticBytes, comp.SystemStaticTokens = bucketBytes[bucket], n
		case bucket == "system_dynamic":
			comp.SystemDynamicBytes, comp.SystemDynamicTokens = bucketBytes[bucket], n
		case bucket == "tools":
			comp.ToolsBytes, comp.ToolsTokens = bucketBytes[bucket], n
		default:
			comp.MessagesBytesByRole[bucket] = bucketBytes[bucket]
			comp.MessagesTokensByRole[bucket] = n
		}
	}
	comp.SystemStaticBytes = bucketBytes["system_static"]
	comp.SystemDynamicBytes = bucketBytes["system_dynamic"]

	// Tool-result tokens are a subset of the tool-role bucket (or the whole
	// system bucket for the rare system-role result); attribute them by the same
	// byte share so they never exceed the bucket they belong to.
	if totalBytes > 0 && comp.ToolResultBytes > 0 {
		comp.ToolResultTokens = totalTokens * comp.ToolResultBytes / totalBytes
	}
	if len(comp.MessagesBytesByRole) == 0 {
		comp.MessagesBytesByRole = nil
	}
	if len(comp.MessagesTokensByRole) == 0 {
		comp.MessagesTokensByRole = nil
	}
	return comp
}

// appendSystemOrMessage appends the byte-attributed part(s) for one message. A
// system message is split into static/dynamic at the earliest injected-section
// marker; every other role is a single bucket named after the role.
func appendSystemOrMessage(parts []compositionPart, role string, msg adk.Message) []compositionPart {
	prefix := role + "\n"
	content := msg.Content
	suffix := messageTailBytes(msg)

	if msg.Role == schema.System {
		static, dynamic := splitStaticDynamicSystem(content)
		parts = append(parts, compositionPart{bucket: "system_static", text: prefix + static + suffix})
		if dynamic != "" {
			parts = append(parts, compositionPart{bucket: "system_dynamic", text: dynamic})
		}
		return parts
	}
	return append(parts, compositionPart{bucket: role, text: prefix + content + suffix})
}

// messageTailBytes renders the reasoning content and tool calls a message
// carries, exactly as the total estimate accounts for them, including the
// trailing newline separators.
func messageTailBytes(msg adk.Message) string {
	var sb strings.Builder
	if msg.ReasoningContent != "" {
		sb.WriteString(msg.ReasoningContent)
		sb.WriteByte('\n')
	}
	if len(msg.ToolCalls) > 0 {
		if b, err := sonic.Marshal(msg.ToolCalls); err == nil {
			sb.Write(b)
			sb.WriteByte('\n')
		}
	}
	sb.WriteByte('\n') // the content separator the total estimate always writes
	return sb.String()
}

// splitStaticDynamicSystem returns the operator-authored prefix and the
// platform-injected suffix of a system prompt.
func splitStaticDynamicSystem(content string) (static, dynamic string) {
	cut := -1
	for _, marker := range dynamicSystemSectionMarkers {
		idx := strings.Index(content, marker)
		if idx >= 0 && (cut < 0 || idx < cut) {
			cut = idx
		}
	}
	if cut < 0 {
		return content, ""
	}
	return content[:cut], content[cut:]
}

// allocateTokensProRata distributes total across buckets in proportion to their
// byte size, using largest-remainder rounding so the results sum to total.
func allocateTokensProRata(total int, bucketBytes map[string]int) map[string]int {
	out := map[string]int{}
	if total <= 0 || len(bucketBytes) == 0 {
		return out
	}
	sumBytes := 0
	for _, b := range bucketBytes {
		sumBytes += b
	}
	if sumBytes <= 0 {
		return out
	}

	type remainder struct {
		bucket string
		frac   int // scaled fractional part for stable ordering
	}
	assigned := 0
	var rems []remainder
	for bucket, b := range bucketBytes {
		// floor share, then remember the remainder for the leftover tokens.
		exact := total * b
		share := exact / sumBytes
		out[bucket] = share
		assigned += share
		rems = append(rems, remainder{bucket: bucket, frac: exact % sumBytes})
	}
	// Hand out the leftover tokens to the largest remainders (ties broken by
	// bucket name for determinism).
	sort.Slice(rems, func(i, j int) bool {
		if rems[i].frac != rems[j].frac {
			return rems[i].frac > rems[j].frac
		}
		return rems[i].bucket < rems[j].bucket
	})
	for i := 0; assigned < total && i < len(rems); i++ {
		out[rems[i].bucket]++
		assigned++
	}
	return out
}
