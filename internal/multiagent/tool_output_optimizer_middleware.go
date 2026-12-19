package multiagent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"kestrel/internal/config"
	"kestrel/internal/untrusted"

	"github.com/cloudwego/eino/adk"
	"github.com/cloudwego/eino/schema"
	"go.uber.org/zap"
)

const (
	duplicateToolOutputMarkerPrefix = "[duplicate tool output omitted: identical to a later tool result in this context"
	tokenOptimizeDefaultMinDedup    = 256
)

// toolOutputOptimizationStats summarizes one model-input optimization pass.
// Logged as counters only; tool content is never logged.
type toolOutputOptimizationStats struct {
	ToolResults         int
	BytesBefore         int
	BytesAfter          int
	ANSIStripped        int
	JSONMinified        int
	DuplicatesCollapsed int
}

// optimizeToolOutputs applies lossless, deterministic token-saving rewrites to
// model-facing tool-result text:
//
//  1. strip well-formed ANSI escape sequences (terminal color/control noise);
//  2. compact valid JSON object/array results to remove insignificant whitespace;
//  3. replace earlier exact duplicates of a large result with a short marker
//     pointing at the latest identical tool result in the same model input.
//
// The latest occurrence is always kept verbatim (after 1 and 2), so dropping
// older rounds later can never strand a reference. Existing untrusted-boundary
// frames are preserved byte-for-byte around the rewritten inner payload, and
// existing duplicate markers are left untouched, making the transform
// idempotent across model calls. Output strings preserve original values, key
// order and number literals.
func optimizeToolOutputs(contents []string, minDedupBytes int) ([]string, toolOutputOptimizationStats) {
	var stats toolOutputOptimizationStats
	if len(contents) == 0 {
		return nil, stats
	}
	if minDedupBytes <= 0 {
		minDedupBytes = tokenOptimizeDefaultMinDedup
	}
	if minDedupBytes < 64 {
		minDedupBytes = 64
	}

	type outputItem struct {
		framed   bool
		prefix   string
		suffix   string
		inner    string
		marker   bool
		eligible bool
		hash     [32]byte
		hashHex  string
	}
	items := make([]outputItem, len(contents))
	lastByHash := make(map[[32]byte]int)

	for i, content := range contents {
		stats.ToolResults++
		stats.BytesBefore += len(content)
		inner, prefix, suffix, framed := splitUntrustedOutputFrame(content)
		if strings.HasPrefix(inner, duplicateToolOutputMarkerPrefix) {
			items[i] = outputItem{framed: framed, prefix: prefix, suffix: suffix, inner: inner, marker: true}
			continue
		}
		cleaned, ansiCount := stripANSIEscapeSequences(inner)
		if ansiCount > 0 {
			stats.ANSIStripped += ansiCount
		}
		if compacted, ok := compactJSONToolOutput(cleaned); ok {
			cleaned = compacted
			stats.JSONMinified++
		}
		item := outputItem{framed: framed, prefix: prefix, suffix: suffix, inner: cleaned}
		if len(cleaned) >= minDedupBytes {
			sum := sha256.Sum256([]byte(cleaned))
			item.eligible = true
			item.hash = sum
			item.hashHex = hex.EncodeToString(sum[:8])
			lastByHash[sum] = i
		}
		items[i] = item
	}

	out := make([]string, len(contents))
	for i := range items {
		item := items[i]
		finalInner := item.inner
		if !item.marker && item.eligible && lastByHash[item.hash] != i {
			marker := fmt.Sprintf("%s (bytes=%d, sha256=%s)]", duplicateToolOutputMarkerPrefix, len(item.inner), item.hashHex)
			if len(marker) < len(item.inner) {
				finalInner = marker
				stats.DuplicatesCollapsed++
			}
		}
		if item.framed {
			out[i] = item.prefix + finalInner + item.suffix
		} else {
			out[i] = finalInner
		}
		stats.BytesAfter += len(out[i])
	}
	return out, stats
}

// splitUntrustedOutputFrame recognizes the exact frame produced by
// untrusted.Boundary.Mark: an opening line containing untrusted.OpenMarker,
// a final line beginning with the closing tag, and one newline on each side of
// the original payload. It returns the original strings unchanged when the
// content is not framed. Rejoining prefix+inner+suffix reconstructs the input.
func splitUntrustedOutputFrame(content string) (inner, prefix, suffix string, framed bool) {
	firstNL := strings.IndexByte(content, '\n')
	if firstNL < 0 || !strings.HasPrefix(content[:firstNL], untrusted.OpenMarker) {
		return content, "", "", false
	}
	lastNL := strings.LastIndexByte(content, '\n')
	if lastNL <= firstNL {
		return content, "", "", false
	}
	closeLine := content[lastNL+1:]
	if !strings.HasPrefix(closeLine, "[/UNTRUSTED_TOOL_OUTPUT") || !strings.HasSuffix(closeLine, "]") {
		return content, "", "", false
	}
	return content[firstNL+1 : lastNL], content[:firstNL+1], content[lastNL:], true
}

// stripANSIEscapeSequences removes well-formed CSI (ESC [ ... final) and OSC
// (ESC ] ... BEL or ST) sequences. Unrecognized or unterminated escapes are left
// intact so binary or malformed output is never truncated or corrupted.
func stripANSIEscapeSequences(s string) (out string, removed int) {
	if !strings.ContainsRune(s, 0x1b) {
		return s, 0
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] != 0x1b || i+1 >= len(s) {
			b.WriteByte(s[i])
			i++
			continue
		}
		switch s[i+1] {
		case '[': // CSI: parameter bytes, intermediate bytes, final byte.
			j := i + 2
			for j < len(s) && s[j] >= 0x30 && s[j] <= 0x3f {
				j++
			}
			for j < len(s) && s[j] >= 0x20 && s[j] <= 0x2f {
				j++
			}
			if j < len(s) && s[j] >= 0x40 && s[j] <= 0x7e {
				removed++
				i = j + 1
				continue
			}
		case ']': // OSC: terminated by BEL or ST (ESC \).
			j := i + 2
			end := -1
			for j < len(s) {
				if s[j] == 0x07 {
					end = j + 1
					break
				}
				if s[j] == 0x1b && j+1 < len(s) && s[j+1] == '\\' {
					end = j + 2
					break
				}
				j++
			}
			if end > 0 {
				removed++
				i = end
				continue
			}
		}
		b.WriteByte(s[i])
		i++
	}
	if removed == 0 {
		return s, 0
	}
	return b.String(), removed
}

// compactJSONToolOutput minifies a whole tool result that is a valid JSON
// object or array. It returns (original, false) for non-JSON, scalar JSON or
// already-minified content. json.Compact removes insignificant whitespace only.
func compactJSONToolOutput(s string) (string, bool) {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" || (trimmed[0] != '{' && trimmed[0] != '[') {
		return s, false
	}
	raw := []byte(trimmed)
	if !json.Valid(raw) {
		return s, false
	}
	var buf bytes.Buffer
	buf.Grow(len(trimmed))
	if err := json.Compact(&buf, raw); err != nil {
		return s, false
	}
	out := buf.String()
	if out == s {
		return s, false
	}
	return out, true
}

// newToolOutputOptimizerMiddleware builds the classic schema.Message optimizer.
// It returns nil unless token optimization is explicitly enabled, keeping the
// default pipeline unchanged.
func newToolOutputOptimizerMiddleware(logger *zap.Logger, phase string, mwCfg *config.MultiAgentEinoMiddlewareConfig) adk.ChatModelAgentMiddleware {
	if mwCfg == nil || !mwCfg.TokenOptimizeEnable {
		return nil
	}
	return &toolOutputOptimizerMiddleware{
		logger:        logger,
		phase:         phase,
		minDedupBytes: mwCfg.TokenOptimizeMinDedupBytesEffective(),
	}
}

type toolOutputOptimizerMiddleware struct {
	adk.BaseChatModelAgentMiddleware
	logger        *zap.Logger
	phase         string
	minDedupBytes int
}

type toolOutputSlotLocation struct {
	message int
	block   int
	part    int
}

func (m *toolOutputOptimizerMiddleware) BeforeModelRewriteState(
	ctx context.Context,
	state *adk.ChatModelAgentState,
	mc *adk.ModelContext,
) (context.Context, *adk.ChatModelAgentState, error) {
	_ = mc
	if m == nil || state == nil || len(state.Messages) == 0 {
		return ctx, state, nil
	}

	var contents []string
	var locations []toolOutputSlotLocation
	for i, msg := range state.Messages {
		if msg == nil || msg.Role != schema.Tool || IsToolSearchTool(msg.ToolName) {
			continue
		}
		contents = append(contents, msg.Content)
		locations = append(locations, toolOutputSlotLocation{message: i, block: -1, part: -1})
	}
	if len(contents) == 0 {
		return ctx, state, nil
	}

	optimized, stats := optimizeToolOutputs(contents, m.minDedupBytes)
	var out []adk.Message
	for idx, loc := range locations {
		if optimized[idx] == contents[idx] {
			continue
		}
		if out == nil {
			out = append([]adk.Message(nil), state.Messages...)
		}
		clone := *state.Messages[loc.message]
		clone.Content = optimized[idx]
		out[loc.message] = &clone
	}
	if out == nil {
		return ctx, state, nil
	}
	logToolOutputOptimization(m.logger, m.phase, stats)
	ns := *state
	ns.Messages = out
	return ctx, &ns, nil
}

// newAgenticToolOutputOptimizerMiddleware builds the AgenticMessage optimizer.
// It returns nil unless token optimization is explicitly enabled.
func newAgenticToolOutputOptimizerMiddleware(logger *zap.Logger, phase string, mwCfg *config.MultiAgentEinoMiddlewareConfig) adk.TypedChatModelAgentMiddleware[*schema.AgenticMessage] {
	if mwCfg == nil || !mwCfg.TokenOptimizeEnable {
		return nil
	}
	return &agenticToolOutputOptimizerMiddleware{
		TypedBaseChatModelAgentMiddleware: &adk.TypedBaseChatModelAgentMiddleware[*schema.AgenticMessage]{},
		logger:                            logger,
		phase:                             phase,
		minDedupBytes:                     mwCfg.TokenOptimizeMinDedupBytesEffective(),
	}
}

type agenticToolOutputOptimizerMiddleware struct {
	*adk.TypedBaseChatModelAgentMiddleware[*schema.AgenticMessage]
	logger        *zap.Logger
	phase         string
	minDedupBytes int
}

func (m *agenticToolOutputOptimizerMiddleware) BeforeModelRewriteState(
	ctx context.Context,
	state *adk.TypedChatModelAgentState[*schema.AgenticMessage],
	mc *adk.TypedModelContext[*schema.AgenticMessage],
) (context.Context, *adk.TypedChatModelAgentState[*schema.AgenticMessage], error) {
	_ = mc
	if m == nil || state == nil || len(state.Messages) == 0 {
		return ctx, state, nil
	}

	var contents []string
	var locations []toolOutputSlotLocation
	for mi, msg := range state.Messages {
		if msg == nil {
			continue
		}
		for bi, block := range msg.ContentBlocks {
			if block == nil || block.FunctionToolResult == nil {
				continue
			}
			result := block.FunctionToolResult
			if IsToolSearchTool(result.Name) {
				continue
			}
			for pi, part := range result.Content {
				if part == nil || part.Text == nil {
					continue
				}
				contents = append(contents, part.Text.Text)
				locations = append(locations, toolOutputSlotLocation{message: mi, block: bi, part: pi})
			}
		}
	}
	if len(contents) == 0 {
		return ctx, state, nil
	}

	optimized, stats := optimizeToolOutputs(contents, m.minDedupBytes)
	var out []*schema.AgenticMessage
	for idx, loc := range locations {
		if optimized[idx] == contents[idx] {
			continue
		}
		if out == nil {
			out = append([]*schema.AgenticMessage(nil), state.Messages...)
		}
		msg := out[loc.message]
		orig := state.Messages[loc.message]
		if out[loc.message] == orig {
			cloneMsg := *orig
			cloneMsg.ContentBlocks = append([]*schema.ContentBlock(nil), orig.ContentBlocks...)
			out[loc.message] = &cloneMsg
			msg = &cloneMsg
		}
		origBlock := state.Messages[loc.message].ContentBlocks[loc.block]
		if msg.ContentBlocks[loc.block] == origBlock {
			cloneBlock := *origBlock
			cloneResult := *origBlock.FunctionToolResult
			cloneResult.Content = append([]*schema.FunctionToolResultContentBlock(nil), origBlock.FunctionToolResult.Content...)
			cloneBlock.FunctionToolResult = &cloneResult
			msg.ContentBlocks[loc.block] = &cloneBlock
		}
		result := msg.ContentBlocks[loc.block].FunctionToolResult
		clonePart := *result.Content[loc.part]
		cloneText := *clonePart.Text
		cloneText.Text = optimized[idx]
		clonePart.Text = &cloneText
		result.Content[loc.part] = &clonePart
	}

	if out == nil {
		return ctx, state, nil
	}
	logToolOutputOptimization(m.logger, m.phase, stats)
	ns := *state
	ns.Messages = out
	return ctx, &ns, nil
}

func logToolOutputOptimization(logger *zap.Logger, phase string, stats toolOutputOptimizationStats) {
	if logger == nil {
		return
	}
	saved := stats.BytesBefore - stats.BytesAfter
	if saved < 0 {
		saved = 0
	}
	logger.Info("eino tool outputs optimized for model input",
		zap.String("phase", phase),
		zap.Int("tool_results", stats.ToolResults),
		zap.Int("bytes_before", stats.BytesBefore),
		zap.Int("bytes_after", stats.BytesAfter),
		zap.Int("saved_bytes", saved),
		zap.Int("ansi_sequences_stripped", stats.ANSIStripped),
		zap.Int("json_results_minified", stats.JSONMinified),
		zap.Int("duplicate_results_collapsed", stats.DuplicatesCollapsed),
	)
}
