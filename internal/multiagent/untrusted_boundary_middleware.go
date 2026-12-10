package multiagent

import (
	"context"

	"kestrel/internal/untrusted"

	"github.com/cloudwego/eino/adk"
	"github.com/cloudwego/eino/schema"
	"go.uber.org/zap"
)

// untrustedBoundaryEnabled reads the boundary switch from the middleware config,
// defaulting to enabled when no config is present. It is the single decision
// point so an operator flips the behaviour in exactly one place
// (multi_agent.eino_middleware.untrusted_output_boundary).
func untrustedBoundaryEnabled(cfg einoChatModelTailConfig) bool {
	if cfg.middlewareConfig == nil {
		return true
	}
	return cfg.middlewareConfig.UntrustedOutputBoundaryEffective()
}

// newUntrustedBoundaryMiddleware frames tool output with a per-run nonce so the
// model treats it as data, not instructions. It returns nil when disabled.
func newUntrustedBoundaryMiddleware(logger *zap.Logger, phase, seed string, enabled bool) adk.ChatModelAgentMiddleware {
	if !enabled {
		return nil
	}
	return &untrustedBoundaryMiddleware{
		logger:   logger,
		phase:    phase,
		boundary: untrusted.New(seed, true),
	}
}

type untrustedBoundaryMiddleware struct {
	adk.BaseChatModelAgentMiddleware
	logger   *zap.Logger
	phase    string
	boundary *untrusted.Boundary
}

// BeforeModelRewriteState wraps every tool-result message between the boundary
// markers. Framework-parsed tool results (tool_search) are left untouched so
// dynamic tool loading keeps working. The operator's system prompt is never
// modified; each frame is self-describing.
func (m *untrustedBoundaryMiddleware) BeforeModelRewriteState(
	ctx context.Context,
	state *adk.ChatModelAgentState,
	_ *adk.ModelContext,
) (context.Context, *adk.ChatModelAgentState, error) {
	if m == nil || m.boundary == nil || !m.boundary.Enabled() || state == nil || len(state.Messages) == 0 {
		return ctx, state, nil
	}

	var out []adk.Message
	framed := 0
	for i, msg := range state.Messages {
		if msg == nil || msg.Role != schema.Tool || IsToolSearchTool(msg.ToolName) {
			continue
		}
		marked := m.boundary.Mark(msg.Content)
		if marked == msg.Content {
			continue
		}
		if out == nil {
			out = append([]adk.Message(nil), state.Messages...)
		}
		clone := *msg
		clone.Content = marked
		out[i] = &clone
		framed++
	}

	if out == nil {
		return ctx, state, nil
	}
	if m.logger != nil {
		m.logger.Debug("eino untrusted-output boundary applied",
			zap.String("phase", m.phase),
			zap.Int("framed_tool_results", framed))
	}
	ns := *state
	ns.Messages = out
	return ctx, &ns, nil
}

// newAgenticUntrustedBoundaryMiddleware is the AgenticMessage equivalent of
// newUntrustedBoundaryMiddleware. It returns nil when disabled.
func newAgenticUntrustedBoundaryMiddleware(logger *zap.Logger, phase, seed string, enabled bool) adk.TypedChatModelAgentMiddleware[*schema.AgenticMessage] {
	if !enabled {
		return nil
	}
	return &agenticUntrustedBoundaryMiddleware{
		TypedBaseChatModelAgentMiddleware: &adk.TypedBaseChatModelAgentMiddleware[*schema.AgenticMessage]{},
		logger:                            logger,
		phase:                             phase,
		boundary:                          untrusted.New(seed, true),
	}
}

type agenticUntrustedBoundaryMiddleware struct {
	*adk.TypedBaseChatModelAgentMiddleware[*schema.AgenticMessage]
	logger   *zap.Logger
	phase    string
	boundary *untrusted.Boundary
}

func (m *agenticUntrustedBoundaryMiddleware) BeforeModelRewriteState(
	ctx context.Context,
	state *adk.TypedChatModelAgentState[*schema.AgenticMessage],
	_ *adk.TypedModelContext[*schema.AgenticMessage],
) (context.Context, *adk.TypedChatModelAgentState[*schema.AgenticMessage], error) {
	if m == nil || m.boundary == nil || !m.boundary.Enabled() || state == nil || len(state.Messages) == 0 {
		return ctx, state, nil
	}

	var out []*schema.AgenticMessage
	framed := 0
	for i, msg := range state.Messages {
		replaced, n := frameAgenticToolResults(msg, m.boundary)
		if n == 0 {
			continue
		}
		if out == nil {
			out = append([]*schema.AgenticMessage(nil), state.Messages...)
		}
		out[i] = replaced
		framed += n
	}

	if out == nil {
		return ctx, state, nil
	}
	if m.logger != nil {
		m.logger.Debug("eino agentic untrusted-output boundary applied",
			zap.String("phase", m.phase),
			zap.Int("framed_tool_results", framed))
	}
	ns := *state
	ns.Messages = out
	return ctx, &ns, nil
}

// frameAgenticToolResults returns a copy of msg with each untrusted
// function-tool-result text block framed, and the number of blocks framed. The
// original message is never mutated; nil is returned when there is nothing to
// frame.
func frameAgenticToolResults(msg *schema.AgenticMessage, b *untrusted.Boundary) (*schema.AgenticMessage, int) {
	if msg == nil || len(msg.ContentBlocks) == 0 {
		return nil, 0
	}
	var blocks []*schema.ContentBlock
	framed := 0
	for i, block := range msg.ContentBlocks {
		if block == nil || block.FunctionToolResult == nil {
			continue
		}
		result := block.FunctionToolResult
		if IsToolSearchTool(result.Name) {
			continue
		}
		var content []*schema.FunctionToolResultContentBlock
		blockFramed := false
		for j, part := range result.Content {
			if part == nil || part.Text == nil {
				continue
			}
			marked := b.Mark(part.Text.Text)
			if marked == part.Text.Text {
				continue
			}
			if content == nil {
				content = append([]*schema.FunctionToolResultContentBlock(nil), result.Content...)
			}
			clonePart := *part
			cloneText := *part.Text
			cloneText.Text = marked
			clonePart.Text = &cloneText
			content[j] = &clonePart
			blockFramed = true
			framed++
		}
		if !blockFramed {
			continue
		}
		if blocks == nil {
			blocks = append([]*schema.ContentBlock(nil), msg.ContentBlocks...)
		}
		cloneBlock := *block
		cloneResult := *result
		cloneResult.Content = content
		cloneBlock.FunctionToolResult = &cloneResult
		blocks[i] = &cloneBlock
	}
	if blocks == nil {
		return nil, 0
	}
	clone := *msg
	clone.ContentBlocks = blocks
	return &clone, framed
}
