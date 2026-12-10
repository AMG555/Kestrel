package multiagent

import (
	"context"
	"strings"

	"kestrel/internal/authctx"
	"kestrel/internal/pathguard"

	"github.com/cloudwego/eino/compose"
	"github.com/cloudwego/eino/schema"
)

func isLocalPrivilegeTool(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "execute", "ls", "read_file", "write_file", "edit_file", "glob", "grep":
		return true
	default:
		return false
	}
}

func localToolPermissionDenied(ctx context.Context, name string) bool {
	if !isLocalPrivilegeTool(name) {
		return false
	}
	principal, ok := authctx.PrincipalFromContext(ctx)
	return !ok || !principal.HasPermission("agent:local-execute")
}

// localToolPathDenied reports a model-facing refusal when a local tool call's
// arguments name a denied credential path or its command reaches one. It is
// the classic-path counterpart of the agentic path's guard.
func localToolPathDenied(name, rawArgs string) (string, bool) {
	pol := pathguard.Global()
	if !pol.Enabled() {
		return "", false
	}
	lower := strings.ToLower(strings.TrimSpace(name))
	args := parseToolArgumentsObject(rawArgs)
	if refusal, blocked := pathguardDenyMessage(args); blocked {
		return refusal, true
	}
	if lower == "execute" {
		if cmd, ok := args["command"].(string); ok {
			if refusal, blocked := pathguardCommandDenyMessage(cmd); blocked {
				return refusal, true
			}
		}
	}
	return "", false
}

func localToolRBACMiddleware() compose.ToolMiddleware {
	denied := "Permission denied: agent:local-execute is required for local filesystem and shell tools."
	return compose.ToolMiddleware{
		Invokable: func(next compose.InvokableToolEndpoint) compose.InvokableToolEndpoint {
			return func(ctx context.Context, input *compose.ToolInput) (*compose.ToolOutput, error) {
				if input != nil {
					if localToolPermissionDenied(ctx, input.Name) {
						return &compose.ToolOutput{Result: denied}, nil
					}
					if refusal, blocked := localToolPathDenied(input.Name, input.Arguments); blocked {
						return &compose.ToolOutput{Result: refusal}, nil
					}
				}
				return next(ctx, input)
			}
		},
		Streamable: func(next compose.StreamableToolEndpoint) compose.StreamableToolEndpoint {
			return func(ctx context.Context, input *compose.ToolInput) (*compose.StreamToolOutput, error) {
				if input != nil {
					if localToolPermissionDenied(ctx, input.Name) {
						return &compose.StreamToolOutput{Result: schema.StreamReaderFromArray([]string{denied})}, nil
					}
					if refusal, blocked := localToolPathDenied(input.Name, input.Arguments); blocked {
						return &compose.StreamToolOutput{Result: schema.StreamReaderFromArray([]string{refusal})}, nil
					}
				}
				return next(ctx, input)
			}
		},
	}
}
