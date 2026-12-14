package app

import (
	"context"
	"fmt"
	"strings"

	"kestrel/internal/config"
	"kestrel/internal/database"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"
	"kestrel/internal/project"

	"go.uber.org/zap"
)

// registerStageTools exposes Kestrel's workspace-file staging to the agent.
//
// Staging is the safe way to hand an input — a wordlist, an API specification,
// a notes file — to a session: the destination is confined to the session
// workspace (no absolute path, no `..` escape), no path component may be a
// symlink, the destination may not be a denied credential path, and the copy is
// temp-file + rename so a crash never leaves a half-written input. It was
// reachable only via the `kestrel stage` command; this tool lets the agent do
// it itself and read the provenance from `.kestrel/staged.jsonl`.
func registerStageTools(mcpServer *mcp.Server, db *database.DB, cfg *config.Config, logger *zap.Logger) {
	if mcpServer == nil || cfg == nil {
		return
	}

	tool := mcp.Tool{
		Name: builtin.ToolStageWorkspaceFile,
		Description: "Copy a server-local file (a wordlist, an API specification, a notes file) into this session's workspace, for the agent to read " +
			"from the directory it works in rather than a path outside it. The destination is confined to the workspace, symlinked path components are " +
			"refused, credential paths are denied, and the copy is recorded with its SHA-256 in `.kestrel/staged.jsonl`. " +
			"A source that is not a regular file, over the size cap, or whose destination already exists (without force) is refused. " +
			"Requires the agent:local-execute permission and a conversation.",
		ShortDescription: "Stage a server-local file into the session workspace under the path-safety guards",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"source": map[string]interface{}{
					"type":        "string",
					"description": "Absolute or relative path of the source file on the server to stage into the workspace.",
				},
				"name": map[string]interface{}{
					"type":        "string",
					"description": "Optional destination name (a relative path under the workspace root, `/`-separated). Empty uses the source's base name.",
				},
				"force": map[string]interface{}{
					"type":        "boolean",
					"description": "Overwrite the destination if it already exists. Without it, staging onto an existing file is refused.",
				},
				"max_bytes": map[string]interface{}{
					"type":        "integer",
					"minimum":     0,
					"description": "Optional size cap for this file. 0 uses the built-in cap (256 MiB).",
				},
			},
			"required": []string{"source"},
		},
	}

	mcpServer.RegisterTool(tool, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		convID := conversationIDFromToolCtx(ctx)
		if convID == "" {
			return textResult("cannot resolve the current conversation; stage_workspace_file must be called within a conversation", true), nil
		}
		// The project binding is best-effort: a conversation-scoped workspace is
		// still the right destination when the conversation is unbound.
		projectID := ""
		if db != nil {
			if pid, err := db.GetConversationProjectID(convID); err == nil {
				projectID = strings.TrimSpace(pid)
			}
		}
		root := project.WorkspaceRootDir(cfg.Agent.WorkspaceRootDir, projectID, convID)

		deniedPaths := []string{}
		if cfg.Security.PathGuardEffective() {
			deniedPaths = cfg.Security.DeniedPathsEffective()
		}

		staged, err := project.StageFile(strArg(args, "source"), root, project.StageOptions{
			Name:        strArg(args, "name"),
			DeniedPaths: deniedPaths,
			Force:       boolArg(args, "force"),
			MaxBytes:    int64(intArg(args, "max_bytes", 0)),
		})
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		if logger != nil {
			logger.Info("file staged into session workspace via agent",
				zap.String("conversation_id", convID),
				zap.String("relative", staged.Relative),
				zap.Int64("size", staged.Size),
				zap.String("sha256", staged.SHA256),
			)
		}
		return textResult(fmt.Sprintf(
			"staged %s -> %s (%d bytes, sha256 %s). Read it from the session workspace; its provenance is in `.kestrel/staged.jsonl`.",
			staged.Source, staged.Relative, staged.Size, staged.SHA256), false), nil
	})
}
