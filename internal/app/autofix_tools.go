package app

import (
	"context"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode"

	"kestrel/internal/authctx"
	"kestrel/internal/autofix"
	"kestrel/internal/config"
	"kestrel/internal/database"
	"kestrel/internal/demoguard"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"

	"go.uber.org/zap"
)

var reAutofixTempDir = regexp.MustCompile(`(?:/[^\s:"']+)*/kestrel-autofix-[A-Za-z0-9_-]+`)

// registerAutofixTools registers the opt-in propose-only patch tool. It is off
// by default and suppressed in hosted demo mode: reading and copying a
// configured local source tree and running allowlisted test commands are
// self-hosted operator capabilities. A proposal is written to a disposable
// sandboxed copy only; the source tree is never mutated, and nothing is
// applied, committed, pushed or merged.
func registerAutofixTools(mcpServer *mcp.Server, cfg *config.Config, db *database.DB, logger *zap.Logger) {
	if mcpServer == nil || cfg == nil || !cfg.Autofix.Enabled {
		if logger != nil {
			logger.Debug("autofix tool not registered (not enabled)")
		}
		return
	}
	if demoguard.Global().Enabled() {
		if logger != nil {
			logger.Info("autofix tool not registered (demo mode)")
		}
		return
	}
	root, err := autofix.ValidateRoot(cfg.Autofix.Root)
	if err != nil {
		if logger != nil {
			logger.Warn("autofix tool not registered (invalid autofix.root)", zap.Error(err))
		}
		return
	}
	allowed, err := autofix.ValidateTestCommands(cfg.Autofix.TestCommands)
	if err != nil {
		if logger != nil {
			logger.Warn("autofix tool not registered (invalid autofix.test_commands)", zap.Error(err))
		}
		return
	}

	mcpServer.RegisterTool(mcp.Tool{
		Name: builtin.ToolProposeFix,
		Description: "Propose a review-only patch from a caller-supplied unified diff against the operator-configured autofix.root. " +
			"The diff is parsed strictly and applied ONLY to a disposable copy of a bounded source tree inside a tool sandbox (or private temp directory when the sandbox is off). " +
			"Relative paths only; absolute paths, traversal, backslashes, drive letters, symlinks, file deletion, renames, binary/combined diffs and excluded credential/vendor/build paths are rejected. " +
			"Only operator-configured allowlisted test commands may run in the disposable copy, through a shell with a scrubbed environment, bounded per-command timeout and bounded credential-redacted output; when none are configured, verification is reported as not_configured. " +
			"The configured source tree is NEVER written to, and the proposal is NEVER applied, committed, pushed or merged automatically. " +
			"The result is stored as a pending fix proposal for human review (approve/reject records a decision only) and returns its id, redacted diff, file/hash metadata, stats and honest verification status. " +
			"The tool itself makes no network request; local test commands are not network-isolated by the process sandbox, so only allowlist commands you trust in that respect.",
		ShortDescription: "Propose a review-only patch applied to a disposable copy (never auto-applied)",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"diff": map[string]interface{}{
					"type":        "string",
					"description": "Unified diff (---/+++/@@ hunks) with paths relative to the configured autofix root. File creation via /dev/null is allowed; deletion, rename, binary and combined diffs are rejected.",
				},
				"title": map[string]interface{}{
					"type":        "string",
					"description": "Optional short proposal title (bounded to 200 bytes; credential shapes are redacted).",
				},
				"summary": map[string]interface{}{
					"type":        "string",
					"description": "Optional short explanation for the reviewer (bounded to 4000 bytes; credential shapes are redacted).",
				},
				"tests": map[string]interface{}{
					"type":        "array",
					"items":       map[string]interface{}{"type": "string"},
					"description": "Optional subset of the operator-configured autofix.test_commands to run in the disposable copy. Omit or pass an empty list to run all configured commands; a command not in the allowlist is rejected.",
				},
			},
			"required": []interface{}{"diff"},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		rawDiff, ok := args["diff"]
		if !ok || rawDiff == nil {
			return textResult("error: diff is required", true), nil
		}
		diff, isString := rawDiff.(string)
		if !isString {
			return textResult("error: diff must be a string", true), nil
		}
		if diff == "" {
			return textResult("error: diff is required", true), nil
		}
		if len(diff) > cfg.Autofix.EffectiveMaxPatchBytes() {
			return textResult(fmt.Sprintf("error: diff exceeds %d bytes", cfg.Autofix.EffectiveMaxPatchBytes()), true), nil
		}

		title, errMsg := optionalAutofixText(args, "title", 200)
		if errMsg != "" {
			return textResult("error: "+errMsg, true), nil
		}
		summary, errMsg := optionalAutofixText(args, "summary", 4000)
		if errMsg != "" {
			return textResult("error: "+errMsg, true), nil
		}
		requestedTests, errMsg := optionalTestSelection(args, allowed)
		if errMsg != "" {
			return textResult("error: "+errMsg, true), nil
		}

		result, proposeErr := autofix.Propose(ctx, autofix.Options{
			Root:           root,
			Diff:           diff,
			Title:          title,
			Summary:        summary,
			TestCommands:   allowed,
			RequestedTests: requestedTests,
			CommandTimeout: time.Duration(cfg.Autofix.EffectiveCommandTimeoutSeconds()) * time.Second,
			Limits: autofix.Limits{
				MaxPatchBytes: cfg.Autofix.EffectiveMaxPatchBytes(),
				MaxFiles:      cfg.Autofix.EffectiveMaxFiles(),
			},
		})
		if proposeErr != nil {
			return textResult("error: "+sanitizeAutofixError(proposeErr, root), true), nil
		}

		if db == nil {
			return textResult("error: fix proposal store unavailable; the diff was not saved", true), nil
		}
		createdBy := "agent"
		createdByUserID := ""
		if principal, ok := authctx.PrincipalFromContext(ctx); ok {
			if strings.TrimSpace(principal.Username) != "" {
				createdBy = strings.TrimSpace(principal.Username)
			}
			createdByUserID = strings.TrimSpace(principal.UserID)
		}
		proposal, saveErr := db.CreateFixProposal(&database.FixProposal{
			Title:              title,
			Summary:            summary,
			Diff:               result.Diff,
			Files:              result.Files,
			Verification:       result.Verification,
			VerificationStatus: result.Verification.Status,
			CreatedBy:          createdBy,
			CreatedByUserID:    createdByUserID,
		})
		if saveErr != nil {
			return textResult("error: failed to save fix proposal; nothing was applied: "+sanitizeAutofixError(saveErr, root), true), nil
		}

		payload := map[string]interface{}{
			"proposal_id":                       proposal.ID,
			"status":                            proposal.Status,
			"title":                             proposal.Title,
			"summary":                           proposal.Summary,
			"proposal_only":                     true,
			"applied":                           false,
			"auto_applied":                      false,
			"committed":                         false,
			"pushed":                            false,
			"merged":                            false,
			"source_tree_mutated":               result.SourceTreeMutated,
			"network_request_made_by_tool":      false,
			"tests_executed_in_disposable_copy": result.Verification.Ran,
			"diff":                              result.Diff,
			"diff_truncated":                    result.DiffTruncated,
			"files":                             result.Files,
			"stats":                             result.Stats,
			"verification":                      result.Verification,
			"verification_status":               result.Verification.Status,
			"notes": []string{
				"The patch was applied only to a disposable copy of the bounded source tree; the configured source tree was not modified and the diff is stored as a pending proposal for human review.",
				"Approving or rejecting the proposal records a review decision only. Nothing is auto-applied, committed, pushed or merged.",
				"Verification reflects only the operator-allowlisted test commands that ran in the disposable copy with a scrubbed environment and bounded timeout/output; not_configured means no test command was configured, and it is never a claim that the patch is correct or secure.",
				"The tool itself made no network request. Test commands run locally through a shell and are not network-isolated by the process sandbox unless the host provides separate confinement.",
			},
		}
		return compactJSONResult(payload, false), nil
	})
}

func optionalAutofixText(args map[string]interface{}, key string, limit int) (value, errMsg string) {
	raw, exists := args[key]
	if !exists || raw == nil {
		return "", ""
	}
	value, ok := raw.(string)
	if !ok {
		return "", key + " must be a string"
	}
	if strings.ContainsFunc(value, unicode.IsControl) {
		return "", key + " must not contain control characters"
	}
	value = strings.TrimSpace(value)
	if len(value) > limit {
		return "", fmt.Sprintf("%s exceeds %d bytes", key, limit)
	}
	return value, ""
}

func optionalTestSelection(args map[string]interface{}, allowed []string) (selected []string, errMsg string) {
	raw, exists := args["tests"]
	if !exists || raw == nil {
		return nil, ""
	}
	list, ok := raw.([]interface{})
	if !ok {
		if typed, okStringSlice := raw.([]string); okStringSlice {
			list = make([]interface{}, len(typed))
			for i, item := range typed {
				list[i] = item
			}
		} else {
			return nil, "tests must be an array of strings"
		}
	}
	if len(list) == 0 {
		return nil, ""
	}
	if len(list) > autofix.MaxTestCommands {
		return nil, fmt.Sprintf("tests must contain at most %d commands", autofix.MaxTestCommands)
	}
	allowSet := make(map[string]bool, len(allowed))
	for _, cmd := range allowed {
		allowSet[cmd] = true
	}
	out := make([]string, 0, len(list))
	seen := make(map[string]bool, len(list))
	for _, item := range list {
		cmd, ok := item.(string)
		if !ok {
			return nil, "tests must contain only strings"
		}
		cmd = strings.TrimSpace(cmd)
		if cmd == "" || len(cmd) > 512 || strings.ContainsAny(cmd, "\x00\r\n") {
			return nil, "tests contains an invalid command"
		}
		if !allowSet[cmd] {
			return nil, "test command is not in the configured allowlist"
		}
		if seen[cmd] {
			continue
		}
		seen[cmd] = true
		out = append(out, cmd)
	}
	return out, ""
}

// sanitizeAutofixError removes absolute host paths from error text.
func sanitizeAutofixError(err error, absRoot string) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	if absRoot != "" {
		for _, variant := range []string{absRoot, filepath.ToSlash(absRoot)} {
			if variant != "" {
				msg = strings.ReplaceAll(msg, variant, "<autofix_root>")
			}
		}
	}
	msg = reAutofixTempDir.ReplaceAllString(msg, "<disposable_dir>")
	if len(msg) > 512 {
		msg = msg[:512] + "..."
	}
	return fmt.Sprintf("propose_fix failed: %s", msg)
}
