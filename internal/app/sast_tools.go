package app

import (
	"context"
	"fmt"
	"path"
	"path/filepath"
	"strings"
	"unicode"

	"kestrel/internal/config"
	"kestrel/internal/demoguard"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"
	"kestrel/internal/sast"

	"go.uber.org/zap"
)

// registerSASTTools registers the opt-in deterministic source-tree scanner.
// It is off by default and is additionally suppressed in hosted demo mode:
// scanning a configured repository root is a self-hosted operator capability,
// not something the public showcase exposes. The scan is local only, reads
// only beneath the validated non-root directory and never executes code or
// makes a network request. Results are review leads, not findings or coverage.
func registerSASTTools(mcpServer *mcp.Server, cfg *config.Config, logger *zap.Logger) {
	if mcpServer == nil || cfg == nil || !cfg.SAST.Enabled {
		if logger != nil {
			logger.Debug("sast tool not registered (not enabled)")
		}
		return
	}
	// Hosted demo mode is a bounded showcase: never expose repository reads.
	if demoguard.Global().Enabled() {
		if logger != nil {
			logger.Info("sast tool not registered (demo mode)")
		}
		return
	}
	root, err := sast.ValidateRoot(cfg.SAST.Root)
	if err != nil {
		if logger != nil {
			logger.Warn("sast tool not registered (invalid sast.root)", zap.Error(err))
		}
		return
	}

	mcpServer.RegisterTool(mcp.Tool{
		Name: builtin.ToolScanSource,
		Description: "Deterministic, local-only static scan of a source file or directory tree beneath the operator-configured sast.root. " +
			"Walks regular files without following symlinks, skips credential/vendor/build and fixture directories, and matches a closed rule catalog across common languages, Dockerfile, YAML, Terraform and configuration files plus a conservative same-file taint-lite pass (request sources to command/SQL/HTML/file/HTTP sinks). " +
			"Executes no code, writes no files and sends NO network request; only the configured root is readable and paths are reported relative to it. " +
			"Returns bounded file summaries, review leads with rule_id/category/confidence/relative path/line, and the matched rule catalog with recommendations. " +
			"Secret-rule excerpts are omitted entirely; other excerpts and taint-source snippets are bounded, control-stripped and credential-redacted. " +
			"Results are heuristic leads: no full dataflow, interprocedural or semantic analysis, so false positives and false negatives are expected. They are not proof of a vulnerability, never create findings and never count in coverage; validate in context and through scoped testing before recording anything.",
		ShortDescription: "Deterministic local scan of a configured source tree (review leads only)",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"path": map[string]interface{}{
					"type":        "string",
					"description": "Optional path relative to the configured scan root (file or directory). Absolute paths, traversal outside the root and symlinks are rejected. Omit to scan the entire root.",
				},
			},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		requested := ""
		if raw, ok := args["path"]; ok && raw != nil {
			value, isString := raw.(string)
			if !isString {
				return textResult("error: path must be a string", true), nil
			}
			if len(value) > 1024 {
				return textResult("error: path exceeds 1024 bytes; pass a shorter root-relative path", true), nil
			}
			if strings.ContainsFunc(value, unicode.IsControl) {
				return textResult("error: path must not contain control characters", true), nil
			}
			requested = strings.TrimSpace(value)
		}

		result, scanErr := sast.ScanUnder(root, requested, sast.Options{
			MaxFindings: cfg.SAST.EffectiveMaxFindings(),
		})
		if scanErr != nil {
			return textResult("error: "+sanitizeSASTError(scanErr, root), true), nil
		}

		requestedDisplay := "."
		if requested != "" {
			requestedDisplay = path.Clean(strings.ReplaceAll(requested, "\\", "/"))
		}
		payload := map[string]interface{}{
			"provenance":           "configured_local_source_tree",
			"machine_observed":     true,
			"network_request_made": false,
			"repository_accessed":  true,
			"code_executed":        false,
			"filesystem_written":   false,
			"scan_scope":           "configured_root_only",
			"requested_path":       requestedDisplay,
			"summary":              result.Summary,
			"files":                result.Files,
			"leads":                result.Findings,
			"rule_catalog":         result.RuleCatalog,
			"skipped_files":        result.SkippedFiles,
			"truncated":            result.Truncated,
			"files_truncated":      result.FilesTruncated,
			"notes": []string{
				"Deterministic local heuristics over regular files beneath the configured root only. No code was executed, no file was written and no network request was made; symlinks are skipped and credential/vendor/build directories are excluded.",
				"Review leads are not vulnerability findings: rules are regex/text shapes plus conservative same-file taint-lite linkage, with no interprocedural dataflow, sanitization modeling across functions or reachability analysis. Validate each lead in context and through scoped testing; the tool never records a finding or affects coverage.",
				"Secret-rule matches never include an excerpt; excerpts and taint-source snippets for other rules are bounded, control-stripped and redacted for common credential shapes. Scans are capped by files, bytes, line length and findings, with truncation flags reported.",
			},
		}
		return compactJSONResult(payload, false), nil
	})
}

// sanitizeSASTError removes the configured absolute root from error text so a
// tool response never discloses host paths.
func sanitizeSASTError(err error, absRoot string) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	if absRoot != "" {
		for _, variant := range []string{absRoot, filepath.ToSlash(absRoot)} {
			if variant != "" {
				msg = strings.ReplaceAll(msg, variant, "<scan_root>")
			}
		}
	}
	if len(msg) > 512 {
		msg = msg[:512] + "..."
	}
	return fmt.Sprintf("scan failed: %s", msg)
}
