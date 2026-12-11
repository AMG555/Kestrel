package handler

import (
	"fmt"
	"strings"

	"kestrel/internal/config"
	"kestrel/internal/scanmode"

	"go.uber.org/zap"
)

// applyRequestScanMode resolves the scan-depth tier for a run onto its config
// copy. The request's `scanMode` wins; an empty request tier falls back to
// `config.scan.mode`, and `standard` (the default) changes nothing. runCfg must
// be the per-run copy the caller owns, because the tier narrows or widens values
// in place and never restores an earlier state.
//
// `diff` is rejected here on purpose: it is quick depth *restricted to a changed
// surface*, which is only meaningful when a scope file is enforced. The CI entry
// point knows the scope (`kestrel -scan-mode diff -scope-file <file>` checks it),
// but this handler does not, so a `diff` request that got this far would be a
// silently unscoped "quick" run — the exact thing the tier exists to prevent.
func (h *AgentHandler) applyRequestScanMode(runCfg *config.Config, req *ChatRequest, conversationID string) error {
	if runCfg == nil {
		return fmt.Errorf("no configuration available for the scan mode")
	}
	raw := ""
	if req != nil {
		raw = strings.TrimSpace(req.ScanMode)
	}
	if raw == "" && h != nil && h.config != nil {
		raw = strings.TrimSpace(h.config.Scan.Mode)
	}
	mode, err := scanmode.Parse(raw)
	if err != nil {
		return err
	}
	if mode == scanmode.Diff {
		return fmt.Errorf("scanMode %q requires an enforced scope file: resolve the changed surface with `kestrel diff-scope` and run the CI entry point with -scan-mode diff -scope-file <file>", mode)
	}
	changes, err := scanmode.Resolve(mode, runCfg)
	if err != nil {
		return err
	}
	if h != nil && h.logger != nil && mode != scanmode.Standard {
		fields := make([]string, 0, len(changes))
		for _, c := range changes {
			fields = append(fields, c.String())
		}
		h.logger.Info("scan mode applied",
			zap.String("mode", string(mode)),
			zap.String("conversationId", conversationID),
			zap.Strings("changes", fields),
		)
	}
	return nil
}
