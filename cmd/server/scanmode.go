package main

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"kestrel/internal/clierr"
	"kestrel/internal/config"
	"kestrel/internal/scanmode"
)

// scanModeCommandOptions carries the parsed `kestrel scan-mode` invocation.
type scanModeCommandOptions struct {
	Action string
	Mode   string
	JSON   bool
}

// runScanModeCommand dispatches the `scan-mode` sub-actions. `list` shows the
// closed tier vocabulary; `show` previews exactly which knobs a tier would move
// on the loaded configuration. Nothing here changes the configuration — the CLI
// is a window onto the resolver, so an operator (or a CI log) can see what a
// tier does before a run does not.
func runScanModeCommand(out io.Writer, opts scanModeCommandOptions, cfg *config.Config) error {
	action := strings.ToLower(strings.TrimSpace(opts.Action))
	if action == "" {
		action = "list"
	}
	switch action {
	case "list", "ls":
		return runScanModeList(out, opts.JSON)
	case "show", "preview":
		return runScanModeShow(out, opts, cfg)
	default:
		return clierr.New(clierr.CodeUsage, fmt.Sprintf("unknown scan-mode action %q (want: list, show)", opts.Action))
	}
}

func runScanModeList(out io.Writer, asJSON bool) error {
	if asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(scanmode.All())
	}
	fmt.Fprintf(out, "Scan modes (%d):\n", len(scanmode.All()))
	for _, t := range scanmode.All() {
		fmt.Fprintf(out, "  %-9s %s\n", t.Mode, t.Summary)
	}
	return nil
}

func runScanModeShow(out io.Writer, opts scanModeCommandOptions, cfg *config.Config) error {
	if cfg == nil {
		return clierr.New(clierr.CodeConfig, "scan-mode show requires a loaded configuration")
	}
	raw := strings.TrimSpace(opts.Mode)
	if raw == "" {
		raw = strings.TrimSpace(cfg.Scan.Mode)
	}
	mode, err := scanmode.Parse(raw)
	if err != nil {
		return clierr.Wrap(clierr.CodeUsage, err)
	}
	changes, err := scanmode.Preview(mode, cfg)
	if err != nil {
		return clierr.Wrap(clierr.CodeUsage, err)
	}
	tier, _ := scanmode.Lookup(mode)
	if opts.JSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{
			"mode":          mode,
			"summary":       tier.Summary,
			"requiresScope": tier.RequiresScope,
			"changes":       changes,
		})
	}
	fmt.Fprintf(out, "Scan mode: %s\n", mode)
	fmt.Fprintf(out, "  %s\n", tier.Summary)
	if tier.RequiresScope {
		fmt.Fprintln(out, "  requires an enforced scope file (-scope-file); quick depth alone is not diff-scoped")
	}
	if len(changes) == 0 {
		fmt.Fprintln(out, "  no knob changes: the configured values are already within this tier")
		return nil
	}
	fmt.Fprintf(out, "  %d knob change(s) against the loaded configuration:\n", len(changes))
	for _, c := range changes {
		fmt.Fprintf(out, "    %-46s %s -> %s\n", c.Key, c.From, c.To)
	}
	return nil
}
