package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"golang.org/x/term"

	"kestrel/internal/clierr"
	"kestrel/internal/config"
	"kestrel/internal/configschema"
	"kestrel/internal/preflight"
	"kestrel/internal/tui"
)

// tuiCommandOptions carries the parsed `kestrel tui` invocation.
type tuiCommandOptions struct {
	// ConfigPath is the loaded configuration file, shown in the banner and
	// validated by the config-check action.
	ConfigPath string
	// JSON prints the menu and exits without needing a terminal.
	JSON bool
	// In is the terminal to read keys from (defaults to os.Stdin).
	In *os.File
	// Out receives the rendered screen (defaults to os.Stdout).
	Out io.Writer
}

// Seams so the launcher's actions can be driven in a test.
var (
	// tuiPreflight runs the validate-only preflight the "Run preflight" item
	// offers. No target is named, so it checks the host rather than a target.
	tuiPreflight = func(ctx context.Context, cfg *config.Config) *preflight.Report {
		return preflight.Run(ctx, preflight.Options{Config: cfg, Timeout: 5 * time.Second})
	}
	// tuiConfigCheck validates the loaded file against the schema and reports
	// the keys YAML does not recognize.
	tuiConfigCheck = func(path string) ([]configschema.Violation, []string, error) {
		violations, err := configschema.ValidateFile(path)
		if err != nil {
			return nil, nil, err
		}
		unknown, err := config.UnknownKeys(path)
		if err != nil {
			return violations, nil, nil
		}
		return violations, unknown, nil
	}
	// tuiScanModes lists the scan-depth tiers through the same command the CLI
	// exposes, so the launcher cannot drift from `kestrel scan-mode list`.
	tuiScanModes = func(out io.Writer, cfg *config.Config) error {
		return runScanModeCommand(out, scanModeCommandOptions{Action: "list"}, cfg)
	}
	// tuiReader builds the key reader. A test substitutes a scripted reader so
	// the start/quit paths can be exercised without a terminal.
	tuiReader = func(in *os.File) (tui.KeyReader, func(), error) {
		r, err := tui.NewTerminalReader(in)
		if err != nil {
			return nil, nil, err
		}
		return r, func() { _ = r.Close() }, nil
	}
)

// tuiListenAddr is the address the server would listen on, for the banner.
func tuiListenAddr(cfg *config.Config) string {
	host := "0.0.0.0"
	port := 8080
	if cfg != nil {
		if h := strings.TrimSpace(cfg.Server.Host); h != "" {
			host = h
		}
		if cfg.Server.Port > 0 {
			port = cfg.Server.Port
		}
	}
	return fmt.Sprintf("%s:%d", host, port)
}

// tuiMenuItems builds the launcher menu for a loaded configuration. The first
// item starts the server, so an operator who just wants the server runs
// `kestrel tui` and presses Enter.
func tuiMenuItems(cfg *config.Config) []tui.Item {
	mode := "standard"
	if cfg != nil && strings.TrimSpace(cfg.Scan.Mode) != "" {
		mode = strings.TrimSpace(cfg.Scan.Mode)
	}
	return []tui.Item{
		{Action: tui.ActionStartServer, Title: "Start the server", Help: fmt.Sprintf("listen on %s and serve the dashboard", tuiListenAddr(cfg))},
		{Action: tui.ActionPreflight, Title: "Run preflight", Help: "validate config, datastore, toolchain and isolation"},
		{Action: tui.ActionConfigCheck, Title: "Validate config file", Help: "check the config against its schema"},
		{Action: tui.ActionScanModes, Title: "List scan modes", Help: fmt.Sprintf("scan-depth tiers (current: %s)", mode)},
		{Action: tui.ActionQuit, Title: "Quit", Help: "exit without starting the server"},
	}
}

// tuiHeader is the banner under the title: what would be served, and how.
func tuiHeader(cfg *config.Config, configPath string) []string {
	lines := []string{
		"config   " + dashIfEmpty(configPath),
		"listen   " + tuiListenAddr(cfg),
	}
	if cfg != nil && strings.TrimSpace(cfg.Scan.Mode) != "" {
		lines = append(lines, "scan     "+strings.TrimSpace(cfg.Scan.Mode))
	}
	return lines
}

// tuiHost holds what the launcher's actions need.
type tuiHost struct {
	cfg        *config.Config
	configPath string
}

// actions wires each menu action to the host. Only the non-terminal actions are
// listed: start-server and quit end the session in the driver.
func (h *tuiHost) actions() map[tui.Action]func() ([]string, error) {
	return map[tui.Action]func() ([]string, error){
		tui.ActionPreflight:   h.preflightAction,
		tui.ActionConfigCheck: h.configCheckAction,
		tui.ActionScanModes:   h.scanModesAction,
	}
}

func (h *tuiHost) preflightAction() ([]string, error) {
	rep := tuiPreflight(context.Background(), h.cfg)
	var b strings.Builder
	preflight.PrintReport(&b, rep)
	if !rep.OK {
		return splitLines(b.String()), fmt.Errorf("preflight found blocking issues (%s)", rep.Summary())
	}
	return splitLines(b.String()), nil
}

func (h *tuiHost) configCheckAction() ([]string, error) {
	path := strings.TrimSpace(h.configPath)
	if path == "" {
		return nil, fmt.Errorf("no configuration file was loaded")
	}
	violations, unknown, err := tuiConfigCheck(path)
	if err != nil {
		return nil, err
	}
	var lines []string
	if len(violations) > 0 {
		lines = append(lines, fmt.Sprintf("%d value(s) in %s violate the config schema:", len(violations), path))
		for _, v := range violations {
			lines = append(lines, "  - "+v.String())
		}
	} else {
		lines = append(lines, fmt.Sprintf("config %s is schema-valid", path))
	}
	if len(unknown) > 0 {
		lines = append(lines, fmt.Sprintf("%d unrecognized key(s) are ignored: %s", len(unknown), strings.Join(unknown, ", ")))
	}
	if len(violations) > 0 {
		return lines, fmt.Errorf("%d value(s) in %s violate the config schema", len(violations), path)
	}
	return lines, nil
}

func (h *tuiHost) scanModesAction() ([]string, error) {
	var b strings.Builder
	if err := tuiScanModes(&b, h.cfg); err != nil {
		return nil, err
	}
	return splitLines(b.String()), nil
}

// splitLines splits command output into the lines the model logs, dropping the
// trailing newline so the menu does not grow a blank line per action.
func splitLines(s string) []string {
	s = strings.TrimRight(s, "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

// runTUICommand runs the interactive launcher. It returns startServer=true when
// the operator chose to start the server, so main falls through into the
// ordinary start-up path; every other choice (quit, or a JSON listing) returns
// false and the process exits without starting anything.
func runTUICommand(opts tuiCommandOptions, cfg *config.Config) (bool, error) {
	header := tuiHeader(cfg, opts.ConfigPath)
	items := tuiMenuItems(cfg)

	out := opts.Out
	if out == nil {
		out = os.Stdout
	}

	if opts.JSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return false, enc.Encode(map[string]any{
			"title":  "launcher",
			"header": header,
			"items":  items,
		})
	}

	in := opts.In
	if in == nil {
		in = os.Stdin
	}

	reader, closeReader, err := tuiReader(in)
	if err != nil {
		return false, clierr.Wrap(clierr.CodeUsage, fmt.Errorf("%w; run `kestrel tui -tui-json` to print the menu, or start the server without the launcher", err))
	}
	defer closeReader()

	width := 0
	if f, ok := out.(*os.File); ok {
		if w, _, gerr := term.GetSize(int(f.Fd())); gerr == nil && w > 0 {
			width = w
		}
	}

	host := &tuiHost{cfg: cfg, configPath: opts.ConfigPath}
	model := tui.NewModel("launcher", header, items, tui.DefaultLogCapacity)
	action, err := tui.Run(tui.Options{
		Model:   model,
		Reader:  reader,
		Out:     out,
		Width:   width,
		Actions: host.actions(),
	})
	if err != nil {
		return false, clierr.Wrap(clierr.CodeRuntime, err)
	}
	if action == tui.ActionStartServer {
		fmt.Fprintln(out, "Starting the server…")
		return true, nil
	}
	return false, nil
}
