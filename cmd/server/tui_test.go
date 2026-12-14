package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"

	"kestrel/internal/clierr"
	"kestrel/internal/config"
	"kestrel/internal/configschema"
	"kestrel/internal/preflight"
	"kestrel/internal/tui"
)

// tuiFakeReader feeds a scripted key sequence to the launcher. Once the script
// is exhausted it quits, so a mis-sized script fails a test rather than hangs.
type tuiFakeReader struct {
	keys []tui.Key
	i    int
}

func (f *tuiFakeReader) ReadKey() (tui.Key, error) {
	if f.i >= len(f.keys) {
		return tui.KeyQuit, nil
	}
	k := f.keys[f.i]
	f.i++
	return k, nil
}

// withTUISeams restores the package-level seams after the test.
func setTUIReader(t *testing.T, keys ...tui.Key) {
	t.Helper()
	orig := tuiReader
	tuiReader = func(*os.File) (tui.KeyReader, func(), error) {
		return &tuiFakeReader{keys: keys}, func() {}, nil
	}
	t.Cleanup(func() { tuiReader = orig })
}

func TestTUIMenuAndHeader(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Host = "127.0.0.1"
	cfg.Server.Port = 9000
	cfg.Scan.Mode = "deep"

	items := tuiMenuItems(cfg)
	if len(items) < 2 {
		t.Fatalf("menu has %d items, want several", len(items))
	}
	if items[0].Action != tui.ActionStartServer {
		t.Fatalf("the first item is %q, want start-server (Enter starts the server)", items[0].Action)
	}
	seen := map[tui.Action]bool{}
	for _, it := range items {
		seen[it.Action] = true
		if strings.TrimSpace(it.Title) == "" {
			t.Fatalf("item %q has no title", it.Action)
		}
	}
	for _, want := range []tui.Action{tui.ActionStartServer, tui.ActionPreflight, tui.ActionConfigCheck, tui.ActionScanModes, tui.ActionQuit} {
		if !seen[want] {
			t.Errorf("menu is missing %q", want)
		}
	}

	header := strings.Join(tuiHeader(cfg, "config.yaml"), "\n")
	for _, want := range []string{"config.yaml", "127.0.0.1:9000", "deep"} {
		if !strings.Contains(header, want) {
			t.Errorf("header %q is missing %q", header, want)
		}
	}

	if got := tuiListenAddr(cfg); got != "127.0.0.1:9000" {
		t.Errorf("tuiListenAddr = %q, want 127.0.0.1:9000", got)
	}
	if got := tuiListenAddr(nil); got != "0.0.0.0:8080" {
		t.Errorf("tuiListenAddr(nil) = %q, want the default 0.0.0.0:8080", got)
	}
	if header := tuiHeader(cfg, ""); !strings.Contains(header[0], "-") {
		t.Errorf("an empty config path should render as the - placeholder, got %q", header[0])
	}
}

func TestTUIPreflightAction(t *testing.T) {
	orig := tuiPreflight
	t.Cleanup(func() { tuiPreflight = orig })

	h := &tuiHost{cfg: &config.Config{}, configPath: "config.yaml"}

	tuiPreflight = func(context.Context, *config.Config) *preflight.Report {
		return &preflight.Report{OK: true, Checks: []preflight.Check{
			{Name: "Config", Category: "config", Status: preflight.StatusOK, Details: "tui-preflight-marker"},
		}}
	}
	lines, err := h.preflightAction()
	if err != nil {
		t.Fatalf("a passing preflight must not be an error: %v", err)
	}
	if !strings.Contains(strings.Join(lines, "\n"), "tui-preflight-marker") {
		t.Fatalf("preflight output was not captured: %v", lines)
	}

	tuiPreflight = func(context.Context, *config.Config) *preflight.Report {
		return &preflight.Report{OK: false, Checks: []preflight.Check{
			{Name: "Datastore", Category: "data", Status: preflight.StatusFail, Details: "no database"},
		}}
	}
	if _, err := h.preflightAction(); err == nil {
		t.Fatal("a blocking preflight must be reported as an error")
	}
}

func TestTUIConfigCheckAction(t *testing.T) {
	orig := tuiConfigCheck
	t.Cleanup(func() { tuiConfigCheck = orig })
	h := &tuiHost{configPath: "config.yaml"}

	var gotPath string
	tuiConfigCheck = func(path string) ([]configschema.Violation, []string, error) {
		gotPath = path
		return nil, []string{"server.trusted_proxies"}, nil
	}
	lines, err := h.configCheckAction()
	if err != nil {
		t.Fatalf("a valid config must not be an error: %v", err)
	}
	if gotPath != "config.yaml" {
		t.Fatalf("config check was given %q, want config.yaml", gotPath)
	}
	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "schema-valid") || !strings.Contains(joined, "trusted_proxies") {
		t.Fatalf("config check output = %q", joined)
	}

	tuiConfigCheck = func(string) ([]configschema.Violation, []string, error) {
		return []configschema.Violation{{Path: "scan.mode", Message: "not a known tier"}}, nil, nil
	}
	lines, err = h.configCheckAction()
	if err == nil {
		t.Fatal("schema violations must be reported as an error")
	}
	if !strings.Contains(strings.Join(lines, "\n"), "scan.mode") {
		t.Fatalf("the violation was not shown: %v", lines)
	}

	tuiConfigCheck = func(string) ([]configschema.Violation, []string, error) {
		return nil, nil, fmt.Errorf("unreadable")
	}
	if _, err := h.configCheckAction(); err == nil {
		t.Fatal("a read failure must be reported")
	}

	empty := &tuiHost{}
	if _, err := empty.configCheckAction(); err == nil {
		t.Fatal("config check with no path must be an error")
	}
}

func TestTUIScanModesAction(t *testing.T) {
	orig := tuiScanModes
	t.Cleanup(func() { tuiScanModes = orig })

	tuiScanModes = func(out io.Writer, _ *config.Config) error {
		fmt.Fprintln(out, "Scan modes (4):")
		fmt.Fprintln(out, "  quick   fast")
		return nil
	}
	h := &tuiHost{cfg: &config.Config{}}
	lines, err := h.scanModesAction()
	if err != nil {
		t.Fatalf("scan modes listed with an error: %v", err)
	}
	if len(lines) != 2 || lines[0] != "Scan modes (4):" {
		t.Fatalf("scan mode lines = %v", lines)
	}

	tuiScanModes = func(io.Writer, *config.Config) error { return fmt.Errorf("boom") }
	if _, err := h.scanModesAction(); err == nil {
		t.Fatal("a scan-mode failure must be reported")
	}
}

func TestRunTUICommandJSON(t *testing.T) {
	var buf bytes.Buffer
	start, err := runTUICommand(tuiCommandOptions{ConfigPath: "config.yaml", JSON: true, Out: &buf}, &config.Config{})
	if err != nil {
		t.Fatalf("JSON listing failed: %v", err)
	}
	if start {
		t.Fatal("a JSON listing must not start the server")
	}
	var got struct {
		Title  string     `json:"title"`
		Header []string   `json:"header"`
		Items  []tui.Item `json:"items"`
	}
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("output is not JSON: %v\n%s", err, buf.String())
	}
	if got.Title != "launcher" || len(got.Items) == 0 {
		t.Fatalf("unexpected menu JSON: %s", buf.String())
	}
	if got.Items[0].Action != tui.ActionStartServer {
		t.Fatalf("first menu item = %q, want start-server", got.Items[0].Action)
	}
}

func TestRunTUICommandNeedsTerminal(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "in")
	if err != nil {
		t.Fatalf("temp file: %v", err)
	}
	defer f.Close()

	var buf bytes.Buffer
	_, err = runTUICommand(tuiCommandOptions{ConfigPath: "config.yaml", In: f, Out: &buf}, &config.Config{})
	if err == nil {
		t.Fatal("a non-terminal input must be refused")
	}
	if code := clierr.CodeOf(err); code != clierr.CodeUsage {
		t.Fatalf("error code = %q, want %q", code, clierr.CodeUsage)
	}
	if !strings.Contains(err.Error(), "-tui-json") {
		t.Fatalf("the error should point at -tui-json: %v", err)
	}
}

func TestRunTUICommandStartServer(t *testing.T) {
	setTUIReader(t, tui.KeyEnter)

	var buf bytes.Buffer
	start, err := runTUICommand(tuiCommandOptions{ConfigPath: "config.yaml", Out: &buf}, &config.Config{})
	if err != nil {
		t.Fatalf("launcher failed: %v", err)
	}
	if !start {
		t.Fatal("Enter on the first item must ask main to start the server")
	}
	if !strings.Contains(buf.String(), "Starting the server") {
		t.Fatalf("the launch was not announced: %q", buf.String())
	}
}

func TestRunTUICommandQuit(t *testing.T) {
	setTUIReader(t, tui.KeyQuit)

	var buf bytes.Buffer
	start, err := runTUICommand(tuiCommandOptions{ConfigPath: "config.yaml", Out: &buf}, &config.Config{})
	if err != nil {
		t.Fatalf("launcher failed: %v", err)
	}
	if start {
		t.Fatal("quit must not start the server")
	}
}

func TestRunTUICommandRunsWiredAction(t *testing.T) {
	orig := tuiPreflight
	t.Cleanup(func() { tuiPreflight = orig })
	tuiPreflight = func(context.Context, *config.Config) *preflight.Report {
		return &preflight.Report{OK: true, Checks: []preflight.Check{
			{Name: "Config", Category: "config", Status: preflight.StatusOK, Details: "tui-action-marker"},
		}}
	}
	setTUIReader(t, tui.KeyDown, tui.KeyEnter, tui.KeyQuit)

	var buf bytes.Buffer
	start, err := runTUICommand(tuiCommandOptions{ConfigPath: "config.yaml", Out: &buf}, &config.Config{})
	if err != nil {
		t.Fatalf("launcher failed: %v", err)
	}
	if start {
		t.Fatal("the session ended on quit, not on start-server")
	}
	if !strings.Contains(buf.String(), "tui-action-marker") {
		t.Fatalf("the wired preflight action did not run into the log:\n%s", buf.String())
	}
}
