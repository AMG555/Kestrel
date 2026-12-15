package livebrowser

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// BrowserBinaryEnv names an environment variable that overrides the browser
// binary path, so a deployment can point at a specific Chromium build.
const BrowserBinaryEnv = "KESTREL_BROWSER_BINARY"

// browserBinaryNames are the executables probed on PATH, in order.
var browserBinaryNames = []string{
	"chromium", "chromium-browser", "google-chrome", "google-chrome-stable", "chrome",
}

// LocateBinary returns the browser executable that would be used: the configured
// path when it exists, then KESTREL_BROWSER_BINARY, then the first known name on
// PATH. It returns "" when there is none. It starts nothing, so diagnostics can
// ask without launching a browser.
func LocateBinary(configured string) string {
	return findBrowserBinary(configured)
}

// launchConfig is everything the launcher needs for one session.
type launchConfig struct {
	Binary       string
	RemoteURL    string
	Headless     bool
	NoSandbox    bool
	Width        int
	Height       int
	AllowPrivate bool
}

// launchResult is a connected page plus the teardown that owns the process.
type launchResult struct {
	cdp     *cdpConn
	cleanup func()
	version string
}

// findBrowserBinary returns the configured browser binary or the first one on
// PATH, or "" when there is none.
func findBrowserBinary(configured string) string {
	if p := strings.TrimSpace(configured); p != "" {
		if isExecutable(p) {
			return p
		}
		return ""
	}
	if p := strings.TrimSpace(os.Getenv(BrowserBinaryEnv)); p != "" {
		if isExecutable(p) {
			return p
		}
		return ""
	}
	for _, name := range browserBinaryNames {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	return ""
}

func isExecutable(path string) bool {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		return false
	}
	return info.Mode()&0o111 != 0
}

// launchBrowser starts a Chromium with a throwaway profile and connects to its
// first page target, or attaches to an already-running DevTools endpoint when
// remoteURL is set.
func launchBrowser(ctx context.Context, lc launchConfig) (*launchResult, error) {
	if remote := strings.TrimSpace(lc.RemoteURL); remote != "" {
		return attachBrowser(ctx, remote)
	}

	binary := findBrowserBinary(lc.Binary)
	if binary == "" {
		return nil, ErrUnavailable
	}
	profileDir, err := os.MkdirTemp("", "kestrel-browser-")
	if err != nil {
		return nil, fmt.Errorf("create browser profile: %w", err)
	}

	args := []string{
		"--remote-debugging-port=0",
		"--user-data-dir=" + profileDir,
		"--no-first-run",
		"--no-default-browser-check",
		"--disable-background-networking",
		"--disable-default-apps",
		"--disable-sync",
		"--disable-extensions",
		"--disable-dev-shm-usage",
		"--hide-scrollbars",
		"--mute-audio",
		fmt.Sprintf("--window-size=%d,%d", lc.Width, lc.Height),
	}
	if lc.Headless {
		args = append(args, "--headless=new")
	}
	if lc.NoSandbox {
		args = append(args, "--no-sandbox")
	}
	args = append(args, "about:blank")

	cmd := exec.Command(binary, args...)
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		_ = os.RemoveAll(profileDir)
		return nil, fmt.Errorf("start browser %s: %w", binary, err)
	}

	var cleanupOnce bool
	cleanup := func() {
		if cleanupOnce {
			return
		}
		cleanupOnce = true
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
		_ = os.RemoveAll(profileDir)
	}

	port, err := waitDevToolsPort(profileDir, 20*time.Second)
	if err != nil {
		cleanup()
		return nil, err
	}
	wsURL, version, err := pageTarget(ctx, port)
	if err != nil {
		cleanup()
		return nil, err
	}
	cdp, err := dialCDP(ctx, wsURL)
	if err != nil {
		cleanup()
		return nil, err
	}
	if err := cdp.Call(ctx, "Page.enable", nil, nil); err != nil {
		_ = cdp.Close()
		cleanup()
		return nil, err
	}
	return &launchResult{cdp: cdp, cleanup: cleanup, version: version}, nil
}

// waitDevToolsPort waits for Chromium to write its ephemeral DevTools port and
// returns it. The port is chosen by the browser, so nothing has to be allocated
// or reserved in advance.
func waitDevToolsPort(profileDir string, timeout time.Duration) (int, error) {
	path := filepath.Join(profileDir, "DevToolsActivePort")
	deadline := time.Now().Add(timeout)
	for {
		if data, err := os.ReadFile(path); err == nil {
			lines := strings.Split(strings.TrimSpace(string(data)), "\n")
			if len(lines) > 0 {
				var port int
				if _, err := fmt.Sscanf(strings.TrimSpace(lines[0]), "%d", &port); err == nil && port > 0 {
					return port, nil
				}
			}
		}
		if time.Now().After(deadline) {
			return 0, fmt.Errorf("browser did not expose a devtools port within %s", timeout)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// devToolsTarget is one entry of /json/list.
type devToolsTarget struct {
	Type              string `json:"type"`
	URL               string `json:"url"`
	Title             string `json:"title"`
	WebSocketDebugger string `json:"webSocketDebuggerUrl"`
}

// pageTarget finds the first page target and its browser version.
func pageTarget(ctx context.Context, port int) (wsURL, version string, err error) {
	base := fmt.Sprintf("http://127.0.0.1:%d", port)

	var info struct {
		Browser string `json:"Browser"`
	}
	// A version fetch is best effort; the page target below is what matters.
	_ = getJSON(ctx, base+"/json/version", &info)

	deadline := time.Now().Add(10 * time.Second)
	for {
		var targets []devToolsTarget
		if err := getJSON(ctx, base+"/json/list", &targets); err == nil {
			for _, t := range targets {
				if t.Type == "page" && strings.TrimSpace(t.WebSocketDebugger) != "" {
					return t.WebSocketDebugger, info.Browser, nil
				}
			}
		}
		if time.Now().After(deadline) {
			return "", "", fmt.Errorf("browser exposed no page target")
		}
		select {
		case <-ctx.Done():
			return "", "", ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// attachBrowser connects to an existing DevTools endpoint given as a base URL
// (http://host:port) or a page WebSocket URL.
func attachBrowser(ctx context.Context, remote string) (*launchResult, error) {
	cleanup := func() {}
	wsURL := remote
	version := "remote"
	if strings.HasPrefix(remote, "http://") || strings.HasPrefix(remote, "https://") {
		var versionInfo struct {
			Browser string `json:"Browser"`
		}
		if err := getJSON(ctx, strings.TrimRight(remote, "/")+"/json/version", &versionInfo); err == nil && versionInfo.Browser != "" {
			version = versionInfo.Browser
		}
		var targets []devToolsTarget
		if err := getJSON(ctx, strings.TrimRight(remote, "/")+"/json/list", &targets); err != nil {
			return nil, fmt.Errorf("list remote devtools targets: %w", err)
		}
		found := false
		for _, t := range targets {
			if t.Type == "page" && strings.TrimSpace(t.WebSocketDebugger) != "" {
				wsURL = t.WebSocketDebugger
				found = true
				break
			}
		}
		if !found {
			return nil, fmt.Errorf("remote devtools endpoint exposed no page target")
		}
	}
	cdp, err := dialCDP(ctx, wsURL)
	if err != nil {
		return nil, err
	}
	if err := cdp.Call(ctx, "Page.enable", nil, nil); err != nil {
		_ = cdp.Close()
		return nil, err
	}
	return &launchResult{cdp: cdp, cleanup: cleanup, version: version}, nil
}

func getJSON(ctx context.Context, url string, out interface{}) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, http.NoBody)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out)
}
