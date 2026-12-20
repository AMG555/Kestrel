package app

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kestrel/internal/authctx"
	"kestrel/internal/config"
	"kestrel/internal/database"
	"kestrel/internal/demoguard"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"
	"kestrel/internal/sast"

	"go.uber.org/zap"
)

func writeSASTFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

type sastToolOutput struct {
	Provenance         string             `json:"provenance"`
	MachineObserved    bool               `json:"machine_observed"`
	NetworkRequestMade bool               `json:"network_request_made"`
	RepositoryAccessed bool               `json:"repository_accessed"`
	CodeExecuted       bool               `json:"code_executed"`
	FilesystemWritten  bool               `json:"filesystem_written"`
	ScanScope          string             `json:"scan_scope"`
	RequestedPath      string             `json:"requested_path"`
	Summary            sast.Summary       `json:"summary"`
	Files              []sast.FileSummary `json:"files"`
	Leads              []sast.Finding     `json:"leads"`
	RuleCatalog        []sast.RuleInfo    `json:"rule_catalog"`
	SkippedFiles       []sast.SkippedFile `json:"skipped_files"`
	Truncated          bool               `json:"truncated"`
	Notes              []string           `json:"notes"`
}

func TestSASTToolDisabledByDefault(t *testing.T) {
	server := mcp.NewServer(zap.NewNop())
	registerSASTTools(server, &config.Config{}, zap.NewNop())
	if server.ToolExists(builtin.ToolScanSource) {
		t.Fatal("disabled sast registered scan_source")
	}
	server2 := mcp.NewServer(zap.NewNop())
	registerSASTTools(server2, nil, zap.NewNop())
	if server2.ToolExists(builtin.ToolScanSource) {
		t.Fatal("sast tool registered with nil config")
	}
	// Enabled without a valid root must not register either.
	server3 := mcp.NewServer(zap.NewNop())
	cfg := &config.Config{}
	cfg.SAST.Enabled = true
	registerSASTTools(server3, cfg, zap.NewNop())
	if server3.ToolExists(builtin.ToolScanSource) {
		t.Fatal("sast registered without a root")
	}
}

func TestSASTToolRefusesInvalidRootsAndDemoMode(t *testing.T) {
	root := t.TempDir()
	writeSASTFile(t, filepath.Join(root, "app.py"), "eval(user)\n")
	outside := t.TempDir()
	linkRoot := filepath.Join(t.TempDir(), "linkroot")
	if err := os.Symlink(outside, linkRoot); err != nil {
		t.Fatal(err)
	}

	for _, badRoot := range []string{"", "   ", "/", filepath.Join(root, "missing"), linkRoot, filepath.Join(root, "app.py")} {
		server := mcp.NewServer(zap.NewNop())
		cfg := &config.Config{}
		cfg.SAST.Enabled = true
		cfg.SAST.Root = badRoot
		registerSASTTools(server, cfg, zap.NewNop())
		if server.ToolExists(builtin.ToolScanSource) {
			t.Fatalf("sast registered with invalid root %q", badRoot)
		}
	}

	demoguard.SetGlobal(demoguard.New(demoguard.Config{Enabled: true}))
	defer demoguard.SetGlobal(nil)
	server := mcp.NewServer(zap.NewNop())
	cfg := &config.Config{}
	cfg.SAST.Enabled = true
	cfg.SAST.Root = root
	registerSASTTools(server, cfg, zap.NewNop())
	if server.ToolExists(builtin.ToolScanSource) {
		t.Fatal("sast tool registered while demo mode is active")
	}
}

func TestSASTToolReturnsBoundedRedactedLeads(t *testing.T) {
	root := t.TempDir()
	secret := "s3cr3t-value-987654"
	writeSASTFile(t, filepath.Join(root, "app.py"), "import os, subprocess\n"+
		"def handler(request):\n"+
		"    cmd = request.args.get('cmd')\n"+
		"    eval(cmd)\n"+
		"    os.system(cmd)\n"+
		"    password = \""+secret+"\"\n")
	writeSASTFile(t, filepath.Join(root, "sub", "vuln.py"), "eval(x)\n")
	writeSASTFile(t, filepath.Join(root, ".ssh", "id_rsa"), "-----BEGIN PRIVATE "+"KEY-----\nAAAA\n")
	writeSASTFile(t, filepath.Join(root, "vendor", "lib.py"), "eval(x)\n")
	outside := t.TempDir()
	writeSASTFile(t, filepath.Join(outside, "escape.py"), "eval(outside)\n")
	if err := os.Symlink(filepath.Join(outside, "escape.py"), filepath.Join(root, "link.py")); err != nil {
		t.Fatal(err)
	}

	server := mcp.NewServer(zap.NewNop())
	cfg := &config.Config{}
	cfg.SAST.Enabled = true
	cfg.SAST.Root = root
	cfg.SAST.MaxFindings = 50
	registerSASTTools(server, cfg, zap.NewNop())
	if !server.ToolExists(builtin.ToolScanSource) {
		t.Fatal("scan_source not registered when enabled")
	}

	result, _, err := server.CallTool(context.Background(), builtin.ToolScanSource, map[string]interface{}{})
	if err != nil || result == nil || result.IsError {
		t.Fatalf("scan result=%#v err=%v text=%s", result, err, toolResultText(result))
	}
	text := toolResultText(result)
	var out sastToolOutput
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatal(err)
	}
	if out.Provenance != "configured_local_source_tree" || !out.MachineObserved || out.NetworkRequestMade || !out.RepositoryAccessed || out.CodeExecuted || out.FilesystemWritten {
		t.Fatalf("unexpected provenance flags: %+v", out)
	}
	if out.ScanScope != "configured_root_only" || out.RequestedPath != "." {
		t.Fatalf("unexpected scan scope: %q %q", out.ScanScope, out.RequestedPath)
	}
	if len(out.Notes) == 0 {
		t.Fatal("notes missing")
	}
	if out.Summary.FilesScanned < 2 || len(out.Leads) == 0 {
		t.Fatalf("expected scanned files and leads: %+v", out.Summary)
	}
	ruleSeen := false
	for _, lead := range out.Leads {
		if lead.Path == "app.py" && lead.RuleID == "hardcoded_secret_assignment" {
			ruleSeen = true
			if lead.Excerpt != "" {
				t.Fatalf("secret lead excerpt must be omitted: %q", lead.Excerpt)
			}
		}
		if strings.HasPrefix(lead.Path, "/") || strings.Contains(lead.Path, root) {
			t.Fatalf("lead path is not root-relative: %q", lead.Path)
		}
		if lead.Path == "link.py" || strings.HasPrefix(lead.Path, "vendor/") || strings.HasPrefix(lead.Path, ".ssh/") {
			t.Fatalf("excluded or symlinked file scanned: %+v", lead)
		}
	}
	if !ruleSeen {
		t.Fatalf("expected secret-assignment lead in app.py: %+v", out.Leads)
	}
	if strings.Contains(text, secret) {
		t.Fatalf("tool output leaked secret value:\n%s", text)
	}
	for _, p := range out.Files {
		if strings.HasPrefix(p.Path, "/") || strings.Contains(p.Path, root) {
			t.Fatalf("file path leaked absolute location: %q", p.Path)
		}
	}
	// Requesting a relative subdirectory reports paths confined to that subtree.
	subResult, _, err := server.CallTool(context.Background(), builtin.ToolScanSource, map[string]interface{}{"path": "sub"})
	if err != nil || subResult == nil || subResult.IsError {
		t.Fatalf("subdir scan failed: result=%#v err=%v", subResult, err)
	}
	var subOut sastToolOutput
	if err := json.Unmarshal([]byte(toolResultText(subResult)), &subOut); err != nil {
		t.Fatal(err)
	}
	if subOut.RequestedPath != "sub" {
		t.Fatalf("requested_path = %q, want sub", subOut.RequestedPath)
	}
	foundSub := false
	for _, lead := range subOut.Leads {
		if lead.RuleID == "dynamic_code_execution" {
			foundSub = true
			if !strings.HasPrefix(lead.Path, "sub/") {
				t.Fatalf("subdir lead path not root-relative: %q", lead.Path)
			}
		}
	}
	if !foundSub {
		t.Fatalf("expected subdir lead: %+v", subOut.Leads)
	}
}

func TestSASTToolRejectsInvalidAndEscapingInput(t *testing.T) {
	root := t.TempDir()
	writeSASTFile(t, filepath.Join(root, "app.py"), "eval(x)\n")
	writeSASTFile(t, filepath.Join(root, "sub", "vuln.py"), "eval(x)\n")
	outside := t.TempDir()
	writeSASTFile(t, filepath.Join(outside, "escape.py"), "eval(x)\n")
	if err := os.Symlink(outside, filepath.Join(root, "linked")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "escape.py"), filepath.Join(root, "link.py")); err != nil {
		t.Fatal(err)
	}

	server := mcp.NewServer(zap.NewNop())
	cfg := &config.Config{}
	cfg.SAST.Enabled = true
	cfg.SAST.Root = root
	registerSASTTools(server, cfg, zap.NewNop())

	cases := []map[string]interface{}{
		{"path": 42},
		{"path": "../escape"},
		{"path": "/etc/passwd"},
		{"path": filepath.Join(root, "app.py")},
		{"path": "sub/../../escape"},
		{"path": "link.py"},
		{"path": "linked/escape.py"},
		{"path": "missing.py"},
		{"path": "sub\x00bad"},
		{"path": strings.Repeat("a", 1025)},
	}
	for _, args := range cases {
		res, _, err := server.CallTool(context.Background(), builtin.ToolScanSource, args)
		if err != nil || res == nil || !res.IsError {
			t.Fatalf("invalid/escaping args accepted: %v result=%#v err=%v", args, res, err)
		}
		if strings.Contains(toolResultText(res), root) {
			t.Fatalf("error disclosed configured root for %v: %s", args, toolResultText(res))
		}
	}
	// A normalized in-root relative path is accepted and still confined.
	res, _, err := server.CallTool(context.Background(), builtin.ToolScanSource, map[string]interface{}{"path": "sub/../sub/vuln.py"})
	if err != nil || res == nil || res.IsError {
		t.Fatalf("in-root path rejected: result=%#v err=%v", res, err)
	}
}

func TestSASTToolAuthorizationRequiresAgentExecute(t *testing.T) {
	authorize := mcpToolAuthorizer(nil)
	denied := authctx.WithPrincipal(context.Background(), authctx.NewPrincipal("user", "user", database.RBACScopeAssigned, map[string]bool{"project:write": true}))
	if err := authorize(denied, builtin.ToolScanSource, nil); err == nil {
		t.Fatal("scan_source allowed without agent:execute")
	}
	allowed := authctx.WithPrincipal(context.Background(), authctx.NewPrincipal("user", "user", database.RBACScopeAssigned, map[string]bool{"agent:execute": true}))
	if err := authorize(allowed, builtin.ToolScanSource, nil); err != nil {
		t.Fatalf("scan_source denied with agent:execute: %v", err)
	}
}
