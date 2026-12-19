package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kestrel/internal/clierr"
)

func newSASTCLIDir(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	write := func(rel, content string) {
		t.Helper()
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("app.py", "import os\npassword = \"s3cr3t-value-987654\"\neval(user)\n")
	write("sub/vuln.py", "eval(data)\n")
	write(".ssh/id_rsa.py", "eval(key)\n")
	return root
}

func TestRunSASTCommandScansDirectoryAndJSON(t *testing.T) {
	root := newSASTCLIDir(t)
	var out bytes.Buffer
	if err := runSASTCommand(&out, nil, sastCommandOptions{Path: root, JSON: true}); err != nil {
		t.Fatalf("runSASTCommand: %v", err)
	}
	var res sastCommandResult
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatalf("decode: %v\n%s", err, out.String())
	}
	if res.Provenance != "local_filesystem_scan" || !res.MachineObserved || !res.RepositoryAccessed || res.NetworkRequestMade || res.CodeExecuted || res.FilesystemWritten {
		t.Fatalf("unexpected provenance flags: %+v", res)
	}
	if res.Input != "path" || !strings.HasPrefix(res.Path, "/") {
		t.Fatalf("unexpected input/path: %q %q", res.Input, res.Path)
	}
	if res.Summary.FilesScanned != 2 {
		t.Fatalf("files scanned = %d, want 2 (excluded .ssh must be skipped): %+v", res.Summary.FilesScanned, res.Files)
	}
	if len(res.Leads) == 0 || len(res.Notes) == 0 {
		t.Fatalf("missing leads or notes: %+v", res)
	}
	secretFound := false
	for _, lead := range res.Leads {
		if lead.Path == ".ssh/id_rsa.py" || strings.HasPrefix(lead.Path, "/") {
			t.Fatalf("unexpected lease path: %q", lead.Path)
		}
		if lead.RuleID == "hardcoded_secret_assignment" {
			secretFound = true
			if lead.Excerpt != "" {
				t.Fatalf("secret lead excerpt must be omitted: %q", lead.Excerpt)
			}
		}
	}
	if !secretFound {
		t.Fatalf("secret assignment lead missing: %+v", res.Leads)
	}
	if strings.Contains(out.String(), "s3cr3t-value-987654") {
		t.Fatalf("JSON output leaked secret:\n%s", out.String())
	}

	// Text output is concise and carries the honest-lead footer.
	out.Reset()
	if err := runSASTCommand(&out, nil, sastCommandOptions{Path: root}); err != nil {
		t.Fatalf("text command: %v", err)
	}
	text := out.String()
	if !strings.Contains(text, "dynamic_code_execution") || !strings.Contains(text, "review heuristics, not findings") {
		t.Fatalf("text output missing lead or caveat:\n%s", text)
	}
	if strings.Contains(text, "s3cr3t-value-987654") {
		t.Fatalf("text output leaked secret:\n%s", text)
	}
}

func TestRunSASTCommandScansSingleFileAndStdin(t *testing.T) {
	root := newSASTCLIDir(t)
	single := filepath.Join(root, "sub", "vuln.py")

	var out bytes.Buffer
	if err := runSASTCommand(&out, nil, sastCommandOptions{Path: single, JSON: true}); err != nil {
		t.Fatalf("single file: %v", err)
	}
	var res sastCommandResult
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if res.Path != "vuln.py" || res.Summary.FilesScanned != 1 || len(res.Leads) == 0 {
		t.Fatalf("unexpected single-file result: %+v", res)
	}

	out.Reset()
	password := "s3cr3t-value-987654"
	input := "password = \"" + password + "\"\neval(user)\n"
	if err := runSASTCommand(&out, strings.NewReader(input), sastCommandOptions{Stdin: true, Name: "app.py", JSON: true}); err != nil {
		t.Fatalf("stdin: %v", err)
	}
	var stdinRes sastCommandResult
	if err := json.Unmarshal(out.Bytes(), &stdinRes); err != nil {
		t.Fatal(err)
	}
	if stdinRes.Provenance != "stdin_single_file" || stdinRes.Input != "stdin" || stdinRes.RepositoryAccessed || stdinRes.Path != "app.py" {
		t.Fatalf("unexpected stdin provenance: %+v", stdinRes)
	}
	if len(stdinRes.Leads) == 0 || strings.Contains(out.String(), password) {
		t.Fatalf("unexpected stdin leads or secret leak: %+v\n%s", stdinRes.Leads, out.String())
	}

	// Path '-' is equivalent to -sast-stdin.
	out.Reset()
	if err := runSASTCommand(&out, strings.NewReader("eval(x)\n"), sastCommandOptions{Path: "-", Name: "x.js"}); err != nil {
		t.Fatalf("dash stdin: %v", err)
	}
	if !strings.Contains(out.String(), "dynamic_code_execution") {
		t.Fatalf("dash stdin output missing lead:\n%s", out.String())
	}
}

func TestRunSASTCommandUsageErrorsExitCode2(t *testing.T) {
	root := newSASTCLIDir(t)
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(root, link); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(t.TempDir(), "missing")
	cases := []sastCommandOptions{
		{},
		{Path: "   "},
		{Path: missing},
		{Path: "/"},
		{Path: link},
		{Path: root, MaxFindings: -1},
		{Path: root, MaxFindings: 501},
		{Path: root, Stdin: true},
		{Stdin: true},
		{Stdin: true, Name: "notes.txt"},
		{Stdin: true, Name: "../app.py"},
		{Stdin: true, Name: "bad\x00.py"},
		{Path: "a", Stdin: true, Name: "app.py"},
	}
	for _, opts := range cases {
		var out bytes.Buffer
		err := runSASTCommand(&out, strings.NewReader("eval(x)\n"), opts)
		if err == nil {
			t.Fatalf("options %+v accepted; output:\n%s", opts, out.String())
		}
		if code := clierr.CodeOf(err); code != clierr.CodeUsage {
			t.Fatalf("options %+v code = %v, want usage; err=%v", opts, code, err)
		}
	}

	// Oversized stdin is refused with a usage error.
	var out bytes.Buffer
	big := strings.NewReader(strings.Repeat("a", 1<<20+1))
	if err := runSASTCommand(&out, big, sastCommandOptions{Stdin: true, Name: "app.py"}); err == nil || clierr.CodeOf(err) != clierr.CodeUsage {
		t.Fatalf("oversized stdin err = %v, want usage error", err)
	}
}

func TestRunSASTCommandHonorsMaxFindings(t *testing.T) {
	root := t.TempDir()
	var b strings.Builder
	for i := 0; i < 30; i++ {
		b.WriteString("eval(x)\n")
	}
	if err := os.WriteFile(filepath.Join(root, "many.py"), []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := runSASTCommand(&out, nil, sastCommandOptions{Path: root, MaxFindings: 2, JSON: true}); err != nil {
		t.Fatal(err)
	}
	var res sastCommandResult
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if len(res.Leads) != 2 || !res.Truncated {
		t.Fatalf("leads = %d, truncated = %v; want 2 leads and truncated", len(res.Leads), res.Truncated)
	}
}
