package sast

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func analyzeFiles(files ...File) Result {
	return Analyze(Input{Files: files})
}

func rulesFor(r Result, path string) map[string]Finding {
	out := map[string]Finding{}
	for _, f := range r.Findings {
		if f.Path == path {
			out[f.RuleID] = f
		}
	}
	return out
}

func hasRule(r Result, path, ruleID string) bool {
	_, ok := rulesFor(r, path)[ruleID]
	return ok
}

func TestScanPathCorpusRedactsAndCoversRules(t *testing.T) {
	result, err := ScanPath(filepath.Join("testdata", "corpus"), Options{})
	if err != nil {
		t.Fatalf("ScanPath: %v", err)
	}
	if result.Truncated || result.FilesTruncated {
		t.Fatalf("corpus unexpectedly truncated: %+v", result.Summary)
	}
	if result.Summary.FilesScanned != 14 {
		t.Fatalf("files scanned = %d, want 14: %+v", result.Summary.FilesScanned, result.Files)
	}
	if result.Summary.FilesSkipped != 2 {
		t.Fatalf("files skipped = %d, want 2 excluded dirs: %+v", result.Summary.FilesSkipped, result.SkippedFiles)
	}
	if result.Summary.SkipReasons[SkipExcludedDir] != 2 {
		t.Fatalf("excluded dir count = %+v", result.Summary.SkipReasons)
	}
	skippedPaths := map[string]bool{}
	for _, s := range result.SkippedFiles {
		skippedPaths[s.Path] = true
		if s.Path == ".ssh" || s.Path == "vendor" {
			if s.Reason != SkipExcludedDir {
				t.Fatalf("excluded dir reason = %+v", s)
			}
		}
	}
	if !skippedPaths[".ssh"] || !skippedPaths["vendor"] {
		t.Fatalf("credential/vendor dirs not reported skipped: %+v", result.SkippedFiles)
	}

	expected := map[string][]string{
		".env":                 {"hardcoded_secret_assignment"},
		"csharp/Controller.cs": {"shell_command_execution"},
		"config/app.yaml":      {"debug_mode_enabled", "tls_verification_disabled"},
		"docker/Dockerfile":    {"container_runs_as_root", "docker_add_remote_url", "remote_script_pipe"},
		"go/server.go":         {"dynamic_url_fetch", "sql_string_interpolation", "tainted_sql_query"},
		"java/App.java":        {"shell_command_execution", "sql_string_interpolation", "weak_hash_algorithm"},
		"javascript/app.js":    {"dom_xss_sink", "dynamic_code_execution", "dynamic_url_fetch", "hardcoded_secret_assignment", "sql_string_interpolation", "unsafe_redirect", "weak_hash_algorithm"},
		"php/index.php":        {"hardcoded_secret_assignment", "shell_command_execution", "unsafe_deserialization"},
		"python/app.py":        {"hardcoded_secret_assignment", "shell_command_execution", "sql_string_interpolation", "tainted_file_path", "unsafe_deserialization", "weak_hash_algorithm"},
		"python/benign.py":     {},
		"ruby/app.rb":          {"dynamic_code_execution", "tainted_file_path"},
		"shell/deploy.sh":      {"remote_script_pipe"},
		"terraform/main.tf":    {"public_ingress_rule", "public_storage_acl"},
		"yaml/deployment.yaml": {"k8s_host_path_mount", "k8s_privileged_container"},
	}
	if len(expected) != result.Summary.FilesScanned {
		t.Fatalf("fixture expectation table has %d entries for %d scanned files", len(expected), result.Summary.FilesScanned)
	}
	for p, want := range expected {
		gotMap := rulesFor(result, p)
		got := make([]string, 0, len(gotMap))
		for id := range gotMap {
			got = append(got, id)
		}
		if len(got) != len(want) {
			t.Errorf("%s rules = %v, want %v", p, got, want)
			continue
		}
		for _, id := range want {
			if _, ok := gotMap[id]; !ok {
				t.Errorf("%s missing rule %s (got %v)", p, id, got)
			}
		}
	}
	if got := len(rulesFor(result, "python/benign.py")); got != 0 {
		t.Fatalf("benign fixture produced %d leads: %+v", got, rulesFor(result, "python/benign.py"))
	}
	// k8s fixture has two distinct privileged/host-namespace matches.
	if got := len(rulesFor(result, "yaml/deployment.yaml")) + countRule(result, "yaml/deployment.yaml", "k8s_privileged_container") - 1; got != 3 {
		t.Fatalf("expected 3 yaml leads (hostNetwork + privileged + hostPath), got %d: %+v", got, rulesFor(result, "yaml/deployment.yaml"))
	}

	// Taint-lite evidence: source line/kind present and points at the assignment.
	goSQL, ok := rulesFor(result, "go/server.go")["tainted_sql_query"]
	if !ok || goSQL.Source == nil {
		t.Fatalf("go tainted_sql_query missing source: %+v", goSQL)
	}
	if goSQL.Source.Kind != "request_data" || goSQL.Source.Line != 9 || goSQL.Source.Line >= goSQL.Line || goSQL.Source.Excerpt == "" {
		t.Fatalf("unexpected go taint source: %+v (finding line %d)", goSQL.Source, goSQL.Line)
	}
	pyShell := rulesFor(result, "python/app.py")["shell_command_execution"]
	if pyShell.Source == nil || pyShell.Source.Kind != "request_data" || pyShell.Source.Line == 0 {
		t.Fatalf("python shell lead missing source: %+v", pyShell)
	}
	pyOpen := rulesFor(result, "python/app.py")["tainted_file_path"]
	if pyOpen.Source == nil || pyOpen.Source.Line >= pyOpen.Line {
		t.Fatalf("python tainted_file_path missing source: %+v", pyOpen)
	}

	// Every lead is bounded, closed-vocabulary and has a matching catalog entry.
	catalog := map[string]RuleInfo{}
	prev := ""
	for _, info := range result.RuleCatalog {
		if info.ID <= prev {
			t.Fatalf("rule catalog not sorted: %q after %q", info.ID, prev)
		}
		prev = info.ID
		if info.Title == "" || info.Category == "" || info.Confidence == "" || info.Recommendation == "" {
			t.Fatalf("incomplete rule info: %+v", info)
		}
		catalog[info.ID] = info
	}
	for _, f := range result.Findings {
		if _, ok := catalog[f.RuleID]; !ok {
			t.Fatalf("lead %s has no rule catalog entry", f.RuleID)
		}
		if f.Category == CategorySecrets && f.Excerpt != "" {
			t.Fatalf("secret lead leaked excerpt: %+v", f)
		}
		if len(f.Excerpt) > 0 && len([]rune(f.Excerpt)) > MaxExcerptRunes+3 {
			t.Fatalf("excerpt too long: %d runes", len([]rune(f.Excerpt)))
		}
		switch f.Confidence {
		case ConfidenceHigh, ConfidenceMedium, ConfidenceLow:
		default:
			t.Fatalf("unknown confidence %q", f.Confidence)
		}
		if f.Source != nil {
			if f.Source.Line <= 0 || f.Source.Line >= f.Line {
				t.Fatalf("invalid source location: %+v finding line %d", f.Source, f.Line)
			}
		}
	}
	if result.Summary.Leads != len(result.Findings) {
		t.Fatalf("summary leads %d != findings %d", result.Summary.Leads, len(result.Findings))
	}
	if result.Summary.BytesScanned <= 0 || result.Summary.ByLanguage["python"] != 2 || result.Summary.ByLanguage["yaml"] != 2 {
		t.Fatalf("unexpected summary: %+v", result.Summary)
	}
	if result.Summary.ByCategory[CategorySecrets] == 0 || result.Summary.ByCategory[CategoryMisconfiguration] == 0 || result.Summary.ByCategory[CategorySSRF] == 0 {
		t.Fatalf("category counts missing: %+v", result.Summary.ByCategory)
	}

	// Output JSON must never contain fixture secrets or excluded content.
	raw, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"s3cr3t-value-987654", "prodvalue123456", "PRIVATE KEY MATERIAL", "vendor/lib/bad.py", ".ssh/id_rsa"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("scan output leaked %q:\n%s", secret, raw)
		}
	}

	// Deterministic output across repeated scans.
	again, err := ScanPath(filepath.Join("testdata", "corpus"), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(result, again) {
		t.Fatal("ScanPath output is not deterministic")
	}
}

func countRule(r Result, path, ruleID string) int {
	n := 0
	for _, f := range r.Findings {
		if f.Path == path && f.RuleID == ruleID {
			n++
		}
	}
	return n
}

func TestRuleCatalogCoversNewAndKnownRules(t *testing.T) {
	// Build provider-shaped fake keys at runtime so secret scanners do not
	// treat the test fixture as a committed credential.
	googleKey := "AIza" + strings.Repeat("A1b2C", 7)
	cases := []struct {
		name     string
		path     string
		content  string
		want     string
		wantNone bool
		lacks    string
	}{
		{"weak tls config", "conf/tls.yaml", "min_version: TLSv1.0\n", "weak_tls_protocol", false, ""},
		{"go weak tls min", "main.go", `http.Server{TLSConfig: &tls.Config{MinVersion: tls.VersionTLS10}}`, "weak_tls_protocol", false, ""},
		{"nosql find", "app.js", `db.users.find({ name: req.query.name })`, "nosql_query_injection", false, ""},
		{"nosql where", "app.js", `db.users.$where("this.name == " + input)`, "nosql_query_injection", false, ""},
		{"ldap filter", "auth.js", `ldap.search(base, "uid=" + req.query.user)`, "ldap_injection", false, ""},
		{"csrf exempt", "views.py", "@csrf_exempt\ndef view(request): pass\n", "csrf_protection_disabled", false, ""},
		{"csrf disabled spring", "Security.java", "http.csrf().disable();", "csrf_protection_disabled", false, ""},
		{"unsafe redirect", "app.py", `return redirect(request.args.get("next"))`, "unsafe_redirect", false, ""},
		{"public ingress", "main.tf", `cidr_blocks = ["0.0.0.0/0"]`, "public_ingress_rule", false, ""},
		{"public acl", "main.tf", `acl = "public-read"`, "public_storage_acl", false, ""},
		{"public policy", "policy.json", `{"principal": "*", "effect": "allow"}`, "public_storage_acl", false, ""},
		{"hostPath", "pod.yaml", "      hostPath:\n        path: /var/run\n", "k8s_host_path_mount", false, ""},
		{"jwt verify disabled", "auth.py", `options = {"verify_signature": False}`, "jwt_verification_disabled", false, ""},
		{"null algorithm", "auth.js", `jwt.verify(token, key, { algorithms: ["none"] })`, "jwt_verification_disabled", false, ""},
		{"cors wildcard", "server.py", `allow_origins = ["*"]`, "cors_wildcard", false, ""},
		{"yaml wildcard cors", "app.yaml", `allowed_origins: ["*"]`, "cors_wildcard", false, ""},
		{"debug mode", "app.py", `app.run(host="0.0.0.0", debug=True)`, "debug_mode_enabled", false, ""},
		{"dynamic template", "views.py", `render_template_string("<p>" + name + "</p>")`, "template_dynamic_parse", false, ""},
		{"template safe", "views.html.py", `return render_template_string("<p>{{ name }}</p>")`, "", false, "template_dynamic_parse"},
		{"template unescaped", "view.html.py", `{{ body | safe }}`, "template_unescaped_output", false, ""},
		{"ecb mode", "cipher.py", `cipher = AES.new(key, AES.MODE_ECB)`, "insecure_cipher_or_mode", false, ""},
		{"des cipher", "Cipher.java", `Cipher.getInstance("DESede");`, "insecure_cipher_or_mode", false, ""},
		{"md5 hash", "hash.js", `crypto.createHash("md5").update(x)`, "weak_hash_algorithm", false, ""},
		{"credential url", "db.py", `dsn = "postgres://admin:topsecret99@db.example.test/app"`, "credential_url", false, ""},
		{"aws key", "deploy.py", `key = "AKIA` + `IOSFODNN7EXAMPLE"`, "aws_access_key_id", false, ""},
		{"slack token", "bot.js", `const token = "xoxb-` + `1234567890-abcdefghij";`, "slack_token", false, ""},
		{"google key", "maps.js", `const key = "` + googleKey + `";`, "google_api_key", false, ""},
		{"stripe key", "pay.py", `stripe_key = "sk_live_` + `1234567890abcdefghij"`, "stripe_secret_key", false, ""},
		{"private key", "key.py", `-----BEGIN RSA ` + `PRIVATE KEY-----`, "private_key_block", false, ""},
		{"unquoted env secret", ".env", `DB_PASSWORD=supersecretvalue`, "hardcoded_secret_assignment", false, ""},
		{"yaml unquoted secret", "config.yaml", `password: supersecretvalue`, "hardcoded_secret_assignment", false, ""},
		{"placeholder env", ".env", `DB_PASSWORD=${DB_PASSWORD}`, "", true, ""},
		{"placeholder literal", "config.py", `password = "changeme123456"`, "", true, ""},
		{"short secret", "config.py", `password = "abc"`, "", true, ""},
		{"safe yaml load", "app.py", `data = yaml.load(raw, Loader=yaml.SafeLoader)`, "", false, "unsafe_deserialization"},
		{"safe subprocess", "app.py", `subprocess.run(["ls", "-l"], check=False)`, "", false, "shell_command_execution"},
		{"parameterized sql", "app.py", `cursor.execute("SELECT * FROM users WHERE id = %s", (uid,))`, "", false, "sql_string_interpolation"},
		{"safe format args", "app.py", `logging.info("SELECT count %s", count)`, "", false, "sql_string_interpolation"},
		{"go sprintf sql", "main.go", `q := fmt.Sprintf("SELECT * FROM users WHERE id = %d", id)`, "sql_string_interpolation", false, ""},
		{"python percent format", "app.py", `q = "SELECT * FROM users WHERE name = '%s'" % name`, "sql_string_interpolation", false, ""},
		{"js template sql", "app.js", "db.query(`SELECT * FROM users WHERE id = ${id}`)", "sql_string_interpolation", false, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := analyzeFiles(File{Path: tc.path, Content: tc.content})
			if tc.want != "" && !hasRule(r, tc.path, tc.want) {
				t.Fatalf("expected %s, got %+v", tc.want, r.Findings)
			}
			if tc.wantNone && len(r.Findings) != 0 {
				t.Fatalf("expected no leads, got %+v", r.Findings)
			}
			if tc.lacks != "" && hasRule(r, tc.path, tc.lacks) {
				t.Fatalf("did not expect %s, got %+v", tc.lacks, r.Findings)
			}
		})
	}
}

func TestTaintLitePropagationSanitizationAndSources(t *testing.T) {
	// Propagation across assignments, sanitizer clears taint, and a fresh
	// non-controlled value clears previous taint.
	py := analyzeFiles(File{Path: "app.py", Content: strings.Join([]string{
		`def view(request):`,
		`    raw = request.args["cmd"]`,
		`    alias = raw`,
		`    os.system(alias)`,
		`    safe = int(raw)`,
		`    os.system(safe)`,
		`    other = request.form["x"]`,
		`    other = "constant"`,
		`    os.system(other)`,
		`    from_location = input()`,
		`    db.Query(from_location)`,
	}, "\n")})
	if countRule(py, "app.py", "shell_command_execution") != 3 {
		// Direct shell rule still matches all three os.system calls; only the
		// tainted one carries Source.
		t.Fatalf("direct matches changed: %+v", py.Findings)
	}
	shells := []Finding{}
	for _, f := range py.Findings {
		if f.RuleID == "shell_command_execution" {
			shells = append(shells, f)
		}
	}
	if shells[0].Source == nil || shells[0].Source.Line != 2 || shells[0].Source.Kind != "request_data" {
		t.Fatalf("propagated source wrong: %+v", shells[0].Source)
	}
	if shells[1].Source != nil || shells[2].Source != nil {
		t.Fatalf("sanitized/reassigned values must not carry source: %+v", shells)
	}
	// Python input() is marked untrusted_input and tainted SQL query appears.
	sql := rulesFor(py, "app.py")["tainted_sql_query"]
	if sql.Source == nil || sql.Source.Kind != "untrusted_input" || sql.Source.Line != 10 {
		t.Fatalf("untrusted_input source wrong: %+v", sql)
	}

	// Statically typed declarations (Java/C#) and Go `var name Type = ...`.
	java := analyzeFiles(File{Path: "App.java", Content: strings.Join([]string{
		`public void handle(HttpServletRequest request) {`,
		`    String q = request.getParameter("q");`,
		`    System.out.println(q);`,
		`    db.Query(q);`,
		`}`,
	}, "\n")})
	jlead := rulesFor(java, "App.java")["tainted_sql_query"]
	if jlead.Source == nil || jlead.Source.Line != 2 {
		t.Fatalf("typed assignment taint missing: %+v", java.Findings)
	}

	goRes := analyzeFiles(File{Path: "main.go", Content: strings.Join([]string{
		`func h(r *http.Request) {`,
		`    var q string = r.URL.Query().Get("q")`,
		`    db.Query(q)`,
		`}`,
	}, "\n")})
	glead := rulesFor(goRes, "main.go")["tainted_sql_query"]
	if glead.Source == nil || glead.Source.Line != 2 {
		t.Fatalf("go var declaration taint missing: %+v", goRes.Findings)
	}

	// URLSearchParams/location sources are labeled untrusted_input.
	js := analyzeFiles(File{Path: "app.js", Content: strings.Join([]string{
		`const params = new URLSearchParams(location.search);`,
		`const target = params.get("next");`,
		`fetch(target);`,
	}, "\n")})
	jsLead := rulesFor(js, "app.js")["dynamic_url_fetch"]
	if jsLead.Source == nil || jsLead.Source.Kind != "untrusted_input" || jsLead.Source.Line != 1 {
		t.Fatalf("js untrusted source wrong: %+v", js.Findings)
	}
}

func TestExcerptRedactionAndSecretRules(t *testing.T) {
	sec := "s3cr3t-value-987654"
	token := "ghp_" + strings.Repeat("A", 36)
	content := strings.Join([]string{
		`eval("x") // password = "` + sec + `"`,
		`fetch("https://user:` + sec + `@api.example.test/" + path)`,
		`const password = "` + sec + `"`,
		`const gh = "` + token + `"`,
		`db.raw("SELECT * FROM t WHERE k = '" + input + "'") // Authorization: Bearer ` + strings.Repeat("Z", 32),
	}, "\n")
	r := analyzeFiles(File{Path: "leak.js", Content: content})
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{sec, token, strings.Repeat("Z", 32)} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("result leaked %q:\n%s", secret, raw)
		}
	}
	for _, f := range r.Findings {
		if f.Category == CategorySecrets && f.Excerpt != "" {
			t.Fatalf("secret rule returned excerpt: %+v", f)
		}
		if f.RuleID == "dynamic_code_execution" && !strings.Contains(f.Excerpt, "[redacted]") {
			t.Fatalf("non-secret excerpt was not redacted: %+v", f)
		}
		if f.RuleID == "dynamic_url_fetch" && !strings.Contains(f.Excerpt, "[redacted]@") {
			t.Fatalf("credential URL not redacted: %+v", f)
		}
	}
	// Direct sanitization helper masks control characters and bounds length.
	dirty := sanitizeExcerpt("line\x00with\tcontrol and password=topsecret999 " + strings.Repeat("x", 300))
	if strings.ContainsAny(dirty, "\x00\t") || strings.Contains(dirty, "topsecret999") {
		t.Fatalf("sanitizeExcerpt failed: %q", dirty)
	}
	if len([]rune(dirty)) > MaxExcerptRunes+3 {
		t.Fatalf("sanitizeExcerpt not bounded: %d", len([]rune(dirty)))
	}
}

func TestScanPathBoundsAndSkips(t *testing.T) {
	root := t.TempDir()
	write := func(rel string, data []byte) {
		t.Helper()
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("a.py", []byte("eval(x)\n"))
	write("big.py", []byte(strings.Repeat("# padding\n", 300)))
	write("binary.py", []byte("eval(x)\x00binary"))
	write("notes.txt", []byte("eval(x)\n"))
	write("node_modules/pkg/bad.js", []byte("eval(x)\n"))
	write(".ssh/id_rsa", []byte("PRIVATE KEY\n"))
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "target.py"), []byte("eval(x)\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "target.py"), filepath.Join(root, "link.py")); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	r, err := ScanPath(root, Options{MaxFiles: 1, MaxFileBytes: 1024})
	if err != nil {
		t.Fatalf("ScanPath: %v", err)
	}
	if !r.Truncated || !r.FilesTruncated {
		t.Fatalf("caps not reported: %+v", r)
	}
	if r.Summary.FilesScanned != 1 || len(r.Files) != 1 {
		t.Fatalf("MaxFiles cap ignored: %+v", r.Files)
	}
	// With only one scanned file, no findings from outside/excluded paths.
	for _, f := range r.Findings {
		if strings.Contains(f.Path, "link.py") || strings.Contains(f.Path, "node_modules") || strings.Contains(f.Path, ".ssh") {
			t.Fatalf("scanned skipped path: %+v", f)
		}
	}

	// Per-file cap, binary skip, unsupported skip and symlink skip without caps.
	r2, err := ScanPath(root, Options{MaxFiles: 100, MaxFileBytes: 1024})
	if err != nil {
		t.Fatal(err)
	}
	if hasRule(r2, "big.py", "dynamic_code_execution") {
		t.Fatalf("oversize file was scanned: %+v", r2.Findings)
	}
	skips := map[string]string{}
	for _, s := range r2.SkippedFiles {
		skips[s.Path] = s.Reason
	}
	if skips["big.py"] != SkipTooLarge || skips["binary.py"] != SkipBinary || skips["notes.txt"] != SkipUnsupported || skips["link.py"] != SkipSymlink {
		t.Fatalf("unexpected skip reasons: %+v", r2.SkippedFiles)
	}
	if skips["node_modules"] != SkipExcludedDir || skips[".ssh"] != SkipExcludedDir {
		t.Fatalf("excluded dirs not skipped: %+v", r2.SkippedFiles)
	}
	if !r2.Truncated {
		t.Fatal("oversize file should set truncated")
	}

	// Total-byte cap stops the walk.
	totalRoot := t.TempDir()
	pad := strings.Repeat("#", 600) + "\n"
	for _, name := range []string{"a.py", "b.py"} {
		if err := os.WriteFile(filepath.Join(totalRoot, name), []byte(pad), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	r3, err := ScanPath(totalRoot, Options{MaxTotalBytes: 1024})
	if err != nil {
		t.Fatal(err)
	}
	if !r3.Truncated || r3.Summary.FilesScanned != 1 || r3.Summary.SkipReasons[SkipCaps] == 0 {
		t.Fatalf("total-byte cap not enforced: %+v", r3)
	}

	// Finding cap applies after scanning.
	findRoot := t.TempDir()
	if err := os.WriteFile(filepath.Join(findRoot, "many.py"), []byte("x = 1\neval(a)\nos.system(b)\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r4, err := ScanPath(findRoot, Options{MaxFindings: 1})
	if err != nil {
		t.Fatal(err)
	}
	if len(r4.Findings) != 1 || !r4.Truncated || r4.Summary.Leads != 1 {
		t.Fatalf("finding cap not enforced: %+v", r4.Findings)
	}

	// Single-file scanning enforces the same file-size cap and rejects symlink roots.
	single, err := ScanPath(filepath.Join(root, "big.py"), Options{MaxFileBytes: 1024})
	if err != nil {
		t.Fatal(err)
	}
	if single.Summary.FilesScanned != 0 || !single.Truncated || single.Summary.SkipReasons[SkipTooLarge] != 1 {
		t.Fatalf("single-file size cap not enforced: %+v", single.Summary)
	}
	if _, err := ScanPath(filepath.Join(root, "link.py"), Options{}); err == nil {
		t.Fatal("symlink root accepted")
	}
	if _, err := ScanPath(filepath.Join(root, "missing.py"), Options{}); err == nil {
		t.Fatal("missing path accepted")
	}

	// Overlong lines are truncated and reported, and still produce bounded leads.
	longRoot := t.TempDir()
	longLine := "eval(" + strings.Repeat(" ", MaxLineBytes+100) + "x)"
	if err := os.WriteFile(filepath.Join(longRoot, "long.py"), []byte(longLine+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r5, err := ScanPath(longRoot, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if !r5.Truncated || len(r5.Findings) == 0 || !hasRule(r5, "long.py", "dynamic_code_execution") {
		t.Fatalf("long line handling wrong: %+v", r5)
	}
	if len(r5.Findings[0].Excerpt) > MaxExcerptRunes+3 {
		t.Fatalf("long-line excerpt not bounded: %d", len(r5.Findings[0].Excerpt))
	}
}

func TestScanUnderConfinesPaths(t *testing.T) {
	root := t.TempDir()
	sub := filepath.Join(root, "sub")
	if err := os.MkdirAll(sub, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "vuln.py"), []byte("eval(x)\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "out.py"), []byte("eval(x)\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "out.py"), filepath.Join(root, "link.py")); err != nil {
		t.Fatal(err)
	}

	r, err := ScanUnder(root, "sub", Options{})
	if err != nil {
		t.Fatalf("ScanUnder sub: %v", err)
	}
	if !hasRule(r, "sub/vuln.py", "dynamic_code_execution") {
		t.Fatalf("expected lead under sub: %+v", r.Findings)
	}
	all, err := ScanUnder(root, "", Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := rulesFor(all, "link.py")["dynamic_code_execution"]; ok {
		t.Fatal("followed symlink during ScanUnder")
	}
	for _, req := range []string{"../etc", "/etc/passwd", "sub/../../escape", "link.py"} {
		if _, err := ScanUnder(root, req, Options{}); err == nil {
			t.Fatalf("ScanUnder accepted %q", req)
		}
	}
	single, err := ScanUnder(root, "sub/../sub/vuln.py", Options{})
	if err != nil {
		t.Fatalf("normalised in-root path rejected: %v", err)
	}
	if !hasRule(single, "sub/vuln.py", "dynamic_code_execution") {
		t.Fatalf("single-file ScanUnder path not rebased: %+v", single.Findings)
	}
	// A symlinked directory component must not redirect the scan outside root.
	outsideDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(outsideDir, "evil.py"), []byte("eval(x)\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(root, "linkeddir")); err != nil {
		t.Fatal(err)
	}
	if _, err := ScanUnder(root, "linkeddir/evil.py", Options{}); err == nil {
		t.Fatal("ScanUnder followed symlinked directory component")
	}
	// Explicitly naming an excluded directory (or a path inside one) must not
	// bypass the credential/vendor/build exclusions.
	credRoot := t.TempDir()
	if err := os.MkdirAll(filepath.Join(credRoot, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(credRoot, ".ssh", "config.py"), []byte("eval(x)\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, req := range []string{".ssh", ".ssh/config.py"} {
		if _, err := ScanUnder(credRoot, req, Options{}); err == nil {
			t.Fatalf("ScanUnder accepted excluded path %q", req)
		}
	}

	for _, bad := range []string{"", "   ", string(filepath.Separator), filepath.Join(root, "link.py"), filepath.Join(root, "sub", "vuln.py")} {
		if _, err := ValidateRoot(bad); err == nil {
			t.Fatalf("ValidateRoot accepted %q", bad)
		}
	}
	if abs, err := ValidateRoot(root); err != nil || abs == "" {
		t.Fatalf("ValidateRoot rejected a valid directory: abs=%q err=%v", abs, err)
	}
}

func TestAnalyzeInMemoryShapeAndCaps(t *testing.T) {
	empty := Analyze(Input{})
	raw, err := json.Marshal(empty)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"files":[]`, `"leads":[]`, `"rule_catalog":[]`, `"skipped_files":[]`} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("empty result missing %s: %s", want, raw)
		}
	}
	if empty.Files == nil || empty.Findings == nil || empty.RuleCatalog == nil || empty.SkippedFiles == nil {
		t.Fatalf("empty result contains nil slices: %+v", empty)
	}

	r := analyzeFiles(
		File{Path: "sub/../clean.py", Content: "print('ok')\n"},
		File{Path: "empty.py", Content: ""},
		File{Path: "readme.md", Content: "# ignored\n"},
		File{Path: "blob.py", Content: "abc\x00def"},
		File{Path: "hit.py", Content: "x=1\neval(data)\n"},
	)
	if r.Summary.FilesScanned != 3 {
		t.Fatalf("scanned = %d, want 3: %+v", r.Summary.FilesScanned, r.Files)
	}
	if r.Summary.FilesSkipped != 2 || r.Summary.SkipReasons[SkipUnsupported] != 1 || r.Summary.SkipReasons[SkipBinary] != 1 {
		t.Fatalf("unexpected skips: %+v", r.Summary.SkipReasons)
	}
	if !hasRule(r, "hit.py", "dynamic_code_execution") || r.Summary.Leads != 1 {
		t.Fatalf("unexpected findings: %+v", r.Findings)
	}
	if r.Files[0].Path != "clean.py" {
		t.Fatalf("path not normalised: %s", r.Files[0].Path)
	}

	// In-memory file cap.
	files := make([]File, MaxFiles+5)
	for i := range files {
		files[i] = File{Path: "f.py", Content: "x = 1\n"}
	}
	capped := Analyze(Input{Files: files})
	if !capped.Truncated || capped.Summary.FilesScanned != MaxFiles {
		t.Fatalf("in-memory file cap not enforced: scanned=%d truncated=%v", capped.Summary.FilesScanned, capped.Truncated)
	}

	// Content over MaxFileBytes is truncated and reported while still counted.
	huge := analyzeFiles(File{Path: "huge.py", Content: "eval(x)\n" + strings.Repeat("#", MaxFileBytes+10)})
	if !huge.Truncated || !huge.FilesTruncated || huge.Files[0].Bytes <= MaxFileBytes {
		t.Fatalf("in-memory size cap not reported: %+v %+v", huge.Summary, huge.Files)
	}
}

func FuzzAnalyze(f *testing.F) {
	f.Add("diff --git a/a.py b/a.py\n")
	f.Add("def h(request):\n    x = request.args['x']\n    os.system(x)\n")
	f.Add("password = \"s3cr3t-value-987654\"\n")
	f.Fuzz(func(t *testing.T, content string) {
		if len(content) > 64*1024 {
			return
		}
		r := Analyze(Input{Files: []File{{Path: "f.py", Content: content}}})
		if r.Summary.Leads != len(r.Findings) || len(r.Findings) > MaxFindings {
			t.Fatalf("invariant broken: leads=%d findings=%d", r.Summary.Leads, len(r.Findings))
		}
		for _, f := range r.Findings {
			if f.Line <= 0 {
				t.Fatalf("non-positive line: %+v", f)
			}
			if f.Category == CategorySecrets && f.Excerpt != "" {
				t.Fatalf("secret excerpt leaked: %+v", f)
			}
			if f.Source != nil && (f.Source.Line <= 0 || f.Source.Line >= f.Line) {
				t.Fatalf("bad source line: %+v finding %+v", f.Source, f)
			}
		}
	})
}
