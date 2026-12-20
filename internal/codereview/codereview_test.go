package codereview

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestAnalyzeReviewsAddedLinesOnlyWithLineNumbers(t *testing.T) {
	secretValue := "s3cr3t-value-987654"
	diff := strings.Join([]string{
		"diff --git a/app.py b/app.py",
		"index 1111111..2222222 100644",
		"--- a/app.py",
		"+++ b/app.py",
		"@@ -1,3 +1,6 @@",
		" import os",
		"-cursor.execute(\"SELECT * FROM users WHERE id = \" + old_id)",
		"-password = \"" + secretValue + "\"",
		"+def login(request):",
		"+    cursor.execute(\"SELECT * FROM users WHERE id = \" + request.args[\"id\"])",
		"+    return cursor",
		"+",
		"+password = \"" + secretValue + "\"",
	}, "\n")

	result := Analyze(Input{Diff: diff})
	if result.HunksParsed != 1 || result.AddedLines != 5 || result.RemovedLines != 2 {
		t.Fatalf("unexpected parse metadata: %+v", result)
	}
	if len(result.Files) != 1 {
		t.Fatalf("files = %+v", result.Files)
	}
	file := result.Files[0]
	if file.Path != "app.py" || file.AddedLines != 5 || file.RemovedLines != 2 || file.Leads != 2 {
		t.Fatalf("file summary = %+v", file)
	}

	byRule := map[string]Finding{}
	for _, f := range result.Findings {
		byRule[f.RuleID] = f
	}
	sql, ok := byRule["sql_string_interpolation"]
	if !ok || sql.Path != "app.py" || sql.Line != 3 || sql.Category != CategoryInjection || sql.Confidence != ConfidenceMedium {
		t.Fatalf("sql finding = %+v", sql)
	}
	if sql.Excerpt == "" || !strings.Contains(sql.Excerpt, "SELECT") {
		t.Fatalf("sql excerpt = %q", sql.Excerpt)
	}
	secret, ok := byRule["hardcoded_secret_assignment"]
	if !ok || secret.Line != 6 || secret.Category != CategorySecrets || secret.Excerpt != "" {
		t.Fatalf("secret finding = %+v", secret)
	}
	if len(result.Findings) != 2 {
		t.Fatalf("removed lines must not produce findings: %+v", result.Findings)
	}
	if len(result.RuleCatalog) != 2 {
		t.Fatalf("rule catalog = %+v", result.RuleCatalog)
	}
	if result.RuleCatalog[0].ID != "hardcoded_secret_assignment" || result.RuleCatalog[0].Recommendation == "" {
		t.Fatalf("catalog not sorted or missing recommendation: %+v", result.RuleCatalog)
	}

	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), secretValue) {
		t.Fatalf("result leaked secret value: %s", encoded)
	}
}

func TestRuleCatalogCoversExpectedAntiPatterns(t *testing.T) {
	cases := []struct {
		line string
		rule string
	}{
		{`-----BEGIN RSA ` + `PRIVATE KEY-----`, "private_key_block"},
		{`key := "AKIA" + "Q7Z2M4N6P8R0T2V4"`, ""}, // split literal does not match a contiguous key
		{`aws = "AKIA` + `Q7Z2M4N6P8R0T2V4"`, "aws_access_key_id"},
		{`token = "ghp_` + strings.Repeat("a1B2", 9) + `"`, "github_token"},
		{`url = "https://admin:super-secret@db.example.test/app"`, "credential_url"},
		{`db.query("SELECT * FROM users WHERE id = " + userID)`, "sql_string_interpolation"},
		{"db.query(`SELECT * FROM users WHERE id = ${id}`)", "sql_string_interpolation"},
		{`subprocess.run(cmd, shell=True)`, "shell_command_execution"},
		{`child_process.exec("ls " + dir)`, "shell_command_execution"},
		{`eval(userInput)`, "dynamic_code_execution"},
		{`el.innerHTML = userInput;`, "dom_xss_sink"},
		{`<div dangerouslySetInnerHTML={{__html: data}} />`, "dom_xss_sink"},
		{`{{ value|safe }}`, "template_unescaped_output"},
		{`digest = hashlib.md5(data).hexdigest()`, "weak_hash_algorithm"},
		{`cipher = AES.new(key, AES.MODE_ECB)`, "insecure_cipher_or_mode"},
		{`client = InsecureSkipVerify: true`, "tls_verification_disabled"},
		{`requests.get(url, verify=False)`, "tls_verification_disabled"},
		{`w.Header().Set("Access-Control-Allow-Origin", "*")`, "cors_wildcard"},
		{`app.run(debug=True)`, "debug_mode_enabled"},
		{`data = pickle.loads(blob)`, "unsafe_deserialization"},
		{`doc = yaml.load(raw, Loader=yaml.SafeLoader)`, ""},
		{`resp = requests.get(user_url)`, "dynamic_url_fetch"},
		{`resp = requests.get("https://example.com/static")`, ""},
		{"fetch(`/api/${id}`)", "dynamic_url_fetch"},
		{`data = open(request.args["file"]).read()`, "dynamic_file_path"},
		{`password = "your_password_here"`, ""},
		{`password = "s3cr3t-value-987654"`, "hardcoded_secret_assignment"},
		{`el.innerHTML = "<b>static</b>";`, ""},
	}
	for _, tc := range cases {
		m := map[string]bool{}
		for _, r := range rules {
			if r.match(tc.line) {
				m[r.info.ID] = true
			}
		}
		if tc.rule == "" {
			if len(m) > 0 {
				t.Errorf("line %q unexpectedly matched %v", tc.line, m)
			}
			continue
		}
		if !m[tc.rule] {
			t.Errorf("line %q did not match %q (matched %v)", tc.line, tc.rule, m)
		}
	}
}

func TestAnalyzeMultipleFilesBinaryAndPathPrefixes(t *testing.T) {
	diff := strings.Join([]string{
		"diff --git a/a/app.go b/a/app.go",
		"--- a/a/app.go",
		"+++ b/a/app.go",
		"@@ -10,2 +10,3 @@ func handler(w http.ResponseWriter) {",
		" \tctx := r.Context()",
		"-old()",
		"+\tclient := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}",
		"+\t_ = ctx",
		"diff --git a/img/logo.png b/img/logo.png",
		"Binary files a/img/logo.png and b/img/logo.png differ",
		"diff --git a/notes.txt b/notes.txt",
		"--- a/notes.txt",
		"+++ b/notes.txt",
		"@@ -1 +1 @@",
		"-hello",
		"+world",
	}, "\n")

	result := Analyze(Input{Diff: diff})
	if result.HunksParsed != 2 {
		t.Fatalf("hunks parsed = %d", result.HunksParsed)
	}
	if len(result.Files) != 3 {
		t.Fatalf("files = %+v", result.Files)
	}
	files := map[string]FileSummary{}
	for _, f := range result.Files {
		files[f.Path] = f
	}
	if files["a/app.go"].AddedLines != 2 || files["a/app.go"].RemovedLines != 1 {
		t.Fatalf("a/app.go summary = %+v", files["a/app.go"])
	}
	if !files["img/logo.png"].Binary {
		t.Fatalf("binary summary = %+v", files["img/logo.png"])
	}
	if len(result.Findings) != 1 {
		t.Fatalf("findings = %+v", result.Findings)
	}
	finding := result.Findings[0]
	if finding.RuleID != "tls_verification_disabled" || finding.Path != "a/app.go" || finding.Line != 11 {
		t.Fatalf("finding = %+v", finding)
	}
}

func TestAnalyzeExcerptRedactionAndEmptyShape(t *testing.T) {
	secret := "query-secret-12345"
	diff := "diff --git a/x.js b/x.js\n--- a/x.js\n+++ b/x.js\n@@ -0,0 +1,5 @@\n" +
		"+" + "fetch(\"https://api.example.test/items?token=" + secret + "\" + path)\n" +
		"+" + "const jwt = \"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlLXZhbHVl\";\n" +
		"+" + "\x00\n" + "+ok()\n+done()\n"
	result := Analyze(Input{Diff: diff})
	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), secret) || strings.Contains(string(encoded), "c2lnbmF0dXJlLXZhbHVl") {
		t.Fatalf("result leaked excerpt secret: %s", encoded)
	}
	for _, f := range result.Findings {
		if f.RuleID == "dynamic_url_fetch" && f.Excerpt == "" {
			t.Fatalf("expected redacted excerpt for dynamic_url_fetch: %+v", f)
		}
		if f.RuleID == "dynamic_url_fetch" && strings.Contains(f.Excerpt, secret) {
			t.Fatalf("excerpt leaked secret: %+v", f)
		}
	}

	empty := Analyze(Input{})
	raw, err := json.Marshal(empty)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"files":[]`, `"leads":[]`, `"rule_catalog":[]`} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("empty result missing %s: %s", want, raw)
		}
	}
}

func TestAnalyzeCapsAndDeterminism(t *testing.T) {
	var sb strings.Builder
	sb.WriteString("diff --git a/big.txt b/big.txt\n--- a/big.txt\n+++ b/big.txt\n@@ -0,0 +1,201 @@\n")
	for i := 0; i < 201; i++ {
		sb.WriteString("+eval(userInput)\n")
	}
	result := Analyze(Input{Diff: sb.String()})
	if !result.Truncated || len(result.Findings) != maxFindings {
		t.Fatalf("findings cap: truncated=%v findings=%d", result.Truncated, len(result.Findings))
	}
	if result.Findings[0].Line != 1 || result.Findings[len(result.Findings)-1].Line != maxFindings {
		t.Fatalf("line numbers after cap = first %d last %d", result.Findings[0].Line, result.Findings[len(result.Findings)-1].Line)
	}

	longLine := "diff --git a/long.go b/long.go\n--- a/long.go\n+++ b/long.go\n@@ -0,0 +1 @@\n+" +
		strings.Repeat("x", maxLineScanBytes+10) + "eval(x)\n"
	longResult := Analyze(Input{Diff: longLine})
	if !longResult.Truncated || len(longResult.Findings) != 0 {
		t.Fatalf("overlong line should be truncated before matching: %+v", longResult)
	}

	big := "diff --git a/q.sql b/q.sql\n--- a/q.sql\n+++ b/q.sql\n@@ -0,0 +1 @@\n+SELECT * FROM t WHERE id = \" + id\n" +
		strings.Repeat(" ", MaxDiffBytes)
	capped := Analyze(Input{Diff: big})
	if !capped.DiffTruncated || capped.DiffScannedBytes != MaxDiffBytes {
		t.Fatalf("diff cap metadata = %+v", capped)
	}

	diff := "diff --git a/z.go b/z.go\n--- a/z.go\n+++ b/z.go\n@@ -0,0 +1,2 @@\n+eval(x)\n+md5(data)\n"
	first := Analyze(Input{Diff: diff})
	second := Analyze(Input{Diff: diff})
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("Analyze is not deterministic:\n%+v\n%+v", first, second)
	}
	if len(first.Findings) < 2 {
		t.Fatalf("expected findings for deterministic sample: %+v", first.Findings)
	}
}

func TestMalformedAndNonDiffInput(t *testing.T) {
	result := Analyze(Input{Diff: "not a diff\njust prose\n"})
	if result.HunksParsed != 0 || len(result.Files) != 0 || len(result.Findings) != 0 {
		t.Fatalf("unexpected result for non-diff input: %+v", result)
	}
	// A truncated hunk must not panic or consume header lines twice.
	malformed := "diff --git a/x.py b/x.py\n--- a/x.py\n+++ b/x.py\n@@ -1,5 +1,5 @@\n+eval(x)\n"
	result = Analyze(Input{Diff: malformed})
	if result.HunksParsed != 1 || len(result.Findings) != 1 {
		t.Fatalf("malformed hunk result: %+v", result)
	}
}
