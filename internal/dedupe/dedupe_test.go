package dedupe

import (
	"encoding/json"
	"errors"
	"testing"
)

func TestAnalyzeClustersExactAndNearDuplicates(t *testing.T) {
	findings := []Finding{
		{
			ID:           "f1",
			Title:        "SQL injection in /api/login username parameter",
			Type:         "sqli",
			CWE:          "CWE-89",
			Target:       "https://app.example.test/api/login",
			Evidence:     "POST /api/login\nuser=admin' OR 1=1--\nHTTP/1.1 200 OK\n{\"role\":\"admin\"}",
			Reproduction: "1. POST the payload. 2. Observe the admin session.",
			Severity:     "high",
		},
		{
			// A paraphrase of f1: same weakness, same target, overlapping evidence.
			ID:           "f2",
			Title:        "Authentication bypass via SQL injection in the login username field",
			Type:         "sqli",
			CWE:          "CWE-89",
			Target:       "https://app.example.test/api/login",
			Evidence:     "POST /api/login with user=admin' OR 1=1-- returns HTTP/1.1 200 OK and a role admin session",
			Reproduction: "POST the payload to the username field and observe the admin session",
			Severity:     "critical",
		},
		{
			// A distinct issue: different weakness, different target.
			ID:       "f3",
			Title:    "Missing security headers on the marketing site",
			Type:     "misconfig",
			CWE:      "CWE-693",
			Target:   "https://www.example.test/",
			Evidence: "GET / -> no Content-Security-Policy header",
			Severity: "low",
		},
	}

	res := Analyze(findings, Options{})
	if res.Findings != 3 {
		t.Fatalf("Findings = %d, want 3", res.Findings)
	}
	if len(res.Clusters) != 1 {
		t.Fatalf("clusters = %d, want 1 (%+v)", len(res.Clusters), res.Clusters)
	}
	c := res.Clusters[0]
	if len(c.Members) != 2 {
		t.Fatalf("members = %d, want 2", len(c.Members))
	}
	if c.Representative.ID != "f1" {
		t.Fatalf("representative = %s, want f1 (lowest id)", c.Representative.ID)
	}
	if c.Members[0].Finding.ID != "f1" || c.Members[1].Finding.ID != "f2" {
		t.Fatalf("member order = %s,%s, want f1,f2", c.Members[0].Finding.ID, c.Members[1].Finding.ID)
	}
	if c.Members[1].Score < DefaultThreshold {
		t.Fatalf("member score %.3f is below the threshold", c.Members[1].Score)
	}
	if res.DuplicateFindings() != 1 {
		t.Fatalf("DuplicateFindings = %d, want 1", res.DuplicateFindings())
	}
	if len(res.Singletons) != 1 || res.Singletons[0].ID != "f3" {
		t.Fatalf("singletons = %+v, want [f3]", res.Singletons)
	}
}

func TestAnalyzeNeverSuppressesOrMutates(t *testing.T) {
	findings := []Finding{
		{ID: "a", Title: "Reflected XSS in q", Target: "https://x.test/search?q=", Evidence: "GET /search?q=<script>"},
		{ID: "b", Title: "Reflected XSS in the q parameter", Target: "https://x.test/search?q=", Evidence: "GET /search?q=<script>alert(1)</script>"},
		{ID: "c", Title: "Open redirect in next", Target: "https://x.test/login?next=", Evidence: "GET /login?next=//evil.test -> 302"},
	}
	before, err := json.Marshal(findings)
	if err != nil {
		t.Fatal(err)
	}

	res := Analyze(findings, Options{})

	// Every finding is accounted for exactly once: clusters + singletons.
	counted := 0
	for _, c := range res.Clusters {
		counted += len(c.Members)
	}
	counted += len(res.Singletons)
	if counted != len(findings) {
		t.Fatalf("findings accounted for = %d, want %d", counted, len(findings))
	}

	after, err := json.Marshal(findings)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatalf("Analyze mutated its input: before=%s after=%s", before, after)
	}
}

func TestAnalyzeIsDeterministic(t *testing.T) {
	findings := []Finding{
		{ID: "z", Title: "SSRF via url parameter", CWE: "CWE-918", Target: "https://x.test/fetch?url=", Evidence: "GET /fetch?url=http://169.254.169.254/ -> 200"},
		{ID: "a", Title: "Server-side request forgery through the url parameter", CWE: "CWE-918", Target: "https://x.test/fetch?url=", Evidence: "GET /fetch?url=http://169.254.169.254/latest/meta-data/ returns 200"},
		{ID: "m", Title: "Server side request forgery in fetch endpoint url parameter", CWE: "CWE-918", Target: "https://x.test/fetch?url=", Evidence: "The url parameter fetches 169.254.169.254 and returns 200"},
	}
	first := Analyze(findings, Options{})
	second := Analyze(findings, Options{})
	b1, _ := json.Marshal(first)
	b2, _ := json.Marshal(second)
	if string(b1) != string(b2) {
		t.Fatalf("Analyze is not deterministic:\n%s\n%s", b1, b2)
	}
	if first.Compared != second.Compared {
		t.Fatalf("Compared differs: %d vs %d", first.Compared, second.Compared)
	}
}

func TestAdjudicatorDecidesAmbiguousBand(t *testing.T) {
	// These two share a target and weakness but describe it too differently to
	// merge on the threshold alone; the score lands in the ambiguous band.
	a := Finding{ID: "a", Title: "Weak password policy", CWE: "CWE-521", Target: "https://app.example.test/signup", Evidence: "The signup form accepts the password password1"}
	b := Finding{ID: "b", Title: "Account creation permits trivially guessable credentials", CWE: "CWE-521", Target: "https://app.example.test/signup", Evidence: "No minimum length or complexity is enforced when creating an account"}

	score, _ := Similarity(a, b)
	// Derive the ambiguous band from the measured similarity, so the test pins
	// the adjudicator behavior rather than a magic score.
	opts := Options{Threshold: score + 0.1, CandidateFloor: score - 0.05}

	// With no adjudicator the pair stays distinct.
	if res := Analyze([]Finding{a, b}, opts); len(res.Clusters) != 0 {
		t.Fatalf("without an adjudicator an ambiguous pair should stay distinct: %+v", res.Clusters)
	}

	// An adjudicator that says "same" merges them and marks the member.
	res := Analyze([]Finding{a, b}, Options{Threshold: opts.Threshold, CandidateFloor: opts.CandidateFloor, Adjudicator: FuncAdjudicator(func(Finding, Finding) (bool, error) {
		return true, nil
	})})
	if len(res.Clusters) != 1 || len(res.Clusters[0].Members) != 2 {
		t.Fatalf("adjudicated duplicate was not merged: %+v", res.Clusters)
	}
	if !res.Clusters[0].Members[1].Adjudicated {
		t.Fatal("the merged member was not marked as adjudicated")
	}

	// An adjudicator that says "distinct" keeps them apart.
	if res := Analyze([]Finding{a, b}, Options{Threshold: opts.Threshold, CandidateFloor: opts.CandidateFloor, Adjudicator: FuncAdjudicator(func(Finding, Finding) (bool, error) {
		return false, nil
	})}); len(res.Clusters) != 0 {
		t.Fatalf("adjudicated-distinct pair was merged: %+v", res.Clusters)
	}

	// An adjudicator error fails closed: never merge.
	if res := Analyze([]Finding{a, b}, Options{Threshold: opts.Threshold, CandidateFloor: opts.CandidateFloor, Adjudicator: FuncAdjudicator(func(Finding, Finding) (bool, error) {
		return true, errors.New("model unavailable")
	})}); len(res.Clusters) != 0 {
		t.Fatalf("an adjudicator error manufactured a duplicate: %+v", res.Clusters)
	}
}

func TestAdjudicatorNeverOverridesConfidentThreshold(t *testing.T) {
	// Two identical findings: the threshold already merges them, so the
	// adjudicator must not be consulted and cannot split them.
	dup := Finding{ID: "a", Title: "IDOR in /invoice", Target: "https://x.test/invoice?id=1", Evidence: "GET /invoice?id=2 returns another user's invoice"}
	dup2 := dup
	dup2.ID = "b"

	called := false
	res := Analyze([]Finding{dup, dup2}, Options{Adjudicator: FuncAdjudicator(func(Finding, Finding) (bool, error) {
		called = true
		return false, nil
	})})
	if called {
		t.Fatal("the adjudicator was consulted for a confident duplicate")
	}
	if len(res.Clusters) != 1 || res.Clusters[0].Members[1].Adjudicated {
		t.Fatalf("confident duplicate was not merged by the threshold: %+v", res.Clusters)
	}
}

func TestConflictingWeaknessAndHostStayApart(t *testing.T) {
	a := Finding{ID: "a", Title: "Input validation issue on the search endpoint", CWE: "CWE-89", Target: "https://a.test/search", Evidence: "GET /search?q=1 returns 500 with a SQL error message"}
	b := Finding{ID: "b", Title: "Input validation issue on the search endpoint", CWE: "CWE-79", Target: "https://b.test/search", Evidence: "GET /search?q=1 returns a SQL error message"}
	if res := Analyze([]Finding{a, b}, Options{}); len(res.Clusters) != 0 {
		t.Fatalf("different weakness and host were merged: %+v", res.Clusters)
	}
}

func TestSimilarityIsSymmetric(t *testing.T) {
	pairs := [][2]Finding{
		{{Title: "a b c d", Evidence: "one two three four"}, {Title: "a b c e", Evidence: "one two three five"}},
		{{Title: "", Target: "https://x.test/a"}, {Title: "", Target: "https://y.test/a"}},
		{{Title: "x", CWE: "CWE-1", Target: "https://z.test/"}, {Title: "x", CWE: "CWE-2", Target: "https://z.test/"}},
	}
	for i, p := range pairs {
		s1, _ := Similarity(p[0], p[1])
		s2, _ := Similarity(p[1], p[0])
		if s1 != s2 {
			t.Fatalf("pair %d not symmetric: %.4f vs %.4f", i, s1, s2)
		}
		if s1 < 0 || s1 > 1 {
			t.Fatalf("pair %d score %.4f out of range", i, s1)
		}
	}
}

func TestAnalyzeEmpty(t *testing.T) {
	res := Analyze(nil, Options{})
	if res.Findings != 0 || len(res.Clusters) != 0 || len(res.Singletons) != 0 {
		t.Fatalf("empty analysis = %+v", res)
	}
}

func TestTargetHostExtraction(t *testing.T) {
	cases := map[string]string{
		"https://app.example.test:8443/api/login?x=1": "app.example.test:8443",
		"app.example.test/path":                       "app.example.test",
		"//cdn.example.test/x":                        "cdn.example.test",
		"":                                            "",
	}
	for in, want := range cases {
		if got := targetHost(in); got != want {
			t.Fatalf("targetHost(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestAnalyzeKeepsDistinctPathsApart(t *testing.T) {
	base := "https://public-firing-range.appspot.com"
	findings := []Finding{
		{ID: "a", Title: base + "/angular/angular_body_raw/1.2.0 has Angular Template Injection XSS", Type: "Client-Side Template Injection (Angular XSS)", CWE: "CWE-79", Target: base + "/angular/angular_body_raw/1.2.0", Evidence: "HTTP/1.1 200 OK\nContent-Type: text/html;charset=utf-8\n\n<script>var payload = {{constructor.constructor('alert(1)')()}}</script>"},
		{ID: "b", Title: base + "/angular/angular_body_attribute_ng/1.2.0 has Angular Template Injection XSS", Type: "Client-Side Template Injection (Angular XSS)", CWE: "CWE-79", Target: base + "/angular/angular_body_attribute_ng/1.2.0", Evidence: "HTTP/1.1 200 OK\nContent-Type: text/html;charset=utf-8\n\n<body ng-app><div ng-class=\"{{constructor.constructor('alert(1)')()}}\"></div></body>"},
		{ID: "c", Title: "Reflected XSS in /a param", Type: "XSS", CWE: "CWE-79", Target: "/a?q=", Evidence: "GET /a?q=<script>alert(1)</script>\nHTTP/1.1 200 OK\nContent-Type: text/html\n\n<script>alert(1)</script>"},
		{ID: "d", Title: "Reflected XSS in /b param", Type: "XSS", CWE: "CWE-79", Target: "/b?q=", Evidence: "GET /b?q=<script>alert(1)</script>\nHTTP/1.1 200 OK\nContent-Type: text/html\n\n<script>alert(1)</script>"},
	}
	res := Analyze(findings, Options{})
	if len(res.Clusters) != 0 {
		t.Fatalf("distinct paths were clustered: %+v", res.Clusters)
	}
}

func TestTargetPath(t *testing.T) {
	cases := map[string]string{
		"https://app.example.test:8443/api/login?x=1": "/api/login",
		"app.example.test/path/":                      "/path",
		"/relative/path?x=1":                          "/relative/path",
		"https://x.test/":                             "/",
		"https://x.test/API/Login":                    "/API/Login",
		"only-prose":                                  "",
	}
	for input, want := range cases {
		if got := targetPath(input); got != want {
			t.Fatalf("targetPath(%q) = %q, want %q", input, got, want)
		}
	}
}
