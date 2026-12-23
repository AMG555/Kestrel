package findingmerge

import "testing"

const sharedA = `GET /documents/employees/ssh_keys.csv HTTP/1.1
Host: pentest-ground.com

HTTP/1.1 200 OK
server: nginx/1.31.10
content-type: text/plain
content-length: 397661

"key_id","username","owner_email","target_host","description","key_type"
"1001","pamela35","pamela35@carter-porter.biz","app-prod-5.smith.org"`

const sharedB = `GET /documents/employees/ssh_keys.csv HTTP/1.1
Host: pentest-ground.com

HTTP/1.1 200 OK
server: nginx/1.31.10
content-type: text/plain
content-length: 397661

"key_id","username","owner_email","target_host","description","key_type"
"1001","pamela35","pamela35@carter-porter.biz","app-prod-5.smith.org"
"1002","other","other@example.org","db-prod-2.smith.org"`

func TestCompareMergesTwoDescriptionsOfOneFile(t *testing.T) {
	res := Compare(
		Candidate{Title: "Public Exposure of 4400+ SSH Private Keys", Target: "https://pentest-ground.com/documents/employees/ssh_keys.csv", Evidence: sharedA},
		Candidate{Title: "Exposed SSH Private Keys - 4401 Production System Keys", Target: "https://pentest-ground.com/documents/employees/ssh_keys.csv", Evidence: sharedB},
		0, 0,
	)
	if !res.Match {
		t.Fatalf("same file quoted by two titles should match: %+v", res)
	}
	if res.Shared < MinSharedLines {
		t.Fatalf("shared = %d, want at least %d", res.Shared, MinSharedLines)
	}
}

func TestCompareDoesNotMergeDifferentTargets(t *testing.T) {
	res := Compare(
		Candidate{Title: "Credentials file", Target: "https://example.test/internal/credentials.csv", Evidence: sharedA},
		Candidate{Title: "Credentials file", Target: "https://example.test/documents/company/../credentials.csv", Evidence: sharedA},
		0, 0,
	)
	if res.Match {
		t.Fatalf("different target paths must not merge: %+v", res)
	}
}

func TestCompareDoesNotMergeOnGenericHeaders(t *testing.T) {
	// Two different findings on the same URL that only share the response
	// status and content-type lines must stay separate.
	a := Candidate{Title: "XSS", Target: "https://app.example.test/search?q=1", Evidence: "HTTP/1.1 200 OK\ncontent-type: text/html\nserver: nginx/1.25.1\n\nxss body one"}
	b := Candidate{Title: "Open redirect", Target: "https://app.example.test/search?q=2", Evidence: "HTTP/1.1 200 OK\ncontent-type: text/html\nserver: nginx/1.25.1\n\nredirect body two"}
	if res := Compare(a, b, 0, 0); res.Match {
		t.Fatalf("generic shared headers must not merge: %+v", res)
	}
}

func TestCompareIgnoresCaseWhitespaceAndAnsi(t *testing.T) {
	a := Candidate{Title: "a", Target: "https://APP.example.test/x/", Evidence: "\x1b[31mX-Powered-By: Express/4.21.0\x1b[0m\n\ncontent-security-policy: default-src 'self'\ncontent-type: text/plain; charset=utf-8\nset-cookie: sid=abc123; Path=/; HttpOnly\nunique-alpha-line-for-testing"}
	b := Candidate{Title: "b", Target: "http://app.example.test/x", Evidence: "x-powered-by: express/4.21.0\ncontent-security-policy: default-src 'self'\ncontent-type: text/plain; charset=utf-8\nset-cookie: sid=abc123; path=/; httponly\nunique-beta-line-for-testing"}
	res := Compare(a, b, 0, 0)
	if res.Shared != 4 {
		t.Fatalf("shared = %d, want 4 (headers normalized); %+v", res.Shared, res)
	}
}

func TestNormalizeTarget(t *testing.T) {
	cases := map[string]string{
		"https://App.Example.test:443/path/?x=1":          "app.example.test/path",
		"http://app.example.test/path":                    "app.example.test/path",
		"https://example.test":                            "example.test",
		"https://example.test/":                           "example.test",
		"https://example.test/a (all pages)":              "example.test/a",
		"https://example.test/a and /b":                   "example.test/a",
		"GET /api/Feedbacks":                              "/api/feedbacks",
		"POST /rest/user/login - email parameter":         "/rest/user/login",
		"GET /rest/products/search?q= (parameter: q)":     "/rest/products/search",
		"GET /ftp/package.json.bak - null byte injection": "/ftp/package.json.bak",
		"PUT /api/items/1/":                               "/api/items/1",
		"Multiple endpoints - error responses":            "",
		"":                                                "",
	}
	for in, want := range cases {
		if got := NormalizeTarget(in); got != want {
			t.Errorf("NormalizeTarget(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestTargetsRelatedMatchesRelativeEndpointToAbsoluteURL(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"http://127.0.0.1:13000/api/Feedbacks", "GET /api/Feedbacks", true},
		{"http://127.0.0.1:13000/rest/user/login", "POST /rest/user/login - email parameter", true},
		{"https://app.example.test/catalog?q=1", "GET /catalog - q parameter", true},
		{"http://127.0.0.1:13000/rest/products/search?q=", "GET /rest/captcha", false},
		{"http://127.0.0.1:13000/rest/captcha", "GET /rest/captcha", true},
		{"http://127.0.0.1:13000/api/Feedbacks", "GET /api/feedbacks - lowercase path", true},
		{"http://127.0.0.1:13000/foo/api/Feedbacks", "GET /api/Feedbacks", false},
		{"https://app.example.test/one", "https://app.example.test/two", false},
		{"Multiple endpoints - errors", "All error endpoints - errors", false},
	}
	for _, tc := range cases {
		if got := TargetsRelated(tc.a, tc.b); got != tc.want {
			t.Errorf("TargetsRelated(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestCompareDoesNotMergeDifferentVulnerabilityTypes(t *testing.T) {
	// Two findings on one URL that quote the same baseline response must stay
	// separate when they describe different classes of issue.
	evidence := "HTTP/1.1 200 OK\ndate: Wed, 16 Dec 2026 16:24:28 GMT\nserver: Apache\nkeep-alive: timeout=5, max=75\nhost-header: c2hhcmVkLmJsdWVob3N0LmNvbQ==\ncontent-type: text/html; charset=UTF-8"
	a := Candidate{Title: "Missing X-Frame-Options", Type: "Clickjacking", Target: "https://www.hackertest.net/", Evidence: evidence}
	b := Candidate{Title: "Information Disclosure via Server headers", Type: "Information Disclosure", Target: "https://www.hackertest.net/", Evidence: evidence}
	if res := Compare(a, b, 0, 0); res.Match {
		t.Fatalf("different vulnerability types must not merge: %+v", res)
	}
	// A re-description that changes the title but keeps the class still merges.
	c := Candidate{Title: "Clickjacking: page can be framed", Type: "clickjacking", Target: "https://www.hackertest.net/", Evidence: evidence}
	if res := Compare(a, c, 0, 0); !res.Match {
		t.Fatalf("same normalized type should merge: %+v", res)
	}
}

func TestCompareIgnoresVolatileDateHeader(t *testing.T) {
	a := Candidate{
		Title:    "Missing headers",
		Type:     "Security Misconfiguration",
		Target:   "https://app.example.test/",
		Evidence: "HTTP/1.1 200 OK\ndate: Wed, 16 Dec 2026 16:24:28 GMT\nkeep-alive: timeout=5, max=75\nhost-header: c2hhcmVkLmJsdWVob3N0LmNvbQ==\ncontent-type: text/html; charset=UTF-8",
	}
	b := Candidate{
		Title:    "Missing headers (re-described)",
		Type:     "Security Misconfiguration",
		Target:   "https://app.example.test/",
		Evidence: "HTTP/1.1 200 OK\ndate: Thu, 17 Dec 2026 00:00:00 GMT\nkeep-alive: timeout=5, max=75\nhost-header: c2hhcmVkLmJsdWVob3N0LmNvbQ==\ncontent-type: text/html; charset=UTF-8",
	}
	res := Compare(a, b, 0, 0)
	if !res.Match {
		t.Fatalf("same response with a different Date header should merge: %+v", res)
	}
	if res.Shared != 3 {
		t.Fatalf("Shared = %d, want 3 (Date lines excluded), %+v", res.Shared, res)
	}
}

func TestCompareTreatsQualifiedAndAliasedTypesAsSameClass(t *testing.T) {
	evidence := "HTTP/1.1 200 OK\nset-cookie: search=test';alert(1)//; Path=/\nvar searchText = 'test\\';alert(1)//';\ndocument.getElementById('searchBar').value = searchText;"
	cases := []struct {
		name  string
		a     string
		b     string
		match bool
	}{
		{name: "xss abbreviation and qualifier", a: "Cross-Site Scripting (XSS)", b: "Cross-Site Scripting (Reflected XSS)", match: true},
		{name: "sqli qualifier", a: "SQL Injection", b: "SQL Injection (Boolean-Based Blind)", match: true},
		{name: "alias spelling", a: "XSS", b: "Cross Site Scripting", match: true},
		{name: "distinct classes", a: "Clickjacking", b: "Information Disclosure", match: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := Compare(
				Candidate{Title: "one", Type: tc.a, Target: "https://app.example.test/catalog?q=1", Evidence: evidence},
				Candidate{Title: "two", Type: tc.b, Target: "https://app.example.test/catalog?q=2", Evidence: evidence},
				0, 0,
			)
			if res.Match != tc.match {
				t.Fatalf("Compare(%q, %q) match = %v, want %v (%+v)", tc.a, tc.b, res.Match, tc.match, res)
			}
		})
	}
	if !TypesCompatible("Cross-Site Scripting (XSS)", "XSS") {
		t.Fatal("TypesCompatible rejected an abbreviation alias")
	}
	if TypesCompatible("Clickjacking", "Security Misconfiguration") {
		t.Fatal("TypesCompatible accepted two distinct classes")
	}
}
