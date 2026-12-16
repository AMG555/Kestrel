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
		"https://App.Example.test:443/path/?x=1": "app.example.test/path",
		"http://app.example.test/path":           "app.example.test/path",
		"https://example.test":                   "example.test",
		"https://example.test/":                  "example.test",
		"https://example.test/a (all pages)":     "example.test/a",
		"https://example.test/a and /b":          "example.test/a",
		"":                                       "",
	}
	for in, want := range cases {
		if got := NormalizeTarget(in); got != want {
			t.Errorf("NormalizeTarget(%q) = %q, want %q", in, got, want)
		}
	}
}
