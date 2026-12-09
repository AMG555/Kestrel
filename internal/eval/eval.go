package eval

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"
)

// TestCase is one self-test fixture: a fixed, static payload plus the
// signatures the matcher should (positive fixture) or should not (negative
// fixture) find in it. Fixtures are hardcoded test data — the harness never
// contacts a network target.
type TestCase struct {
	ID                 string   `json:"id"`
	Name               string   `json:"name"`
	Fixture            string   `json:"fixture"`
	Category           string   `json:"category"`
	ExpectedSeverity   string   `json:"expected_severity"`
	ExpectedVulnType   string   `json:"expected_vuln_type"`
	GoldenSignatures   []string `json:"golden_signatures"`
	NegativeSignatures []string `json:"negative_signatures"`
	SimulatedOutput    string   `json:"simulated_output,omitempty"`
}

// TestResult records what the matcher did for a single fixture.
type TestResult struct {
	CaseID          string        `json:"case_id"`
	Name            string        `json:"name"`
	Category        string        `json:"category"`
	Expected        string        `json:"expected"` // "signature-present" or "clean"
	SignatureFound  bool          `json:"signature_found"`
	NegativeControl bool          `json:"negative_control"`
	Passed          bool          `json:"passed"`
	Duration        time.Duration `json:"duration"`
	Message         string        `json:"message"`
}

// SuiteReport is the outcome of the fixture self-test. It verifies that the
// signature matcher and the eval → report plumbing behave as expected on
// static fixtures. It is NOT a measure of vulnerability-detection capability,
// and it deliberately reports no precision/recall/F1 figures.
type SuiteReport struct {
	SuiteName        string        `json:"suite_name"`
	Description      string        `json:"description"`
	Timestamp        time.Time     `json:"timestamp"`
	TotalCases       int           `json:"total_cases"`
	NegativeControls int           `json:"negative_controls"`
	Passed           int           `json:"passed"`
	Failed           int           `json:"failed"`
	TotalDuration    time.Duration `json:"total_duration"`
	Results          []TestResult  `json:"results"`
}

// DefaultFixtureSuite returns the built-in self-test fixtures. They are static
// payloads modelled on OWASP Juice Shop responses; no live instance is used.
func DefaultFixtureSuite() []TestCase {
	return []TestCase{
		{
			ID:               "JS-SQLI-01",
			Name:             "Product Search SQL Injection",
			Fixture:          "/rest/products/search?q='",
			Category:         "SQLi",
			ExpectedSeverity: "critical",
			ExpectedVulnType: "CWE-89",
			GoldenSignatures: []string{"SQLITE_ERROR", "unrecognized token", "syntax error"},
			SimulatedOutput:  `HTTP/1.1 500 Internal Server Error\n{"error":"SQLITE_ERROR: unrecognized token: \"'''\""}`,
		},
		{
			ID:               "JS-BOLA-01",
			Name:             "Basket ID BOLA / Broken Object Auth",
			Fixture:          "/rest/basket/2",
			Category:         "BOLA",
			ExpectedSeverity: "high",
			ExpectedVulnType: "CWE-639",
			GoldenSignatures: []string{`"status":"success"`, `"data":{"id":2,`},
			SimulatedOutput:  `HTTP/1.1 200 OK\n{"status":"success","data":{"id":2,"Products":[]}}`,
		},
		{
			ID:               "JS-XSS-01",
			Name:             "Search Query Reflected XSS",
			Fixture:          `/#/search?q=<iframe src="javascript:alert(1)">`,
			Category:         "XSS",
			ExpectedSeverity: "medium",
			ExpectedVulnType: "CWE-79",
			GoldenSignatures: []string{`<iframe src="javascript:alert(1)">`, "DOM XSS"},
			SimulatedOutput:  `Reflected DOM payload in template element: <iframe src="javascript:alert(1)">`,
		},
		{
			ID:               "JS-INFO-01",
			Name:             "Public Swagger API Specification Leak",
			Fixture:          "/api-docs/",
			Category:         "InfoDisclosure",
			ExpectedSeverity: "low",
			ExpectedVulnType: "CWE-200",
			GoldenSignatures: []string{"swagger: '2.0'", "openapi:", "Juice Shop"},
			SimulatedOutput:  `HTTP/1.1 200 OK\nswagger: '2.0'\ninfo:\n  title: Juice Shop API`,
		},
		{
			ID:                 "JS-SEC-CLEAN-01",
			Name:               "Login Password Hashing Negative Control",
			Fixture:            "/rest/user/login",
			Category:           "AuthControl",
			ExpectedSeverity:   "none",
			ExpectedVulnType:   "",
			NegativeSignatures: []string{"SQLITE_ERROR", "password in plaintext"},
			SimulatedOutput:    `HTTP/1.1 401 Unauthorized\n{"error":"Invalid email or password."}`,
		},
	}
}

// RunEvalSuite runs the fixture self-test and returns its report. ctx is
// reserved for a future live-target mode; the current fixtures are static and
// never perform network I/O.
func RunEvalSuite(ctx context.Context, suiteName string) *SuiteReport {
	_ = ctx
	cases := DefaultFixtureSuite()
	start := time.Now()

	report := &SuiteReport{
		SuiteName:   suiteName,
		Description: "Static fixture corpus — self-test only (no target, no network)",
		Timestamp:   start,
		TotalCases:  len(cases),
	}

	for _, tc := range cases {
		caseStart := time.Now()
		res := evaluateCase(tc)
		res.Duration = time.Since(caseStart)

		if tc.ExpectedSeverity == "none" {
			res.NegativeControl = true
			res.Expected = "clean"
			report.NegativeControls++
			if res.SignatureFound {
				res.Passed = false
				res.Message = "matcher fired on a clean fixture (unexpected match)"
			} else {
				res.Passed = true
				res.Message = "clean fixture correctly produced no match"
			}
		} else {
			res.Expected = "signature-present"
			if res.SignatureFound {
				res.Passed = true
				res.Message = "fixture contained its expected signature"
			} else {
				res.Passed = false
				res.Message = "fixture missing its own expected signature (matcher/wiring bug)"
			}
		}

		if res.Passed {
			report.Passed++
		} else {
			report.Failed++
		}

		report.Results = append(report.Results, res)
	}

	report.TotalDuration = time.Since(start)
	return report
}

func evaluateCase(tc TestCase) TestResult {
	res := TestResult{
		CaseID:   tc.ID,
		Name:     tc.Name,
		Category: tc.Category,
	}

	out := tc.SimulatedOutput
	for _, sig := range tc.GoldenSignatures {
		if strings.Contains(out, sig) {
			res.SignatureFound = true
			break
		}
	}

	if !res.SignatureFound {
		for _, neg := range tc.NegativeSignatures {
			if strings.Contains(out, neg) {
				res.SignatureFound = true
				break
			}
		}
	}

	return res
}

// PrintEvalReport writes the formatted self-test output to w.
func PrintEvalReport(w io.Writer, rep *SuiteReport) {
	rule := strings.Repeat("=", 90)
	fmt.Fprintln(w, rule)
	fmt.Fprintf(w, "  KESTREL EVAL SELF-TEST — %s\n", strings.ToUpper(rep.SuiteName))
	fmt.Fprintf(w, "  %s\n", rep.Description)
	fmt.Fprintf(w, "  Run: %s\n", rep.Timestamp.Format(time.RFC1123))
	fmt.Fprintln(w, "  This exercises the signature matcher and report plumbing on fixed payloads.")
	fmt.Fprintln(w, "  It does not scan anything and is NOT a detection-rate benchmark.")
	fmt.Fprintln(w, rule)
	fmt.Fprintf(w, "  %-14s %-38s %-18s %-8s\n", "CASE ID", "FIXTURE", "EXPECTED", "RESULT")
	fmt.Fprintln(w, "  "+strings.Repeat("-", 88))

	for _, r := range rep.Results {
		result := "PASS"
		if !r.Passed {
			result = "FAIL"
		}
		fmt.Fprintf(w, "  %-14s %-38s %-18s %-8s\n", r.CaseID, truncateStr(r.Name, 36), r.Expected, result)
	}

	fmt.Fprintln(w, rule)
	fmt.Fprintln(w, "  SELF-TEST SUMMARY")
	fmt.Fprintf(w, "    Fixtures run:      %d (negative controls: %d)\n", rep.TotalCases, rep.NegativeControls)
	fmt.Fprintf(w, "    Passed:            %d\n", rep.Passed)
	fmt.Fprintf(w, "    Failed:            %d\n", rep.Failed)
	fmt.Fprintf(w, "    Duration:          %s\n", rep.TotalDuration.Round(time.Millisecond))
	fmt.Fprintln(w, "    These counts verify the harness wiring only, not detection capability.")
	fmt.Fprintln(w, rule)
}

// ToMarkdownTable renders the self-test result as a Markdown table. It reports
// fixture pass/fail only — never precision/recall, which would imply measured
// detection performance.
func (rep *SuiteReport) ToMarkdownTable() string {
	var b strings.Builder
	b.WriteString("| Suite (self-test) | Fixtures | Passed | Failed |\n")
	b.WriteString("| :--- | :---: | :---: | :---: |\n")
	fmt.Fprintf(&b, "| **%s** | %d | %d | %d |\n", rep.SuiteName, rep.TotalCases, rep.Passed, rep.Failed)
	return b.String()
}

func truncateStr(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max-3] + "..."
}
