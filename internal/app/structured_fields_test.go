package app

import (
	"strings"
	"testing"

	"kestrel/internal/database"
	"kestrel/internal/mcp/builtin"
	"kestrel/internal/report"
)

const structuredObserved = "HTTP/1.1 200 OK\nServer: Apache-Coyote/1.1\nContent-Type: text/html;charset=ISO-8859-1\n\n<form action=\"/search\"></form>"

func seedStructuredObservation(t *testing.T, db *database.DB, convID string) {
	t.Helper()
	saveObservation(t, db, convID, "http-framework-test",
		map[string]interface{}{"url": "https://target.test/search"},
		structuredObserved)
}

func TestRecordVulnerabilityPersistsValidatedCWECVECVSS(t *testing.T) {
	server, ctx, db, conv := newRecordVulnerabilityEnv(t)
	registerGetVulnerabilityTool(server, db, db, nil)
	seedStructuredObservation(t, db, conv)

	args := recordArgs("https://target.test/search",
		"Response headers from https://target.test/search:\n- server: Apache-Coyote/1.1\n- content-type: text/html;charset=ISO-8859-1")
	args["cwe"] = "cwe-79, CWE-80, cwe-79"
	args["cve"] = "cve-2024-1234"
	args["cvss_vector"] = "cvss:3.1/av:n/ac:l/pr:n/ui:r/s:c/c:l/i:l/a:n"

	result, _, err := server.CallTool(ctx, builtin.ToolRecordVulnerability, args)
	if err != nil {
		t.Fatalf("call error: %v", err)
	}
	if result == nil || result.IsError {
		t.Fatalf("valid structured finding rejected: %#v", result)
	}
	vulns, err := db.ListVulnerabilities(10, 0, database.VulnerabilityListFilter{ConversationID: conv})
	if err != nil || len(vulns) != 1 {
		t.Fatalf("vulns = %v err = %v", vulns, err)
	}
	v := vulns[0]
	if v.CWE != "CWE-79, CWE-80" {
		t.Errorf("CWE = %q, want normalized unique list", v.CWE)
	}
	if v.CVE != "CVE-2024-1234" {
		t.Errorf("CVE = %q", v.CVE)
	}
	want, err := report.ParseCVSSVectorStrict("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N")
	if err != nil {
		t.Fatal(err)
	}
	if v.CVSSVector != want.Vector || v.CVSSScore != want.Score {
		t.Errorf("CVSS = %.1f %q, want %.1f %q", v.CVSSScore, v.CVSSVector, want.Score, want.Vector)
	}

	// get_vulnerability renders the structured metadata back to the agent.
	got, _, err := server.CallTool(ctx, builtin.ToolGetVulnerability, map[string]interface{}{"id": v.ID})
	if err != nil || got == nil || got.IsError {
		t.Fatalf("get_vulnerability result=%#v err=%v", got, err)
	}
	text := toolResultText(got)
	for _, needle := range []string{"CVE: CVE-2024-1234", "CWE: CWE-79, CWE-80", "CVSS v3.1: 6.1 (CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N)"} {
		if !strings.Contains(text, needle) {
			t.Errorf("get_vulnerability missing %q:\n%s", needle, text)
		}
	}
}

func TestRecordVulnerabilityRejectsMalformedStructuredFields(t *testing.T) {
	cases := []struct {
		name  string
		key   string
		value string
		want  string
	}{
		{name: "cwe", key: "cwe", value: "79", want: "cwe"},
		{name: "cve", key: "cve", value: "2024-1234", want: "cve"},
		{name: "cvss version", key: "cvss_vector", value: "CVSS:2.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", want: "cvss_vector"},
		{name: "cvss missing metric", key: "cvss_vector", value: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H", want: "cvss_vector"},
		{name: "cvss bad value", key: "cvss_vector", value: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:Z", want: "cvss_vector"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server, ctx, db, conv := newRecordVulnerabilityEnv(t)
			seedStructuredObservation(t, db, conv)
			args := recordArgs("https://target.test/search", "Response headers from https://target.test/search:\n- server: Apache-Coyote/1.1\n- content-type: text/html;charset=ISO-8859-1")
			args[tc.key] = tc.value
			result, _, err := server.CallTool(ctx, builtin.ToolRecordVulnerability, args)
			if err != nil {
				t.Fatalf("call error: %v", err)
			}
			if result == nil || !result.IsError {
				t.Fatalf("malformed %s accepted: %#v", tc.key, result)
			}
			if text := toolResultText(result); !strings.Contains(strings.ToLower(text), tc.want) {
				t.Fatalf("error should mention %q: %s", tc.want, text)
			}
			if got := countRecorded(t, db); got != 0 {
				t.Fatalf("recorded %d findings from invalid input, want 0", got)
			}
		})
	}
}

func TestRecordVulnerabilityTreatsPlaceholderTaxonomyAsOmitted(t *testing.T) {
	for _, tc := range []struct{ name, key, value string }{
		{name: "cve none", key: "cve", value: "None"},
		{name: "cwe na", key: "cwe", value: "N/A"},
		{name: "cve null", key: "cve", value: "null"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server, ctx, db, conv := newRecordVulnerabilityEnv(t)
			seedStructuredObservation(t, db, conv)
			args := recordArgs("https://target.test/search",
				"Response headers from https://target.test/search:\n- server: Apache-Coyote/1.1\n- content-type: text/html;charset=ISO-8859-1")
			args[tc.key] = tc.value
			result, _, err := server.CallTool(ctx, builtin.ToolRecordVulnerability, args)
			if err != nil {
				t.Fatalf("call error: %v", err)
			}
			if result == nil || result.IsError {
				t.Fatalf("placeholder %s %q rejected the finding: %s", tc.key, tc.value, toolResultText(result))
			}
			if got := countRecorded(t, db); got != 1 {
				t.Fatalf("recorded %d findings, want 1", got)
			}
		})
	}
}
