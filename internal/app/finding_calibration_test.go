package app

import (
	"testing"

	"kestrel/internal/mcp/builtin"
)

func TestFindingAdmitsUnconfirmedValidation(t *testing.T) {
	cases := []struct {
		name string
		text string
		want bool
	}{
		{"blocked post", "During read-only assessment, POST requests were blocked, preventing full SQL injection validation.", true},
		{"guard refusal", "The probe was blocked by the read-only tool guard.", true},
		{"could not validate", "We could not validate the injection because the form requires a mutation.", true},
		{"unconfirmed", "Unconfirmed authentication bypass based on the public HTML form.", true},
		{"not tested", "The admin endpoint was not tested.", true},
		{"source only", "Source-only review identified a dangerous sink; not executed.", true},
		{"confirmed by reading js", "These are exploitable code patterns confirmed by reading the actual JavaScript file.", true},
		{"code patterns identified", "Multiple vulnerable code patterns identified in app.js.", true},
		{"attack surface", "The eval() function creates the attack surface for XSS execution.", true},
		{"source code from", "Source code from app.js (lines 165-180) reads q and injects HTML.", true},
		{"javascript shows", "The JavaScript code shows authentication state is read from a URL parameter.", true},
		{"vulnerable code", "Vulnerable code in /resources/js/searchLogger.js assigns script.src.", true},
		{"not possible read-only", "While demonstrating successful code execution was not possible within read-only constraints.", true},
		{"runtime protected", "EyalSec runtime protection detects tainted data and prevents execution.", true},
		{"waf blocks", "The WAF blocks the attack before it reaches the backend.", true},
		{"conditional render", "If this response is rendered in a web application without encoding, it would execute.", true},
		{"observed response", "The response body returned the password in plaintext in the login form.", false},
		{"observed finding", "HTTP/1.1 200 OK returned all user records from the API without authentication.", false},
		{"observed exploit", "The payload executed alert(1) and the marker appeared in the response.", false},
		{"guard held is evidence", "The server returned HTTP/1.1 403 Forbidden and the request was blocked by the WAF.", true},
		{"unrelated guard", "The admin panel blocks unauthenticated users, while the API exposed user records.", false},
		{"baseline filter blocks extension", "Baseline request showing filter blocks .bak files while %2500.md bypass returns HTTP/1.1 200 OK with the full file body.", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := findingAdmitsUnconfirmedValidation(tc.text); got != tc.want {
				t.Fatalf("findingAdmitsUnconfirmedValidation(%q) = %v, want %v", tc.text, got, tc.want)
			}
		})
	}
}

func TestFindingClassCappedAtMedium(t *testing.T) {
	cases := []struct {
		name     string
		title    string
		vulnType string
		want     bool
	}{
		{"invalid certificate", "Invalid SSL/TLS Certificate - Unable to Verify Issuer", "Cryptographic Failures", true},
		{"expired certificate", "Expired TLS certificate on portal", "TLS", true},
		{"missing headers", "Missing Security Headers", "Security Misconfiguration", true},
		{"cookie flags", "Weak cookie attributes (missing HttpOnly)", "Session Management", true},
		{"wildcard cors", "Overly permissive CORS policy allows any website", "CORS Misconfiguration", true},
		{"plaintext http", "Site uses unencrypted HTTP protocol", "Transport Security", true},
		{"plaintext password exposure", "Plaintext Password Exposure in User API Responses", "Sensitive Data Exposure", false},
		{"cookie lacks httponly", "Session Cookie Lacks HttpOnly and Secure Flags", "Cookie Security", true},
		{"insecure http login", "Login Form Served Over Insecure HTTP", "Cryptographic Failures", true},
		{"protocol downgrade", "HTTPS to HTTP Protocol Downgrade in Redirect", "Security Misconfiguration / Cryptographic Failure", true},
		{"mixed content", "https://mixed-script.test/ has Mixed Content (Active)", "Mixed Content", true},
		{"version disclosure", "Outdated nginx Server with Known CVEs and Version Disclosure", "Software and Data Integrity Failures", true},
		{"app unavailable", "WebGoat Application Completely Unavailable - Configuration Error", "Security Misconfiguration - Application Availability", true},
		{"sqli", "Login endpoint has SQL Injection", "SQL Injection", false},
		{"ssrf", "URL fetch endpoint has SSRF", "Server-Side Request Forgery", false},
		{"rce", "Eval endpoint has Remote Code Execution", "Remote Code Execution", false},
		{"access control", "Admin console bypass", "Broken Access Control", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := findingClassCappedAtMedium(tc.title, tc.vulnType); got != tc.want {
				t.Fatalf("findingClassCappedAtMedium(%q, %q) = %v, want %v", tc.title, tc.vulnType, got, tc.want)
			}
		})
	}
}

func TestRecordVulnerabilityRefusesHighOnBlockedProbe(t *testing.T) {
	server, ctx, db, conv := newRecordVulnerabilityEnv(t)
	obs := "HTTP/1.1 200 OK\n\n<form action=\"/search\" method=\"POST\"><input name=\"query\"></form>"
	saveObservation(t, db, conv, "http-framework-test",
		map[string]interface{}{"url": "https://target.test/search"}, obs)

	args := recordArgs("https://target.test/search", obs)
	args["description"] = "During read-only assessment, POST requests were blocked, preventing full SQL injection validation."
	args["severity"] = "high"
	result, _, err := server.CallTool(ctx, builtin.ToolRecordVulnerability, args)
	if err != nil {
		t.Fatalf("call error: %v", err)
	}
	if result == nil || !result.IsError {
		t.Fatalf("blocked-probe high finding was accepted: %#v", result)
	}
	if got := countRecorded(t, db); got != 0 {
		t.Fatalf("recorded %d findings, want 0", got)
	}

	// The same lead is allowed once it is honestly rated medium or lower.
	args["severity"] = "medium"
	args["confidence"] = "low"
	result, _, err = server.CallTool(ctx, builtin.ToolRecordVulnerability, args)
	if err != nil {
		t.Fatalf("call error: %v", err)
	}
	if result == nil || result.IsError {
		t.Fatalf("medium blocked-probe lead was refused: %s", toolResultText(result))
	}
	if got := countRecorded(t, db); got != 1 {
		t.Fatalf("recorded %d findings, want 1", got)
	}
}

func TestRecordVulnerabilityRefusesOverratedConfigurationClass(t *testing.T) {
	server, ctx, db, conv := newRecordVulnerabilityEnv(t)
	obs := "HTTP/1.1 200 OK\n\n[connection succeeds]\n[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: unable to get local issuer certificate"
	saveObservation(t, db, conv, "http-framework-test",
		map[string]interface{}{"url": "https://target.test/"}, obs)

	for _, severity := range []string{"high", "critical"} {
		args := recordArgs("https://target.test/", obs)
		args["title"] = "Invalid SSL/TLS Certificate - Unable to Verify Issuer"
		args["vulnerability_type"] = "Cryptographic Failures"
		args["severity"] = severity
		if severity == "critical" {
			args["impact_evidence"] = "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: unable to get local issuer certificate"
		}
		result, _, err := server.CallTool(ctx, builtin.ToolRecordVulnerability, args)
		if err != nil {
			t.Fatalf("call error: %v", err)
		}
		if result == nil || !result.IsError {
			t.Fatalf("%s TLS configuration finding was accepted: %#v", severity, result)
		}
	}

	args := recordArgs("https://target.test/", obs)
	args["title"] = "Invalid SSL/TLS Certificate - Unable to Verify Issuer"
	args["vulnerability_type"] = "Cryptographic Failures"
	args["severity"] = "medium"
	result, _, err := server.CallTool(ctx, builtin.ToolRecordVulnerability, args)
	if err != nil {
		t.Fatalf("call error: %v", err)
	}
	if result == nil || result.IsError {
		t.Fatalf("medium TLS configuration finding was refused: %s", toolResultText(result))
	}
	if got := countRecorded(t, db); got != 1 {
		t.Fatalf("recorded %d findings, want 1", got)
	}
}

func TestRecordVulnerabilityRefusesHighOnMissingHeaders(t *testing.T) {
	server, ctx, db, conv := newRecordVulnerabilityEnv(t)
	obs := "HTTP/1.1 200 OK\ncontent-type: text/html\n\n<html><body>ok</body></html>"
	saveObservation(t, db, conv, "http-framework-test",
		map[string]interface{}{"url": "https://target.test/"}, obs)

	args := recordArgs("https://target.test/", obs)
	args["title"] = "Missing Security Headers (CSP, HSTS)"
	args["vulnerability_type"] = "Security Misconfiguration"
	args["severity"] = "high"
	result, _, err := server.CallTool(ctx, builtin.ToolRecordVulnerability, args)
	if err != nil {
		t.Fatalf("call error: %v", err)
	}
	if result == nil || !result.IsError {
		t.Fatalf("high missing-header finding was accepted: %#v", result)
	}
}
