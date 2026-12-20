package handler

import (
	"database/sql"
	"testing"
	"time"
)

func TestNormalizeHitlDecidedByPreservesPolicyProvenance(t *testing.T) {
	cases := map[string]string{
		"human":                            "human",
		" audit_agent ":                    "audit_agent",
		"ai":                               "audit_agent",
		"system":                           "system",
		"timeout":                          "system",
		"manual":                           "manual",
		"turbo":                            "turbo",
		"TURBO":                            "turbo",
		"scope_gate":                       "scope_gate",
		"rule:allow-browser":               "rule:allow-browser",
		"RULE:Deny_Shell.1-2":              "rule:deny_shell.1-2",
		"rule:":                            "human",
		"rule:bad name":                    "human",
		"rule:../escape":                   "human",
		"rule:" + string(make([]byte, 70)): "human",
		"unknown":                          "human",
	}
	for in, want := range cases {
		if got := normalizeHitlDecidedBy(in); got != want {
			t.Errorf("normalizeHitlDecidedBy(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestHitlAuditBackendStaysEmptyForPolicyProvenance(t *testing.T) {
	for _, decidedBy := range []string{"turbo", "scope_gate", "rule:allow-browser"} {
		backend, model := hitlAuditBackendFromRecord(decidedBy, "matched rule", `{"hitlApproval":{"auditBackend":"typesafe"}}`)
		if backend != "" || model != "" {
			t.Fatalf("decidedBy %q inferred audit backend %q model %q", decidedBy, backend, model)
		}
	}
}

func TestHitlInterruptRowNormalizesDecidedBy(t *testing.T) {
	row := hitlInterruptRowToMap(
		"i-1", "c-1", "approval", "browser_navigate", "call-1", `{}`, "decided", "human", "RULE:Allow-Browser",
		sql.NullString{}, sql.NullString{String: "approve", Valid: true}, sql.NullString{String: "matched", Valid: true},
		time.Now(), sql.NullTime{Time: time.Now(), Valid: true},
	)
	if row["decidedBy"] != "rule:allow-browser" {
		t.Fatalf("decidedBy = %v, want rule:allow-browser", row["decidedBy"])
	}
	if row["auditBackend"] != "" || row["auditModel"] != "" {
		t.Fatalf("policy decision leaked audit backend: %#v", row)
	}
}
