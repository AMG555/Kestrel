package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"kestrel/internal/authorization"
	"kestrel/internal/database"
)

func testAuthorization(t *testing.T) (*authorization.Receipt, authorization.Verdict) {
	t.Helper()
	now := time.Date(2026, 2, 1, 9, 0, 0, 0, time.UTC)
	r, err := authorization.New(authorization.NewOptions{
		AuthorizedBy: "Jane CISO <jane@example.com>",
		Organization: "Acme Corp",
		Engagement:   "ACME-Q1",
		Targets:      []string{"example.com", "*.example.org"},
		ScopeFile:    "scope.yaml",
		ScopeDigest:  strings.Repeat("ab", 32),
		TermsFile:    "roe.md",
		TermsDigest:  strings.Repeat("cd", 32),
		ValidFrom:    now.Add(-24 * time.Hour),
		ExpiresAt:    now.Add(30 * 24 * time.Hour),
		Note:         "SOW #42",
		RecordedBy:   "analyst",
		Now:          now,
	})
	if err != nil {
		t.Fatalf("authorization.New: %v", err)
	}
	log := &authorization.Log{Receipts: []*authorization.Receipt{r}}
	v := authorization.Check(log, authorization.Request{
		Targets: []string{"example.com"},
		Now:     now,
	})
	return r, v
}

func TestMarkdownReportAuthorizationSection(t *testing.T) {
	receipt, verdict := testAuthorization(t)
	md := RenderMarkdownReport(MarkdownReportOptions{
		GeneratedAt:   time.Date(2026, 2, 1, 10, 0, 0, 0, time.UTC),
		Authorization: &AuthorizationEvidence{Receipt: receipt, Verdict: verdict},
	})

	for _, want := range []string{
		"## Authorization",
		"Jane CISO <jane@example.com>",
		"ACME-Q1",
		"`*.example.org`",
		"scope.yaml",
		receipt.ScopeDigest,
		"roe.md",
		receipt.ID,
		"✅ `authorized`",
		authorization.DefaultAttestation,
		"SOW #42",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("report missing %q\n%s", want, md)
		}
	}
	if strings.Index(md, "## Authorization") > strings.Index(md, "## Executive Summary") {
		t.Error("the authorization block must precede the executive summary")
	}
}

func TestMarkdownReportAuthorizationShowsExpiredState(t *testing.T) {
	receipt, verdict := testAuthorization(t)
	verdict = authorization.Check(&authorization.Log{Receipts: []*authorization.Receipt{receipt}}, authorization.Request{
		Targets: []string{"example.com"},
		Now:     receipt.ExpiresAt.Add(24 * time.Hour),
	})
	if verdict.OK {
		t.Fatal("expected the receipt to be expired")
	}
	md := RenderMarkdownReport(MarkdownReportOptions{
		GeneratedAt:   time.Now(),
		Authorization: &AuthorizationEvidence{Receipt: receipt, Verdict: verdict},
	})
	if !strings.Contains(md, "❌ `expired`") {
		t.Errorf("an expired authorization must be labelled, not hidden:\n%s", md)
	}
}

func TestSARIFInvocationCarriesAuthorization(t *testing.T) {
	receipt, verdict := testAuthorization(t)
	rep := GenerateSARIFReport([]*database.Vulnerability{}, RunOptions{
		ToolVersion:   "test",
		Authorization: &AuthorizationEvidence{Receipt: receipt, Verdict: verdict},
	})
	inv := rep.Runs[0].Invocations[0]
	if inv.Properties == nil {
		t.Fatal("invocation properties missing")
	}
	raw, err := json.Marshal(inv.Properties["authorization"])
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got["receiptId"] != receipt.ID {
		t.Errorf("receiptId = %v, want %s", got["receiptId"], receipt.ID)
	}
	if got["status"] != "authorized" || got["verdictOk"] != true {
		t.Errorf("authorization property = %v", got)
	}
	if got["authorizedBy"] != receipt.AuthorizedBy {
		t.Errorf("authorizedBy = %v", got["authorizedBy"])
	}
}
