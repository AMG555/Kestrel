package database

import (
	"path/filepath"
	"strings"
	"testing"

	"go.uber.org/zap"
)

func TestFindingRetestPersistListAndPreserveFinding(t *testing.T) {
	db, err := NewDB(filepath.Join(t.TempDir(), "finding-retests.db"), zap.NewNop())
	if err != nil {
		t.Fatalf("NewDB: %v", err)
	}
	defer db.Close()

	vuln, err := db.CreateVulnerability(&Vulnerability{
		Title:       "SQL Injection",
		Description: "original description",
		Severity:    "high",
		Status:      "confirmed",
		Target:      "https://target.test/search",
		Evidence:    "original evidence bytes",
		ReproSteps:  "original steps",
	})
	if err != nil {
		t.Fatalf("CreateVulnerability: %v", err)
	}

	saved, err := db.SaveFindingRetest(&FindingRetest{
		VulnerabilityID: vuln.ID,
		Outcome:         "fixed",
		ExitCode:        1,
		Target:          "https://target.test/search",
		Conditions:      "  staging patched  ",
		FixedVersion:    " 1.2.3 ",
		Message:         "indicator absent",
		StatusBefore:    "confirmed",
		StatusAfter:     "fixed",
		StatusChanged:   true,
		EvidenceSHA256:  "abc123",
		ActorUserID:     "u1",
	})
	if err != nil {
		t.Fatalf("SaveFindingRetest: %v", err)
	}
	if saved.ID == "" || saved.Conditions != "staging patched" || saved.FixedVersion != "1.2.3" {
		t.Fatalf("saved retest not normalized: %+v", saved)
	}

	if err := db.AppendVulnerabilityRetestNote(vuln.ID, "first retest note"); err != nil {
		t.Fatalf("AppendVulnerabilityRetestNote: %v", err)
	}
	if err := db.AppendVulnerabilityRetestNote(vuln.ID, "second retest note"); err != nil {
		t.Fatalf("AppendVulnerabilityRetestNote second: %v", err)
	}
	got, err := db.GetVulnerability(vuln.ID)
	if err != nil {
		t.Fatalf("GetVulnerability: %v", err)
	}
	if got.Evidence != "original evidence bytes" || got.Description != "original description" || got.ReproSteps != "original steps" {
		t.Fatalf("retest history mutated original finding fields: %+v", got)
	}
	if !strings.Contains(got.RetestNotes, "first retest note") || !strings.Contains(got.RetestNotes, "second retest note") {
		t.Fatalf("retest notes were not appended: %q", got.RetestNotes)
	}

	list, err := db.ListFindingRetests(vuln.ID)
	if err != nil || len(list) != 1 {
		t.Fatalf("ListFindingRetests = %+v, err=%v", list, err)
	}
	if list[0].Outcome != "fixed" || !list[0].StatusChanged || list[0].ActorUserID != "u1" || list[0].EvidenceSHA256 != "abc123" {
		t.Fatalf("listed retest = %+v", list[0])
	}

	if _, err := db.SaveFindingRetest(&FindingRetest{VulnerabilityID: vuln.ID, Outcome: "maybe"}); err == nil {
		t.Fatal("expected invalid outcome to be rejected")
	}
	if _, err := db.SaveFindingRetest(&FindingRetest{VulnerabilityID: vuln.ID, Outcome: "fixed", Conditions: strings.Repeat("x", 501)}); err == nil {
		t.Fatal("expected oversized conditions to be rejected")
	}
	if _, err := db.SaveFindingRetest(&FindingRetest{VulnerabilityID: vuln.ID, Outcome: "fixed", FixedVersion: strings.Repeat("x", 201)}); err == nil {
		t.Fatal("expected oversized fixed_version to be rejected")
	}

	// Deleting the finding must clean up its retest history instead of leaving
	// orphaned rows behind.
	if err := db.DeleteVulnerability(vuln.ID); err != nil {
		t.Fatalf("DeleteVulnerability: %v", err)
	}
	if left, err := db.ListFindingRetests(vuln.ID); err != nil || len(left) != 0 {
		t.Fatalf("retest history after delete = %+v, err=%v", left, err)
	}
}
