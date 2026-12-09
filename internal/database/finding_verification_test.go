package database

import "testing"

func TestSaveVerification_ValidatesVerdict(t *testing.T) {
	db := newSuppressionTestDB(t)

	if _, err := db.SaveVerification(&FindingVerification{VulnerabilityID: "v1", Verdict: "definitely"}); err == nil {
		t.Fatal("expected invalid verdict to be rejected")
	}
	if _, err := db.SaveVerification(&FindingVerification{Verdict: "verified"}); err == nil {
		t.Fatal("expected missing vulnerability id to be rejected")
	}
	if _, err := db.SaveVerification(nil); err == nil {
		t.Fatal("expected nil verification to be rejected")
	}
}

func TestLatestVerificationAndMap(t *testing.T) {
	db := newSuppressionTestDB(t)

	if _, err := db.SaveVerification(&FindingVerification{VulnerabilityID: "v1", ProjectID: "p1", Verdict: "inconclusive", Method: "differential"}); err != nil {
		t.Fatalf("save: %v", err)
	}
	if _, err := db.SaveVerification(&FindingVerification{VulnerabilityID: "v1", ProjectID: "p1", Verdict: "verified", Method: "oob", Evidence: "callback received"}); err != nil {
		t.Fatalf("save: %v", err)
	}

	latest, err := db.GetLatestVerification("v1")
	if err != nil {
		t.Fatalf("latest: %v", err)
	}
	if latest == nil || latest.Verdict != "verified" || latest.Method != "oob" {
		t.Fatalf("unexpected latest: %+v", latest)
	}

	missing, err := db.GetLatestVerification("nope")
	if err != nil || missing != nil {
		t.Fatalf("expected nil for unknown finding, got %+v err=%v", missing, err)
	}

	m, err := db.VerificationMap("p1")
	if err != nil {
		t.Fatalf("map: %v", err)
	}
	if m["v1"] != "verified" {
		t.Fatalf("map = %v", m)
	}
}
