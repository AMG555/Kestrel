package siemexport

import (
	"testing"

	"kestrel/internal/database"
)

// TestFindingsMarksUnratedSeverity pins that a stored severity outside the
// closed vocabulary is projected as unrated, so the emitters never let a
// collector bucket it on a fabricated score.
func TestFindingsMarksUnratedSeverity(t *testing.T) {
	out := Findings([]*database.Vulnerability{
		{ID: "v-1", Title: "Rated", Severity: "high"},
		{ID: "v-2", Title: "Unknown", Severity: "sev:critical"},
		{ID: "v-3", Title: "Empty", Severity: ""},
	})
	if len(out) != 3 {
		t.Fatalf("expected 3 findings, got %d", len(out))
	}
	if out[0].SeverityUnrated {
		t.Fatalf("a known severity was marked unrated: %+v", out[0])
	}
	if !out[1].SeverityUnrated {
		t.Fatalf("an unknown severity was not marked unrated: %+v", out[1])
	}
	if !out[2].SeverityUnrated {
		t.Fatalf("an empty severity was not marked unrated: %+v", out[2])
	}
}
