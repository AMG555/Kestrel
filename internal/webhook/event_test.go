package webhook

import (
	"testing"
	"time"
)

func TestNormalizeEventType(t *testing.T) {
	for _, ok := range []string{"vulnerability.detected", "RUN.COMPLETED", " run.failed "} {
		if _, err := NormalizeEventType(ok); err != nil {
			t.Errorf("NormalizeEventType(%q) = %v, want ok", ok, err)
		}
	}
	if _, err := NormalizeEventType("run.paused"); err == nil {
		t.Fatal("an unknown event type was accepted")
	}
}

func TestParseEventFilter(t *testing.T) {
	if f, err := ParseEventFilter(nil); err != nil || f != nil {
		t.Fatalf("empty filter = %v err=%v, want nil/default-all", f, err)
	}
	f, err := ParseEventFilter([]string{"run.completed", "vulnerability.detected"})
	if err != nil {
		t.Fatal(err)
	}
	if !f[EventRunCompleted] || !f[EventVulnerabilityDetected] || f[EventRunFailed] {
		t.Fatalf("filter = %v", f)
	}
	if _, err := ParseEventFilter([]string{"nope"}); err == nil {
		t.Fatal("an unknown event in a filter was accepted")
	}
}

func TestShouldAlertDefaultsToHigh(t *testing.T) {
	if ShouldAlert("medium", "high") {
		t.Fatal("medium should not meet a high threshold")
	}
	if !ShouldAlert("critical", "high") {
		t.Fatal("critical should meet a high threshold")
	}
	if ShouldAlert("low", "") {
		t.Fatal("an empty minimum defaults to high, so low must not pass")
	}
	if ShouldAlert("weird", "") {
		t.Fatal("an unknown severity must not pass a high threshold")
	}
}

func TestNewRunEventStatus(t *testing.T) {
	if e := NewRunEvent("completed", "c", "p", "", 5, time.Time{}); e.Event != EventRunCompleted || e.Run == nil {
		t.Fatalf("completed event = %+v", e)
	}
	if e := NewRunEvent("failed", "c", "p", "boom", 5, time.Time{}); e.Event != EventRunFailed || e.Run.Error != "boom" {
		t.Fatalf("failed event = %+v", e)
	}
}
