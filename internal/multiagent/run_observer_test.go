package multiagent

import (
	"context"
	"errors"
	"testing"
	"time"
)

type recordingObserver struct {
	events []RunEvent
}

func (o *recordingObserver) OnRunFinish(ev RunEvent) { o.events = append(o.events, ev) }

type panicObserver struct{}

func (panicObserver) OnRunFinish(RunEvent) { panic("boom") }

func TestNotifyRunFinishDefaultAndContext(t *testing.T) {
	prev := currentRunObserver()
	defer SetRunObserver(prev)
	SetRunObserver(nil)

	scoped := &recordingObserver{}
	ctx := WithRunObserver(context.Background(), scoped)
	NotifyRunFinish(ctx, RunEvent{ConversationID: "c", Status: "completed"})
	if len(scoped.events) != 1 {
		t.Fatal("the context observer was not notified")
	}

	global := &recordingObserver{}
	SetRunObserver(global)
	NotifyRunFinish(context.Background(), RunEvent{ConversationID: "c2", Status: "failed"})
	if len(global.events) != 1 {
		t.Fatal("the process-wide observer was not notified")
	}

	// A context observer wins over the process-wide one.
	scoped2 := &recordingObserver{}
	NotifyRunFinish(WithRunObserver(context.Background(), scoped2), RunEvent{})
	if len(scoped2.events) != 1 || len(global.events) != 1 {
		t.Fatal("the context observer did not take precedence over the default")
	}
}

func TestNotifyRunFinishContainsPanic(t *testing.T) {
	prev := currentRunObserver()
	defer SetRunObserver(prev)
	SetRunObserver(panicObserver{})
	NotifyRunFinish(context.Background(), RunEvent{}) // must not propagate the panic
}

func TestNotifyRunFinishDerivesStatus(t *testing.T) {
	prev := currentRunObserver()
	defer SetRunObserver(prev)
	rec := &recordingObserver{}
	SetRunObserver(rec)

	notifyRunFinish(context.Background(), "c", "p", nil, time.Now())
	notifyRunFinish(context.Background(), "c", "p", errors.New("kaboom"), time.Now())

	if len(rec.events) != 2 {
		t.Fatalf("events = %d, want 2", len(rec.events))
	}
	if rec.events[0].Status != "completed" || rec.events[0].Error != "" {
		t.Fatalf("success event = %+v", rec.events[0])
	}
	if rec.events[1].Status != "failed" || rec.events[1].Error != "kaboom" {
		t.Fatalf("failure event = %+v", rec.events[1])
	}
	if rec.events[0].At.IsZero() {
		t.Fatal("event time was not stamped")
	}
}
