package handler

import (
	"encoding/json"
	"net/http"
	"testing"

	"kestrel/internal/database"

	"go.uber.org/zap"
)

func TestPushSteeringNoteDeliversToBoundTurnLoop(t *testing.T) {
	tm := NewAgentTaskManager()
	if _, err := tm.StartTask("conv-1", "go", func(error) {}); err != nil {
		t.Fatalf("StartTask: %v", err)
	}

	// No TurnLoop bound yet: the note is not delivered and nothing panics.
	if tm.PushSteeringNote("conv-1", "hello") {
		t.Fatal("no bound loop should not accept a steering note")
	}

	var got string
	unregister := tm.BindAgentTurnLoopInterrupt("conv-1", func(note string) bool {
		got = note
		return true
	})
	if !tm.PushSteeringNote("conv-1", "hello") {
		t.Fatal("bound loop should accept a steering note")
	}
	if got != "hello" {
		t.Fatalf("note = %q, want hello", got)
	}
	unregister()
	if tm.PushSteeringNote("conv-1", "hello") {
		t.Fatal("after unbinding, the note should not be delivered")
	}

	if tm.PushSteeringNote("unknown", "hello") {
		t.Fatal("an unknown conversation should not accept a steering note")
	}
	if tm.PushSteeringNote("conv-1", "   ") {
		t.Fatal("an empty note should be rejected")
	}
}

func TestSteerAgentRunEnqueuesAndSignals(t *testing.T) {
	db, user := setupConversationRBACTest(t)
	conv, err := db.CreateConversation("steered", database.ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AssignResourceToUser(user.ID, "conversation", conv.ID); err != nil {
		t.Fatal(err)
	}
	tasks := NewAgentTaskManager()
	if _, err := tasks.StartTask(conv.ID, "scan", func(error) {}); err != nil {
		t.Fatal(err)
	}
	var signaled string
	unregister := tasks.BindAgentTurnLoopInterrupt(conv.ID, func(note string) bool {
		signaled = note
		return true
	})
	defer unregister()

	h := &AgentHandler{db: db, tasks: tasks, logger: zap.NewNop()}
	w := performAssignedHandler(user, http.MethodPost, "/api/agent-loop/steer", map[string]string{
		"conversationId": conv.ID,
		"kind":           "focus",
		"target":         "auth flow",
		"text":           "prioritize login",
	}, h.SteerAgentRun)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", w.Code, w.Body.String())
	}
	var resp struct {
		Status   string `json:"status"`
		Signaled bool   `json:"signaled"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Status != "steering_queued" || !resp.Signaled {
		t.Fatalf("response = %+v", resp)
	}
	if signaled != steeringWakeNote {
		t.Fatalf("live signal note = %q", signaled)
	}

	pending, err := db.ListSteeringDirectives(conv.ID, false, 0)
	if err != nil || len(pending) != 1 {
		t.Fatalf("pending = %d err=%v", len(pending), err)
	}
	if pending[0].Kind != "focus" || pending[0].Target != "auth flow" || pending[0].Actor != "operator" {
		t.Fatalf("stored directive = %+v", pending[0])
	}
}

func TestSteerAgentRunWithoutRunningTaskStillQueues(t *testing.T) {
	db, user := setupConversationRBACTest(t)
	conv, err := db.CreateConversation("idle", database.ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AssignResourceToUser(user.ID, "conversation", conv.ID); err != nil {
		t.Fatal(err)
	}
	h := &AgentHandler{db: db, tasks: NewAgentTaskManager(), logger: zap.NewNop()}
	w := performAssignedHandler(user, http.MethodPost, "/api/agent-loop/steer", map[string]string{
		"conversationId": conv.ID,
		"kind":           "note",
		"text":           "keep it quiet",
	}, h.SteerAgentRun)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", w.Code, w.Body.String())
	}
	var resp struct {
		Signaled bool `json:"signaled"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Signaled {
		t.Fatalf("no run should mean no live signal: %+v", resp)
	}
	if pending, _ := db.ListSteeringDirectives(conv.ID, false, 0); len(pending) != 1 {
		t.Fatalf("directive not queued: %+v", pending)
	}
}

func TestSteerAgentRunRejectsForeignConversation(t *testing.T) {
	db, user := setupConversationRBACTest(t)
	foreign, err := db.CreateConversation("foreign", database.ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	h := &AgentHandler{db: db, tasks: NewAgentTaskManager(), logger: zap.NewNop()}
	w := performAssignedHandler(user, http.MethodPost, "/api/agent-loop/steer", map[string]string{
		"conversationId": foreign.ID,
		"kind":           "note",
		"text":           "nope",
	}, h.SteerAgentRun)
	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403: %s", w.Code, w.Body.String())
	}
}

func TestSteerAgentRunRejectsInvalidDirective(t *testing.T) {
	db, user := setupConversationRBACTest(t)
	conv, err := db.CreateConversation("invalid", database.ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AssignResourceToUser(user.ID, "conversation", conv.ID); err != nil {
		t.Fatal(err)
	}
	h := &AgentHandler{db: db, tasks: NewAgentTaskManager(), logger: zap.NewNop()}
	w := performAssignedHandler(user, http.MethodPost, "/api/agent-loop/steer", map[string]string{
		"conversationId": conv.ID,
		"kind":           "note",
	}, h.SteerAgentRun)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400: %s", w.Code, w.Body.String())
	}
}
