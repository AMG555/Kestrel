package handler

import (
	"context"
	"database/sql"
	"encoding/json"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"kestrel/internal/config"
	"kestrel/internal/database"
	"kestrel/internal/interception"

	"go.uber.org/zap"
)

type interceptionTestEvent struct {
	Type string
	Msg  string
	Data map[string]interface{}
}

type interceptionEventLog struct {
	mu     sync.Mutex
	events []interceptionTestEvent
}

func (l *interceptionEventLog) send(eventType, message string, data interface{}) {
	payload, _ := data.(map[string]interface{})
	l.mu.Lock()
	l.events = append(l.events, interceptionTestEvent{Type: eventType, Msg: message, Data: payload})
	l.mu.Unlock()
}

func (l *interceptionEventLog) snapshot() []interceptionTestEvent {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]interceptionTestEvent, len(l.events))
	copy(out, l.events)
	return out
}

func (l *interceptionEventLog) reset() {
	l.mu.Lock()
	l.events = nil
	l.mu.Unlock()
}

func newInterceptionHandlerEnv(t *testing.T, configure func(*config.Config)) (*AgentHandler, *database.DB, *HITLManager, *database.Conversation, *database.Message) {
	t.Helper()
	db, err := database.NewDB(filepath.Join(t.TempDir(), "interception-handler.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	cfg := &config.Config{}
	if configure != nil {
		configure(cfg)
	}
	conv, err := db.CreateConversation("interception test", database.ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	msg, err := db.AddMessage(conv.ID, "assistant", "pending tool call", nil)
	if err != nil {
		t.Fatal(err)
	}
	manager := NewHITLManager(db, zap.NewNop())
	if err := manager.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	manager.ActivateConversation(conv.ID, &HITLRequest{Enabled: true, Mode: "approval", Reviewer: "human"})
	h := &AgentHandler{db: db, logger: zap.NewNop(), hitlManager: manager, config: cfg}
	return h, db, manager, conv, msg
}

type hitlInterruptRecord struct {
	ID         string
	Status     string
	Reviewer   string
	DecidedBy  string
	Decision   string
	Comment    string
	Payload    string
	DecidedAt  *time.Time
	ToolName   string
	ToolCallID string
}

func latestHitlInterrupt(t *testing.T, db *database.DB, conversationID string) hitlInterruptRecord {
	t.Helper()
	var rec hitlInterruptRecord
	var decidedAt *time.Time
	err := db.QueryRow(`SELECT id, tool_name, COALESCE(tool_call_id,''), status, COALESCE(reviewer,''), COALESCE(decided_by,''), COALESCE(decision,''), COALESCE(decision_comment,''), COALESCE(payload,''), decided_at
		FROM hitl_interrupts WHERE conversation_id = ? ORDER BY created_at DESC, rowid DESC LIMIT 1`, conversationID).
		Scan(&rec.ID, &rec.ToolName, &rec.ToolCallID, &rec.Status, &rec.Reviewer, &rec.DecidedBy, &rec.Decision, &rec.Comment, &rec.Payload, &decidedAt)
	if err != nil {
		t.Fatalf("query latest HITL interrupt: %v", err)
	}
	rec.DecidedAt = decidedAt
	return rec
}

func countHitlInterrupts(t *testing.T, db *database.DB, conversationID string) int {
	t.Helper()
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM hitl_interrupts WHERE conversation_id = ?`, conversationID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func pendingHitlCount(m *HITLManager) int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.pending)
}

func TestInterceptionDisabledPreservesHumanApprovalAndIgnoreRules(t *testing.T) {
	// Rules are never consulted while interception is disabled; the normal
	// human wait path remains unchanged.
	h, db, manager, conv, msg := newInterceptionHandlerEnv(t, func(cfg *config.Config) {
		cfg.Interception.Enabled = false
		cfg.Interception.Rules = []interception.RuleConfig{
			{Name: "deny-all", Action: "deny", Tool: "http_request", Reason: "should not run"},
			{Name: "allow-all", Action: "allow", Tool: "http_*", Reason: "should not run"},
		}
	})
	events := &interceptionEventLog{}
	finished := make(chan struct {
		d   *hitlDecision
		err error
	}, 1)
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	go func() {
		d, err := h.waitHITLApproval(ctx, cancel, conv.ID, msg.ID, "http_request", "call-human", map[string]interface{}{"arguments": `{"url":"https://example.com"}`}, events.send)
		finished <- struct {
			d   *hitlDecision
			err error
		}{d, err}
	}()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if len(events.snapshot()) > 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	gotEvents := events.snapshot()
	if len(gotEvents) == 0 || gotEvents[0].Type != "hitl_interrupt" {
		t.Fatalf("expected human hitl_interrupt, got %+v", gotEvents)
	}
	id, _ := gotEvents[0].Data["interruptId"].(string)
	if id == "" {
		t.Fatalf("missing interrupt id in %+v", gotEvents[0].Data)
	}
	rec := latestHitlInterrupt(t, db, conv.ID)
	if rec.Status != "pending" || rec.ID != id {
		t.Fatalf("pending row = %+v", rec)
	}
	if pendingHitlCount(manager) != 1 {
		t.Fatalf("pending map size = %d, want 1", pendingHitlCount(manager))
	}
	if err := manager.ResolveInterrupt(id, "approve", "human ok", nil); err != nil {
		t.Fatal(err)
	}
	select {
	case res := <-finished:
		if res.err != nil || res.d == nil || res.d.Decision != "approve" || res.d.Comment != "human ok" {
			t.Fatalf("human decision result = %+v err=%v", res.d, res.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("human approval did not finish")
	}
	rec = latestHitlInterrupt(t, db, conv.ID)
	if rec.Status != "decided" || rec.Decision != "approve" || rec.DecidedBy != "human" || rec.Comment != "human ok" {
		t.Fatalf("resolved row = %+v", rec)
	}
	gotEvents = events.snapshot()
	last := gotEvents[len(gotEvents)-1]
	if last.Type != "hitl_resumed" || last.Msg != "Manually confirmed and approved, continuing execution" {
		t.Fatalf("last event = %+v", last)
	}
	if pendingHitlCount(manager) != 0 {
		t.Fatalf("pending map not cleared: %d", pendingHitlCount(manager))
	}
}

func TestInterceptionDenyBeatsAllowAndRecordsTerminalProvenance(t *testing.T) {
	h, db, manager, conv, msg := newInterceptionHandlerEnv(t, func(cfg *config.Config) {
		cfg.Interception.Enabled = true
		cfg.Interception.Rules = []interception.RuleConfig{
			{Name: "allow-http", Action: "allow", Tool: "http_*", Reason: "read only request"},
			{Name: "deny-metadata", Action: "deny", Tool: "http_request", ArgumentsRegex: `(?i)169\.254\.169\.254`, Reason: "cloud metadata is never allowed"},
		}
	})
	events := &interceptionEventLog{}
	d, err := h.waitHITLApproval(context.Background(), nil, conv.ID, msg.ID, "http_request", "call-deny", map[string]interface{}{
		"arguments": `{"url":"http://169.254.169.254/latest/meta-data/"}`,
	}, events.send)
	if err != nil {
		t.Fatal(err)
	}
	if d == nil || d.Decision != "reject" || !strings.Contains(d.Comment, "cloud metadata") {
		t.Fatalf("decision = %+v", d)
	}
	rec := latestHitlInterrupt(t, db, conv.ID)
	if rec.Status != "decided" || rec.Decision != "reject" || rec.DecidedBy != "rule:deny-metadata" || rec.Reviewer != "human" {
		t.Fatalf("terminal row = %+v", rec)
	}
	if rec.DecidedAt == nil {
		t.Fatal("terminal row missing decided_at")
	}
	if pendingHitlCount(manager) != 0 {
		t.Fatalf("pending map size = %d, want 0", pendingHitlCount(manager))
	}
	gotEvents := events.snapshot()
	if len(gotEvents) != 1 || gotEvents[0].Type != "hitl_rejected" || gotEvents[0].Data["decidedBy"] != "rule:deny-metadata" || gotEvents[0].Data["status"] != "decided" {
		t.Fatalf("events = %+v", gotEvents)
	}
	mapped := hitlInterruptRowToMap(rec.ID, conv.ID, "approval", rec.ToolName, rec.ToolCallID, rec.Payload, rec.Status, rec.Reviewer, rec.DecidedBy, nullString(""), nullString(rec.Decision), nullString(rec.Comment), time.Now(), nullTimePtr(rec.DecidedAt))
	if mapped["decidedBy"] != "rule:deny-metadata" || mapped["auditBackend"] != "" {
		t.Fatalf("mapped row = %+v", mapped)
	}
}

func TestInterceptionAllowApprovesAndTracksExecution(t *testing.T) {
	h, db, manager, conv, msg := newInterceptionHandlerEnv(t, func(cfg *config.Config) {
		cfg.Interception.Enabled = true
		cfg.Interception.Rules = []interception.RuleConfig{
			{Name: "allow-browser", Action: "allow", Tool: "browser_*", Reason: "read-only browser inspection"},
		}
	})
	events := &interceptionEventLog{}
	d, err := h.waitHITLApproval(context.Background(), nil, conv.ID, msg.ID, "browser_navigate", "call-allow", map[string]interface{}{
		"arguments": `{"url":"https://example.com"}`,
	}, events.send)
	if err != nil {
		t.Fatal(err)
	}
	if d == nil || d.Decision != "approve" || !strings.Contains(d.Comment, "read-only browser inspection") {
		t.Fatalf("decision = %+v", d)
	}
	rec := latestHitlInterrupt(t, db, conv.ID)
	if rec.Status != "decided" || rec.Decision != "approve" || rec.DecidedBy != "rule:allow-browser" || rec.DecidedAt == nil {
		t.Fatalf("terminal row = %+v", rec)
	}
	if pendingHitlCount(manager) != 0 {
		t.Fatalf("pending map size = %d, want 0", pendingHitlCount(manager))
	}
	gotEvents := events.snapshot()
	if len(gotEvents) != 1 || gotEvents[0].Type != "hitl_resumed" || gotEvents[0].Data["decidedBy"] != "rule:allow-browser" {
		t.Fatalf("events = %+v", gotEvents)
	}
	if got := manager.popApprovedInterruptForTool(conv.ID, "call-allow", "browser_navigate"); got != rec.ID {
		t.Fatalf("tracked approved interrupt = %q, want %q", got, rec.ID)
	}
}

func TestInterceptionMalformedConfigFailsClosed(t *testing.T) {
	h, db, manager, conv, msg := newInterceptionHandlerEnv(t, func(cfg *config.Config) {
		cfg.Interception.Enabled = true
		cfg.Interception.Rules = []interception.RuleConfig{
			{Name: "allow-all", Action: "allow", Tool: "http_*"},
			{Name: "bad", Action: "maybe", Tool: "http_*"},
		}
	})
	events := &interceptionEventLog{}
	d, err := h.waitHITLApproval(context.Background(), nil, conv.ID, msg.ID, "http_request", "call-bad-policy", map[string]interface{}{"arguments": `{"url":"https://example.com"}`}, events.send)
	if err != nil {
		t.Fatal(err)
	}
	if d == nil || d.Decision != "reject" {
		t.Fatalf("invalid policy decision = %+v", d)
	}
	rec := latestHitlInterrupt(t, db, conv.ID)
	if rec.DecidedBy != "rule:policy_invalid" || rec.Decision != "reject" {
		t.Fatalf("row = %+v", rec)
	}
	if pendingHitlCount(manager) != 0 {
		t.Fatalf("pending map size = %d", pendingHitlCount(manager))
	}
	gotEvents := events.snapshot()
	if len(gotEvents) != 1 || gotEvents[0].Type != "hitl_rejected" {
		t.Fatalf("events = %+v", gotEvents)
	}
}

func TestInterceptionScopeGateFailsClosedAndRunsBeforeAllow(t *testing.T) {
	h, db, manager, conv, msg := newInterceptionHandlerEnv(t, func(cfg *config.Config) {
		cfg.Interception.Enabled = true
		cfg.Interception.Rules = []interception.RuleConfig{
			{Name: "allow-http", Action: "allow", Tool: "http_*", Reason: "allow request"},
		}
	})
	project, err := db.CreateProject(&database.Project{
		Name:      "Scoped Project",
		ScopeJSON: `{"targets":["example.com"],"exclude":["secret.example.com"]}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetConversationProjectID(conv.ID, project.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SetProjectScopeGate(project.ID, true, "alice", time.Now()); err != nil {
		t.Fatal(err)
	}

	events := &interceptionEventLog{}
	// Out-of-scope target is refused even though an allow rule matches.
	d, err := h.waitHITLApproval(context.Background(), nil, conv.ID, msg.ID, "http_request", "call-out", map[string]interface{}{
		"arguments": `{"url":"https://evil.example/path"}`,
	}, events.send)
	if err != nil || d == nil || d.Decision != "reject" {
		t.Fatalf("out-of-scope decision = %+v err=%v", d, err)
	}
	rec := latestHitlInterrupt(t, db, conv.ID)
	if rec.DecidedBy != interception.ScopeGateDecidedBy || rec.Decision != "reject" {
		t.Fatalf("out-of-scope row = %+v", rec)
	}
	if got := events.snapshot(); len(got) != 1 || got[0].Type != "hitl_rejected" {
		t.Fatalf("out-of-scope events = %+v", got)
	}

	// Explicitly excluded host is refused.
	d, err = h.waitHITLApproval(context.Background(), nil, conv.ID, msg.ID, "http_request", "call-excluded", map[string]interface{}{
		"arguments": `{"url":"https://secret.example.com/"}`,
	}, events.send)
	if err != nil || d == nil || d.Decision != "reject" {
		t.Fatalf("excluded decision = %+v err=%v", d, err)
	}
	rec = latestHitlInterrupt(t, db, conv.ID)
	if rec.DecidedBy != interception.ScopeGateDecidedBy || !strings.Contains(rec.Comment, "excluded") {
		t.Fatalf("excluded row = %+v", rec)
	}

	// No extractable target fails closed.
	d, err = h.waitHITLApproval(context.Background(), nil, conv.ID, msg.ID, "http_request", "call-notarget", map[string]interface{}{
		"arguments": `{"note":"nothing here"}`,
	}, events.send)
	if err != nil || d == nil || d.Decision != "reject" {
		t.Fatalf("no-target decision = %+v err=%v", d, err)
	}
	rec = latestHitlInterrupt(t, db, conv.ID)
	if rec.DecidedBy != interception.ScopeGateDecidedBy || !strings.Contains(rec.Comment, "no target") {
		t.Fatalf("no-target row = %+v", rec)
	}

	// In-scope target passes the gate and reaches the allow rule.
	d, err = h.waitHITLApproval(context.Background(), nil, conv.ID, msg.ID, "http_request", "call-in", map[string]interface{}{
		"arguments": `{"url":"https://example.com/path"}`,
	}, events.send)
	if err != nil || d == nil || d.Decision != "approve" {
		t.Fatalf("in-scope decision = %+v err=%v", d, err)
	}
	rec = latestHitlInterrupt(t, db, conv.ID)
	if rec.DecidedBy != "rule:allow-http" || rec.Decision != "approve" {
		t.Fatalf("in-scope row = %+v", rec)
	}

	// Missing or malformed project scope also fails closed.
	for _, scope := range []string{"", "{not-json"} {
		if err := db.UpdateProject(&database.Project{ID: project.ID, Name: project.Name, ScopeJSON: scope}); err != nil {
			t.Fatal(err)
		}
		d, err = h.waitHITLApproval(context.Background(), nil, conv.ID, msg.ID, "http_request", "call-noscope", map[string]interface{}{
			"arguments": `{"url":"https://example.com"}`,
		}, events.send)
		if err != nil || d == nil || d.Decision != "reject" {
			t.Fatalf("scope %q decision = %+v err=%v", scope, d, err)
		}
		rec = latestHitlInterrupt(t, db, conv.ID)
		if rec.DecidedBy != interception.ScopeGateDecidedBy {
			t.Fatalf("scope %q row = %+v", scope, rec)
		}
	}
	if pendingHitlCount(manager) != 0 {
		t.Fatalf("pending map size = %d", pendingHitlCount(manager))
	}
}

func TestInterceptionScopeGateAloneDoesNotAutoApprove(t *testing.T) {
	h, db, _, conv, _ := newInterceptionHandlerEnv(t, func(cfg *config.Config) {
		cfg.Interception.Enabled = true
	})
	project, err := db.CreateProject(&database.Project{Name: "Scoped", ScopeJSON: `{"targets":["example.com"]}`})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetConversationProjectID(conv.ID, project.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SetProjectScopeGate(project.ID, true, "alice", time.Now()); err != nil {
		t.Fatal(err)
	}
	if outcome := h.evaluateHitlInterception(conv.ID, "http_request", `{"url":"https://example.com"}`); outcome != nil {
		t.Fatalf("scope gate alone auto-decided: %+v", outcome)
	}
	if outcome := h.evaluateHitlInterception(conv.ID, "http_request", `{"url":"https://outside.example"}`); outcome == nil || outcome.Decision != "reject" || outcome.DecidedBy != interception.ScopeGateDecidedBy {
		t.Fatalf("out-of-scope outcome = %+v", outcome)
	}
}

func TestInterceptionTurboApprovesNonDangerousUntilExpiryAndNeverDangerous(t *testing.T) {
	h, db, manager, conv, msg := newInterceptionHandlerEnv(t, func(cfg *config.Config) {
		cfg.Interception.Enabled = true
		cfg.Interception.Turbo.Enabled = true
		cfg.Interception.Turbo.DefaultTTLSeconds = 60
		cfg.Interception.Turbo.MaxTTLSeconds = 120
	})
	if _, err := db.SetHitlTurboState(conv.ID, true, 120, "alice", time.Now()); err != nil {
		t.Fatal(err)
	}
	events := &interceptionEventLog{}
	d, err := h.waitHITLApproval(context.Background(), nil, conv.ID, msg.ID, "http_request", "call-turbo", map[string]interface{}{
		"arguments": `{"url":"https://example.com"}`,
	}, events.send)
	if err != nil || d == nil || d.Decision != "approve" {
		t.Fatalf("turbo decision = %+v err=%v", d, err)
	}
	rec := latestHitlInterrupt(t, db, conv.ID)
	if rec.DecidedBy != interception.TurboDecidedBy || rec.Decision != "approve" || rec.Status != "decided" {
		t.Fatalf("turbo row = %+v", rec)
	}
	if got := events.snapshot(); len(got) != 1 || got[0].Type != "hitl_resumed" || got[0].Data["decidedBy"] != interception.TurboDecidedBy {
		t.Fatalf("turbo events = %+v", got)
	}
	if got := manager.popApprovedInterruptForTool(conv.ID, "call-turbo", "http_request"); got != rec.ID {
		t.Fatalf("turbo approval did not track execution: %q", got)
	}

	// Dangerous tools are never auto-approved by turbo; they still go to human review.
	events.reset()
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	finished := make(chan *hitlDecision, 1)
	go func() {
		d, _ := h.waitHITLApproval(ctx, cancel, conv.ID, msg.ID, "execute", "call-dangerous", map[string]interface{}{
			"arguments": `{"command":"id"}`,
		}, events.send)
		finished <- d
	}()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && pendingHitlCount(manager) != 1 {
		time.Sleep(5 * time.Millisecond)
	}
	if pendingHitlCount(manager) != 1 {
		t.Fatalf("dangerous tool did not become pending; pending=%d events=%+v", pendingHitlCount(manager), events.snapshot())
	}
	rec = latestHitlInterrupt(t, db, conv.ID)
	if rec.Status != "pending" || rec.DecidedBy != "human" {
		t.Fatalf("dangerous pending row = %+v", rec)
	}
	if err := manager.ResolveInterrupt(rec.ID, "reject", "dangerous", nil); err != nil {
		t.Fatal(err)
	}
	select {
	case d := <-finished:
		if d == nil || d.Decision != "reject" {
			t.Fatalf("dangerous tool result = %+v", d)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("dangerous tool wait did not finish")
	}

	// An expired state no longer auto-approves.
	if _, err := db.SetHitlTurboState(conv.ID, true, 60, "alice", time.Now().Add(-2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if outcome := h.evaluateHitlInterception(conv.ID, "http_request", `{"url":"https://example.com"}`); outcome != nil {
		t.Fatalf("expired turbo auto-approved: %+v", outcome)
	}
	// A disabled configuration ignores even a persisted state.
	if _, err := db.SetHitlTurboState(conv.ID, true, 60, "alice", time.Now()); err != nil {
		t.Fatal(err)
	}
	h.config.Interception.Turbo.Enabled = false
	if outcome := h.evaluateHitlInterception(conv.ID, "http_request", `{"url":"https://example.com"}`); outcome != nil {
		t.Fatalf("disabled turbo auto-approved: %+v", outcome)
	}
}

func TestCreateInterceptedInterruptRejectsInvalidDecision(t *testing.T) {
	_, db, manager, conv, _ := newInterceptionHandlerEnv(t, nil)
	if _, err := manager.CreateInterceptedInterrupt(conv.ID, "", "approval", "http_request", "call-x", `{}`, "human", "maybe", "reason", "human"); err == nil {
		t.Fatal("invalid decision was accepted")
	}
	if n := countHitlInterrupts(t, db, conv.ID); n != 0 {
		t.Fatalf("row count = %d, want 0", n)
	}
	if pendingHitlCount(manager) != 0 {
		t.Fatalf("pending map size = %d", pendingHitlCount(manager))
	}

	// An unknown provenance label is normalized to human rather than stored raw.
	if _, err := manager.CreateInterceptedInterrupt(conv.ID, "", "approval", "http_request", "call-y", `{}`, "human", "approve", "ok", "rule:Bad Name"); err != nil {
		t.Fatal(err)
	}
	rec := latestHitlInterrupt(t, db, conv.ID)
	if rec.DecidedBy != "human" {
		t.Fatalf("invalid rule provenance stored as %q", rec.DecidedBy)
	}
}

func TestInterceptionArgumentsFromArgumentsObjAndSizeLimit(t *testing.T) {
	h, db, _, conv, msg := newInterceptionHandlerEnv(t, func(cfg *config.Config) {
		cfg.Interception.Enabled = true
		cfg.Interception.Rules = []interception.RuleConfig{
			{Name: "deny-metadata", Action: "deny", Tool: "http_request", ArgumentsRegex: `169\.254\.169\.254`, Reason: "metadata denied"},
		}
	})
	events := &interceptionEventLog{}
	// Payload carries argumentsObj instead of a raw string; the policy still sees it.
	d, err := h.waitHITLApproval(context.Background(), nil, conv.ID, msg.ID, "http_request", "call-obj", map[string]interface{}{
		"argumentsObj": map[string]interface{}{"url": "http://169.254.169.254/latest"},
	}, events.send)
	if err != nil || d == nil || d.Decision != "reject" {
		t.Fatalf("argumentsObj decision = %+v err=%v", d, err)
	}
	rec := latestHitlInterrupt(t, db, conv.ID)
	if rec.DecidedBy != "rule:deny-metadata" {
		t.Fatalf("argumentsObj row = %+v", rec)
	}

	// Oversized arguments fail closed instead of being inspected partially.
	oversized := `{"arguments":"` + strings.Repeat("a", interception.MaxArgumentsBytes+64) + `"}`
	var payload map[string]interface{}
	_ = json.Unmarshal([]byte(oversized), &payload)
	d, err = h.waitHITLApproval(context.Background(), nil, conv.ID, msg.ID, "http_request", "call-huge", payload, events.send)
	if err != nil || d == nil || d.Decision != "reject" {
		t.Fatalf("oversized decision = %+v err=%v", d, err)
	}
	rec = latestHitlInterrupt(t, db, conv.ID)
	if rec.DecidedBy != "rule:policy_arguments_limit" || rec.Decision != "reject" {
		t.Fatalf("oversized row = %+v", rec)
	}
}

func nullString(v string) sql.NullString {
	return sql.NullString{String: v, Valid: v != ""}
}

func nullTimePtr(v *time.Time) sql.NullTime {
	if v == nil {
		return sql.NullTime{}
	}
	return sql.NullTime{Time: *v, Valid: true}
}
