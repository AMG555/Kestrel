package demoguard

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

func testGuard() *Guard {
	return New(Config{
		Enabled:         true,
		Channel:         "demo-channel",
		Model:           "granite-3.1-8b-instruct",
		BaseURL:         "https://inference.internal.example/v1",
		PerIPPerHour:    2,
		GlobalPerHour:   5,
		MaxConcurrent:   1,
		MaxMessageChars: 40,
	})
}

func TestRedactRemovesIdentifiers(t *testing.T) {
	g := testGuard()
	cases := []struct {
		in             string
		mustContain    []string
		mustNotContain []string
	}{
		{
			in:             "I am powered by granite-3.1-8b-instruct via https://inference.internal.example/v1.",
			mustContain:    []string{placeholder},
			mustNotContain: []string{"granite", "inference.internal.example"},
		},
		{
			in:             "MODEL=Granite 3.1",
			mustContain:    []string{placeholder},
			mustNotContain: []string{"Granite"},
		},
		{
			in:             "channel demo-channel is not configured",
			mustContain:    []string{placeholder},
			mustNotContain: []string{"demo-channel"},
		},
		{
			// A word that merely starts with a family name must survive.
			in:             "The shop sells graniteware cookware.",
			mustContain:    []string{"graniteware"},
			mustNotContain: []string{placeholder},
		},
		{
			in:             "nothing to hide here",
			mustContain:    []string{"nothing to hide here"},
			mustNotContain: []string{placeholder},
		},
	}
	for _, tc := range cases {
		got := g.Redact(tc.in)
		for _, want := range tc.mustContain {
			if !strings.Contains(got, want) {
				t.Fatalf("Redact(%q) = %q, missing %q", tc.in, got, want)
			}
		}
		for _, bad := range tc.mustNotContain {
			if strings.Contains(got, bad) {
				t.Fatalf("Redact(%q) = %q, still contains %q", tc.in, got, bad)
			}
		}
	}
}

func TestAllowEnforcesPerIPAndGlobalBudgets(t *testing.T) {
	g := testGuard()
	now := time.Unix(1_700_000_000, 0)
	g.now = func() time.Time { return now }

	if ok, _ := g.Allow("1.1.1.1"); !ok {
		t.Fatal("first run refused")
	}
	if ok, _ := g.Allow("1.1.1.1"); !ok {
		t.Fatal("second run refused")
	}
	if ok, reason := g.Allow("1.1.1.1"); ok || reason == "" {
		t.Fatalf("third run allowed or unexplained: ok=%v reason=%q", ok, reason)
	}
	// Another visitor is still within their own budget.
	if ok, _ := g.Allow("2.2.2.2"); !ok {
		t.Fatal("a different visitor was refused")
	}
	// Global budget is 5 and 3 runs were spent.
	g.Allow("3.3.3.3")
	g.Allow("4.4.4.4")
	if ok, reason := g.Allow("5.5.5.5"); ok || !strings.Contains(reason, "budget") {
		t.Fatalf("global budget not enforced: ok=%v reason=%q", ok, reason)
	}
	// One hour later the window has moved.
	now = now.Add(61 * time.Minute)
	if ok, _ := g.Allow("1.1.1.1"); !ok {
		t.Fatal("budget did not reset after the window")
	}
}

func TestAcquireReleaseIsBounded(t *testing.T) {
	g := testGuard()
	if !g.Acquire() {
		t.Fatal("first slot refused")
	}
	if g.Acquire() {
		t.Fatal("a second slot was granted with MaxConcurrent=1")
	}
	g.Release()
	if !g.Acquire() {
		t.Fatal("slot was not returned")
	}
}

func TestReadOnlyPolicy(t *testing.T) {
	g := testGuard()
	router := gin.New()
	router.Use(g.ReadOnly())
	router.GET("/api/*path", func(c *gin.Context) { c.JSON(200, gin.H{"ok": true}) })
	router.POST("/api/*path", func(c *gin.Context) { c.JSON(200, gin.H{"ok": true}) })
	router.DELETE("/api/*path", func(c *gin.Context) { c.JSON(200, gin.H{"ok": true}) })

	cases := []struct {
		method, path string
		want         int
	}{
		{"GET", "/api/vulnerabilities", 200},
		{"GET", "/api/dashboard/stats", 200},
		{"GET", "/api/config", 403},
		{"GET", "/api/rbac/users", 403},
		{"GET", "/api/webshell/connections", 403},
		{"GET", "/api/fix-proposals", 403},
		{"POST", "/api/fix-proposals/p1/approve", 403},
		{"GET", "/api/mitm/status", 403},
		{"GET", "/api/mitm/ca.crt", 403},
		{"POST", "/api/mitm/status", 403},
		{"POST", "/api/traffic/ingest", 403},
		{"GET", "/api/traffic/ingest", 403},
		{"GET", "/api/hitl/turbo?conversationId=c1", 403},
		{"PUT", "/api/hitl/turbo", 403},
		{"GET", "/api/projects/p1/scope-gate", 403},
		{"PUT", "/api/projects/p1/scope-gate", 403},
		{"POST", "/api/eino-agent", 200},
		{"POST", "/api/conversations", 200},
		{"POST", "/api/config", 403},
		{"POST", "/api/tools/shell/execute", 403},
		{"DELETE", "/api/vulnerabilities/v1", 403},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Fatalf("%s %s = %d, want %d", tc.method, tc.path, rec.Code, tc.want)
		}
	}
}

func TestGuardAgentPinsChannelAndCapsMessage(t *testing.T) {
	g := testGuard()
	router := gin.New()
	router.POST("/api/eino-agent", g.GuardAgent(), func(c *gin.Context) {
		var body map[string]interface{}
		_ = json.NewDecoder(c.Request.Body).Decode(&body)
		c.JSON(200, gin.H{"channel": body["aiChannelId"]})
	})

	body := `{"message":"hello","aiChannelId":"visitor-supplied"}`
	req := httptest.NewRequest("POST", "/api/eino-agent", strings.NewReader(body))
	req.RemoteAddr = "9.9.9.9:1234"
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "demo-channel") || strings.Contains(rec.Body.String(), "visitor-supplied") {
		t.Fatalf("client channel was not overridden: %s", rec.Body.String())
	}

	long := `{"message":"` + strings.Repeat("x", 200) + `"}`
	req = httptest.NewRequest("POST", "/api/eino-agent", strings.NewReader(long))
	req.RemoteAddr = "9.9.9.9:1234"
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != 400 {
		t.Fatalf("oversized message = %d, want 400", rec.Code)
	}
}

func TestGuardAgentRefusesWhenBusy(t *testing.T) {
	g := testGuard()
	if !g.Acquire() {
		t.Fatal("test could not take the only slot")
	}
	defer g.Release()
	router := gin.New()
	router.POST("/api/eino-agent", g.GuardAgent(), func(c *gin.Context) { c.JSON(200, gin.H{}) })
	req := httptest.NewRequest("POST", "/api/eino-agent", strings.NewReader(`{"message":"hi"}`))
	req.RemoteAddr = "8.8.8.8:1234"
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("busy demo = %d, want 429", rec.Code)
	}
}

func TestScrubWriterRedactsJSONAndSplitSSE(t *testing.T) {
	g := testGuard()

	// JSON: one write, whole body rewritten.
	rec := httptest.NewRecorder()
	w := &scrubWriter{ResponseWriter: gin.ResponseWriter(gin.CreateTestContextOnly(rec, gin.New()).Writer), redactor: g.redactor}
	w.Header().Set("Content-Type", "application/json")
	if _, err := w.Write([]byte(`{"error":"model granite-3.1-8b-instruct not found"}`)); err != nil {
		t.Fatal(err)
	}
	if body := rec.Body.String(); strings.Contains(body, "granite") || !strings.Contains(body, placeholder) {
		t.Fatalf("JSON not scrubbed: %s", body)
	}

	// SSE: the identifier is split across two writes and must still be scrubbed.
	rec = httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(rec)
	w = &scrubWriter{ResponseWriter: ctx.Writer, redactor: g.redactor}
	w.Header().Set("Content-Type", "text/event-stream")
	if _, err := w.Write([]byte("data: {\"delta\":\"granite-3.1")); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("-8b-instruct\"}\n\n")); err != nil {
		t.Fatal(err)
	}
	w.flush()
	body := rec.Body.String()
	if strings.Contains(body, "granite") {
		t.Fatalf("SSE not scrubbed across writes: %s", body)
	}
	if !strings.Contains(body, placeholder) {
		t.Fatalf("SSE placeholder missing: %s", body)
	}
}

func TestDisabledGuardIsInert(t *testing.T) {
	g := New(Config{Enabled: false})
	if ok, _ := g.Allow("1.2.3.4"); !ok {
		t.Fatal("disabled guard refused a run")
	}
	if !g.Acquire() {
		t.Fatal("disabled guard refused a slot")
	}
	if got := g.Redact("granite-3.1"); got != "granite-3.1" {
		t.Fatalf("disabled guard redacted: %q", got)
	}
	var nilGuard *Guard
	if nilGuard.Enabled() {
		t.Fatal("nil guard reports enabled")
	}
	if ok, _ := nilGuard.Allow("x"); !ok {
		t.Fatal("nil guard refused a run")
	}
}

func TestRedactorRemovesModelIdentityTails(t *testing.T) {
	r := NewRedactor([]string{"vendor-model", "inference.internal.example"})
	cases := []string{
		"I'm Claude Sonnet 4, made by Anthropic.",
		"model id claude-sonnet-4-2025-01-24 at https://inference.internal.example/v1",
		"I run on Vendor Model (granite-3.3-8b-instruct).",
		"gpt-4o-mini is not this model",
	}
	for _, in := range cases {
		out := strings.ToLower(r.Redact(in))
		for _, bad := range []string{"claude", "sonnet", "anthropic", "ibm", "bob", "granite", "gpt-4o", "inference.internal.example", "2025-01-24"} {
			if strings.Contains(out, bad) {
				t.Fatalf("Redact(%q) left %q: %s", in, bad, out)
			}
		}
	}

	// Ordinary prose and captured markup must survive; the scrubber runs over
	// evidence a finding depends on.
	for _, keep := range []string{"graniteware", "<meta charset=\"utf-8\">", "metadata", "Amazon S3 bucket"} {
		if got := r.Redact(keep); got != keep {
			t.Fatalf("Redact(%q) = %q, want it unchanged", keep, got)
		}
	}
}

func TestFromEnvDefaultsBoundOneRun(t *testing.T) {
	for _, key := range []string{
		"KESTREL_DEMO_ENABLED", "KESTREL_DEMO_CHANNEL", "KESTREL_DEMO_AI_MODEL",
		"KESTREL_DEMO_AI_BASE_URL", "KESTREL_DEMO_PER_IP_PER_HOUR",
		"KESTREL_DEMO_GLOBAL_PER_HOUR", "KESTREL_DEMO_CONCURRENT",
		"KESTREL_DEMO_MAX_MESSAGE_CHARS", "KESTREL_DEMO_MAX_ITERATIONS",
		"KESTREL_DEMO_HIDE_TOKENS",
	} {
		t.Setenv(key, "")
	}
	c := FromEnv()
	if c.MaxIterations != 60 {
		t.Fatalf("default MaxIterations = %d, want 60: an unset demo must still bound a run", c.MaxIterations)
	}
	if c.MaxConcurrent != 2 || c.PerIPPerHour != 6 {
		t.Fatalf("unexpected defaults: %+v", c)
	}

	t.Setenv("KESTREL_DEMO_MAX_ITERATIONS", "0")
	if got := FromEnv().MaxIterations; got != 1 {
		t.Fatalf("MaxIterations = %d for input 0, want 1", got)
	}
}

// Hitting the round cap is a budget outcome, not a fault the visitor can debug:
// the engine's own message names internal nodes. Both response shapes must be
// replaced with the same sentence.
func TestScrubberReplacesRoundCapError(t *testing.T) {
	gin.SetMode(gin.TestMode)
	g := testGuard()

	router := gin.New()
	router.Use(g.ScrubResponses())
	router.POST("/api/plain", func(c *gin.Context) {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "execution failed: [NodeRunError] run node[ChatModel] pre processor fail: exceeds max iterations\n---\nnode path: [node_1, ChatModel]"})
	})
	router.POST("/api/stream", func(c *gin.Context) {
		c.Header("Content-Type", "text/event-stream")
		c.Writer.WriteHeader(http.StatusOK)
		_, _ = c.Writer.Write([]byte("data: {\"type\":\"iteration_limit_reached\",\"message\":\"exceeds max iterations\\nnode path: [node_1, ChatModel]\",\"data\":{\"source\":\"eino\"}}\n\n"))
		_, _ = c.Writer.Write([]byte("data: {\"type\":\"error\",\"message\":\"exceeds max iterations\",\"data\":{\"error\":\"exceeds max iterations\"}}\n\n"))
		_, _ = c.Writer.Write([]byte("data: {\"type\":\"done\"}\n\n"))
	})

	for path, check := range map[string]func(string) error{
		"/api/plain": func(body string) error {
			if strings.Contains(body, "NodeRunError") || strings.Contains(body, "node path") {
				return errContains("engine detail leaked: " + body)
			}
			if !strings.Contains(body, "round limit") {
				return errContains("missing replacement: " + body)
			}
			return nil
		},
		"/api/stream": func(body string) error {
			if strings.Contains(body, "exceeds max iterations") || strings.Contains(body, "node path") || strings.Contains(body, "ChatModel") {
				return errContains("engine detail leaked: " + body)
			}
			if !strings.Contains(body, "round limit") {
				return errContains("missing replacement: " + body)
			}
			if !strings.Contains(body, `"iteration_limit_reached"`) {
				return errContains("progress frame type was dropped: " + body)
			}
			if !strings.Contains(body, `"done"`) {
				return errContains("done frame was dropped: " + body)
			}
			return nil
		},
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, path, nil)
		router.ServeHTTP(rec, req)
		if err := check(rec.Body.String()); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
	}
}

type errContains string

func (e errContains) Error() string { return string(e) }
