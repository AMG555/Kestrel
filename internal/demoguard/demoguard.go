// Package demoguard is the security posture of the public demo: a single,
// server-side model channel the visitor cannot see or choose, hard limits on
// what one visitor can spend, and a read-only application shell.
//
// A public demo that runs a real agent is three problems at once. It is a
// proxy (someone can point the agent at a third party and borrow our address),
// it is a wallet (an unbounded loop spends the operator's inference budget),
// and it is a disclosure surface (every endpoint that names a model, a base URL
// or a channel tells the visitor what powers the box). This package addresses
// the second and third in code; the first is enforced by the network egress
// guard, and the demo refuses to start without it.
package demoguard

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
)

// Config is the demo posture. It is read from the environment so the deployment
// can change limits without a rebuild; every field has a conservative default
// and the whole feature is off unless KESTREL_DEMO_ENABLED is set.
type Config struct {
	Enabled bool
	// Channel is the internal AI channel id forced on every run. It is never
	// sent to the client; the handler ignores whatever the client asked for.
	Channel string
	// Model and BaseURL are held only to build the redaction set, so an error
	// from the provider cannot leak them through the API.
	Model   string
	BaseURL string

	PerIPPerHour    int
	GlobalPerHour   int
	MaxConcurrent   int
	MaxMessageChars int
	// MaxIterations caps the agent loop for one run. The shipped config allows
	// thousands of rounds, which is right for an engagement and wrong for a
	// shared demo where every round is paid for out of one budget.
	MaxIterations int
	// LoopGuard is how many identical read-only answers a run may collect
	// before the next identical call is answered locally. A shared demo pays for
	// every round out of one budget, so a loop is the most expensive way to
	// learn nothing. Two or more enables the guard; anything lower disables it.
	LoopGuard int
	// ExtraTokens are deployment-specific strings to withhold, such as the
	// vendor prefix when the model id is a product name ("vendor-model" -> "vendor").
	ExtraTokens []string
}

// FromEnv reads the demo posture. Invalid numbers fall back to the default
// rather than failing the server: a typo in a limit must not take the demo
// down, and the default is the safe side of the mistake.
func FromEnv() Config {
	c := Config{
		Channel:         strings.TrimSpace(os.Getenv("KESTREL_DEMO_CHANNEL")),
		Model:           strings.TrimSpace(os.Getenv("KESTREL_DEMO_AI_MODEL")),
		BaseURL:         strings.TrimSpace(os.Getenv("KESTREL_DEMO_AI_BASE_URL")),
		PerIPPerHour:    envInt("KESTREL_DEMO_PER_IP_PER_HOUR", 6),
		GlobalPerHour:   envInt("KESTREL_DEMO_GLOBAL_PER_HOUR", 40),
		MaxConcurrent:   envInt("KESTREL_DEMO_CONCURRENT", 2),
		MaxMessageChars: envInt("KESTREL_DEMO_MAX_MESSAGE_CHARS", 2000),
		MaxIterations:   envInt("KESTREL_DEMO_MAX_ITERATIONS", 60),
		LoopGuard:       envInt("KESTREL_DEMO_LOOP_GUARD", 3),
		ExtraTokens:     splitList(os.Getenv("KESTREL_DEMO_HIDE_TOKENS")),
	}
	c.Enabled = envBool("KESTREL_DEMO_ENABLED")
	if c.Channel == "" {
		c.Channel = "demo"
	}
	if c.PerIPPerHour < 1 {
		c.PerIPPerHour = 1
	}
	if c.GlobalPerHour < 1 {
		c.GlobalPerHour = 1
	}
	if c.MaxConcurrent < 1 {
		c.MaxConcurrent = 1
	}
	if c.MaxMessageChars < 200 {
		c.MaxMessageChars = 200
	}
	if c.MaxIterations < 1 {
		c.MaxIterations = 1
	}
	return c
}

// Validate reports what the demo cannot start without. A demo with no channel
// would fall back to whatever the operator's config default is, which is
// exactly the leak this package exists to prevent, so it is an error.
func (c Config) Validate() error {
	if !c.Enabled {
		return nil
	}
	if strings.TrimSpace(c.Channel) == "" {
		return fmt.Errorf("demo mode: KESTREL_DEMO_CHANNEL is empty")
	}
	return nil
}

func splitList(raw string) []string {
	out := []string{}
	for _, part := range strings.Split(raw, ",") {
		if v := strings.TrimSpace(part); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func envInt(key string, fallback int) int {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return fallback
	}
	return v
}

func envBool(key string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(key))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// Guard enforces the posture. A nil *Guard is valid and inert, so call sites do
// not need a branch when demo mode is off.
type Guard struct {
	cfg      Config
	redactor *Redactor
	now      func() time.Time

	mu     sync.Mutex
	ipHits map[string][]time.Time
	global []time.Time

	slots chan struct{}
}

// New builds a guard and the redaction set its responses need.
func New(cfg Config) *Guard {
	g := &Guard{
		cfg:    cfg,
		now:    time.Now,
		ipHits: make(map[string][]time.Time),
		slots:  make(chan struct{}, cfg.MaxConcurrent),
	}
	if cfg.Enabled {
		g.redactor = NewRedactor(DisclosureTokens(cfg))
	}
	return g
}

// Config returns the posture the guard was built with.
func (g *Guard) Config() Config {
	if g == nil {
		return Config{}
	}
	return g.cfg
}

// Enabled reports whether demo mode is active.
func (g *Guard) Enabled() bool { return g != nil && g.cfg.Enabled }

// Channel is the channel every demo run is forced onto.
func (g *Guard) Channel() string {
	if g == nil {
		return ""
	}
	return g.cfg.Channel
}

// Redact removes model, provider and endpoint identifiers from s.
func (g *Guard) Redact(s string) string {
	if g == nil || g.redactor == nil {
		return s
	}
	return g.redactor.Redact(s)
}

// Allow decides whether a run may start for ip. It counts the attempt (not the
// success) so a failing loop cannot be used to retry past the limit, and it
// checks the global budget first so one visitor cannot starve the rest.
func (g *Guard) Allow(ip string) (allowed bool, reason string) {
	if !g.Enabled() {
		return true, ""
	}
	now := g.now()
	cutoff := now.Add(-time.Hour)

	g.mu.Lock()
	defer g.mu.Unlock()

	g.global = prune(g.global, cutoff)
	if len(g.global) >= g.cfg.GlobalPerHour {
		return false, "The demo has used its inference budget for this hour. Try again shortly, or run Kestrel locally for unlimited use."
	}

	hits := prune(g.ipHits[ip], cutoff)
	if len(hits) >= g.cfg.PerIPPerHour {
		g.ipHits[ip] = hits
		return false, fmt.Sprintf("This visitor has used the demo's %d runs for this hour. It resets on a rolling window.", g.cfg.PerIPPerHour)
	}
	g.ipHits[ip] = append(hits, now)
	g.global = append(g.global, now)
	return true, ""
}

// Acquire takes one run slot, or reports that the demo is busy.
func (g *Guard) Acquire() bool {
	if !g.Enabled() {
		return true
	}
	select {
	case g.slots <- struct{}{}:
		return true
	default:
		return false
	}
}

// Release returns a run slot.
func (g *Guard) Release() {
	if !g.Enabled() {
		return
	}
	select {
	case <-g.slots:
	default:
	}
}

func prune(times []time.Time, cutoff time.Time) []time.Time {
	kept := times[:0]
	for _, t := range times {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	return kept
}

var (
	globalMu sync.RWMutex
	global   *Guard
)

// SetGlobal installs the process-wide guard. Passing nil disables demo mode.
func SetGlobal(g *Guard) {
	globalMu.Lock()
	defer globalMu.Unlock()
	global = g
}

// Global returns the process-wide guard, or nil when demo mode is off.
func Global() *Guard {
	globalMu.RLock()
	defer globalMu.RUnlock()
	return global
}

// ReadOnly is the middleware that turns the console into a demo: reads are
// allowed unless the path exposes operator configuration or a capability that
// is dangerous by nature (shell, C2, credentials, user administration), and the
// only writes allowed are the ones the demo flow actually performs.
func (g *Guard) ReadOnly() gin.HandlerFunc {
	return func(c *gin.Context) {
		if !g.Enabled() {
			c.Next()
			return
		}
		path := c.Request.URL.Path
		if strings.HasPrefix(path, "/api/") {
			path = strings.TrimPrefix(path, "/api")
		}
		if deniedPath(path) {
			abortDemo(c, "That area is not available in the public demo.")
			return
		}
		switch c.Request.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			c.Next()
		default:
			if allowedWrites(path) {
				c.Next()
				return
			}
			abortDemo(c, "The public demo is read-only apart from starting an assessment. Run Kestrel locally for full control.")
		}
	}
}

// deniedPaths are unavailable in both directions: they expose operator
// configuration, stored secrets, or a remote-control capability.
var deniedPaths = []string{
	"/config",
	"/tool-guard",
	"/mcp",
	"/external-mcp",
	"/fofa",
	"/osint",
	"/webshell",
	"/c2",
	"/listeners",
	"/beacons",
	"/payloads",
	"/terminal",
	"/users",
	"/roles",
	"/rbac",
	"/system",
	"/robots",
	"/robot",
	"/wechat",
	"/wecom",
	"/skills",
	"/workflows",
	"/batch-tasks",
	"/tasks",
	"/sessions",
	"/browser",
	"/files",
	"/storage",
	"/chat-uploads",
	"/traffic",
	"/fix-proposals",
	"/mitm",
	"/hitl/turbo",
	"/audit",
	"/profiles",
	"/retrieval-logs",
}

// allowedWrites is the complete list of non-GET requests a visitor may make.
func allowedWrites(path string) bool {
	switch path {
	case "/auth/login", "/auth/logout", "/eino-agent", "/eino-agent/stream":
		return true
	case "/conversations":
		return true
	case "/agent-loop/cancel", "/agent-loop/steer":
		return true
	case "/hitl/decision", "/hitl/dismiss":
		return true
	}
	return false
}

func deniedPath(path string) bool {
	// Per-project interception scope-gate controls are denied regardless of
	// project id; the project read/list APIs remain available to the demo.
	if strings.HasSuffix(path, "/scope-gate") {
		return true
	}
	for _, prefix := range deniedPaths {
		if path == prefix || strings.HasPrefix(path, prefix+"/") {
			return true
		}
	}
	return false
}

func abortDemo(c *gin.Context, message string) {
	c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
		"error": message,
		"demo":  true,
	})
}

// GuardAgent wraps a model-backed handler: it enforces the per-IP and global
// budget, one of the concurrency slots, the message cap, and the forced
// channel. The channel rewrite happens on the request body so the handler
// cannot be talked into another one by a crafted payload.
func (g *Guard) GuardAgent() gin.HandlerFunc {
	return func(c *gin.Context) {
		if !g.Enabled() {
			c.Next()
			return
		}
		if ok, reason := g.Allow(c.ClientIP()); !ok {
			c.AbortWithStatusJSON(http.StatusTooManyRequests, gin.H{"error": reason, "demo": true})
			return
		}
		if !g.Acquire() {
			c.AbortWithStatusJSON(http.StatusTooManyRequests, gin.H{
				"error": "The demo is running its maximum number of assessments right now. Try again in a minute.",
				"demo":  true,
			})
			return
		}
		defer g.Release()

		if err := g.rewriteBody(c); err != nil {
			c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": err.Error(), "demo": true})
			return
		}
		c.Next()
	}
}

// rewriteBody enforces the message cap and pins the channel.
func (g *Guard) rewriteBody(c *gin.Context) error {
	if c.Request.Body == nil || c.Request.Method != http.MethodPost {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(c.Request.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("could not read the request")
	}
	_ = c.Request.Body.Close()

	payload := map[string]interface{}{}
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &payload); err != nil {
			return fmt.Errorf("invalid JSON body")
		}
	}
	if msg, ok := payload["message"].(string); ok && len([]rune(msg)) > g.cfg.MaxMessageChars {
		return fmt.Errorf("The demo accepts messages up to %d characters; this one is %d.", g.cfg.MaxMessageChars, len([]rune(msg)))
	}
	payload["aiChannelId"] = g.cfg.Channel

	next, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("could not prepare the request")
	}
	c.Request.Body = io.NopCloser(bytes.NewReader(next))
	c.Request.ContentLength = int64(len(next))
	c.Request.Header.Set("Content-Length", strconv.Itoa(len(next)))
	return nil
}

// capMessage replaces the engine's raw loop-overflow error. In the demo the
// round cap is a budget decision, not a fault, and the engine's text names
// internal nodes a visitor can neither read nor act on.
const capMessage = "The demo's round limit was reached before the agent finished. Start another run, or run Kestrel locally for an unlimited assessment."

// isRoundCap reports whether a body carries the engine's iteration overflow.
func isRoundCap(s string) bool {
	return strings.Contains(s, "exceeds max iterations")
}

// roundCapFrame replaces a streamed frame that carries the engine's overflow.
// The engine emits two shapes: a progress frame (iteration_limit_reached) whose
// message includes the node path, and the terminal error frame. Both are
// rewritten to the same sentence; any other frame is left alone so a tool
// result that merely quotes the phrase is not altered.
func roundCapFrame(frame string) string {
	switch {
	case strings.Contains(frame, `"type":"error"`):
		return "data: " + fmt.Sprintf(`{"type":"error","message":%q,"data":{"error":"round limit reached"}}`, capMessage) + "\n"
	case strings.Contains(frame, `"type":"iteration_limit_reached"`):
		return "data: " + fmt.Sprintf(`{"type":"iteration_limit_reached","message":%q,"data":{"error":"round limit reached"}}`, capMessage) + "\n"
	default:
		return frame
	}
}

// ScrubResponses rewrites model identifiers out of every API response, so an
// endpoint that was not audited for disclosure cannot leak one either. It works
// line by line for text/event-stream, where a token can straddle two writes,
// and whole-body for ordinary JSON.
func (g *Guard) ScrubResponses() gin.HandlerFunc {
	return func(c *gin.Context) {
		if !g.Enabled() || !strings.HasPrefix(c.Request.URL.Path, "/api/") {
			c.Next()
			return
		}
		sw := &scrubWriter{ResponseWriter: c.Writer, redactor: g.redactor}
		c.Writer = sw
		c.Next()
		sw.flush()
	}
}

// scrubWriter is a gin.ResponseWriter that redacts on the way out.
type scrubWriter struct {
	gin.ResponseWriter
	redactor *Redactor
	partial  []byte
}

func (w *scrubWriter) Write(p []byte) (int, error) {
	if w.redactor == nil {
		return w.ResponseWriter.Write(p)
	}
	if !w.isEventStream() {
		// A JSON response is produced in a single marshaled write, so the
		// whole body can be rewritten without buffering.
		body := w.redactor.Redact(string(p))
		if isRoundCap(body) {
			body = fmt.Sprintf(`{"error":%q,"limit":"demo_rounds"}`, capMessage)
		}
		if _, err := w.ResponseWriter.Write([]byte(body)); err != nil {
			return 0, err
		}
		return len(p), nil
	}
	w.partial = append(w.partial, p...)
	for {
		idx := bytes.IndexByte(w.partial, '\n')
		if idx < 0 {
			break
		}
		line := w.partial[:idx+1]
		w.partial = w.partial[idx+1:]
		out := w.redactor.Redact(string(line))
		if isRoundCap(out) {
			out = roundCapFrame(out)
		}
		if _, err := w.ResponseWriter.Write([]byte(out)); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

func (w *scrubWriter) flush() {
	if len(w.partial) > 0 {
		if w.redactor != nil {
			_, _ = w.ResponseWriter.Write([]byte(w.redactor.Redact(string(w.partial))))
		} else {
			_, _ = w.ResponseWriter.Write(w.partial)
		}
		w.partial = nil
	}
	w.ResponseWriter.Flush()
}

func (w *scrubWriter) isEventStream() bool {
	return strings.Contains(strings.ToLower(w.Header().Get("Content-Type")), "text/event-stream")
}

// Redactor replaces a fixed set of identifiers with one neutral phrase.
type Redactor struct {
	pattern *regexp.Regexp
	// ident catches a family name plus its version tail in one piece. Replacing
	// only the family word would leave "-sonnet-4-2025-01-24" behind, which is
	// still an identity.
	ident *regexp.Regexp
}

// placeholder is what every disclosure becomes. It says a hosted model is doing
// the work and that its identity is intentionally withheld, which is true and
// tells the visitor what they need to know.
const placeholder = "an undisclosed model"

// DisclosureTokens is the set of strings that must never reach a visitor: the
// model id, the inference endpoint's host, the internal channel id when it is
// distinctive, and well-known model family names.
func DisclosureTokens(cfg Config) []string {
	tokens := []string{}
	add := func(s string) {
		s = strings.TrimSpace(s)
		if len(s) < 3 {
			return
		}
		tokens = append(tokens, s)
	}
	add(cfg.Model)
	// A model id like "vendor-model" is also written "IBM Bob" in prose.
	if strings.Contains(cfg.Model, "-") {
		add(strings.ReplaceAll(cfg.Model, "-", " "))
	}
	for _, extra := range cfg.ExtraTokens {
		add(extra)
	}
	if cfg.BaseURL != "" {
		if u, err := url.Parse(cfg.BaseURL); err == nil {
			add(u.Host)
			add(u.Hostname())
		}
	}
	if strings.TrimSpace(cfg.Channel) != "" && !strings.EqualFold(cfg.Channel, "demo") {
		add(cfg.Channel)
	}
	return tokens
}

// modelFamilyNames are matched as whole words so a shop selling granite is not
// rewritten, while "I am Granite 3.1" is.
var modelFamilyNames = []string{
	"granite", "watsonx", "qwen", "claude", "llama", "mistral", "deepseek",
	"gemini", "gpt-4", "gpt-3.5", "gpt-4o", "o1-mini", "o3-mini",
	"command-r", "phi-3", "phi-4", "sonnet", "opus", "haiku", "gpt", "o1",
	"o3", "o4", "mixtral", "titan", "nova", "jurassic", "grok", "ernie",
	"glm", "kimi", "minimax",
}

// familyIdentPattern matches a family name and every version/date suffix glued
// to it, so "claude-sonnet-4-2025-01-24" disappears as one token instead of
// leaving its tail in the transcript.
var familyIdentPattern = regexp.MustCompile(`(?i)\b(?:sonnet|opus|haiku|gpt|o1|o3|o4|gemini|claude|llama|mistral|mixtral|qwen|deepseek|granite|command-r|phi|nova|grok|ernie|glm|kimi|minimax|titan|jurassic)(?:-[a-z0-9._-]+| [0-9][a-z0-9._-]*)?\b`)

// vendorNames are the companies behind hosted models. A model asked what it is
// will volunteer one of these even when it refuses the exact id ("made by
// Anthropic"), so the company has to be part of the withheld set. They are
// whole-word matches: "metadata" and "metaverse" survive.
// Names that are also ordinary words ("meta", "amazon", "vertex") are left out:
// redacting "<meta charset>" out of a captured HTTP response would corrupt the
// evidence a finding depends on. The vendors below are not common in web content.
var vendorNames = []string{
	"ibm", "anthropic", "openai", "microsoft", "google", "alibaba", "cohere", "nvidia",
}

// NewRedactor compiles the identifier set. Matching is case-insensitive and
// word-bounded so a substring inside an unrelated word survives.
func NewRedactor(tokens []string) *Redactor {
	all := make([]string, 0, 2*len(tokens)+len(modelFamilyNames)+len(vendorNames))
	for _, t := range tokens {
		all = append(all, t)
		// "vendor-model" is also written "IBM Bob" in prose.
		if strings.Contains(t, "-") {
			all = append(all, strings.ReplaceAll(t, "-", " "))
		}
	}
	all = append(all, modelFamilyNames...)
	all = append(all, vendorNames...)
	seen := map[string]bool{}
	quoted := make([]string, 0, len(all))
	for _, t := range all {
		t = strings.TrimSpace(t)
		key := strings.ToLower(t)
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		quoted = append(quoted, quoteToken(t))
	}
	if len(quoted) == 0 {
		return &Redactor{}
	}
	return &Redactor{
		pattern: regexp.MustCompile("(?i)" + strings.Join(quoted, "|")),
		ident:   familyIdentPattern,
	}
}

// Redact rewrites every identifier in s. A Redactor with no pattern is a no-op.
func (r *Redactor) Redact(s string) string {
	if r == nil || r.pattern == nil || s == "" {
		return s
	}
	if r.ident != nil {
		s = r.ident.ReplaceAllString(s, placeholder)
	}
	s = r.pattern.ReplaceAllString(s, placeholder)
	// "Claude Sonnet 4" becomes two adjacent placeholders; one is enough.
	for strings.Contains(s, placeholder+" "+placeholder) {
		s = strings.ReplaceAll(s, placeholder+" "+placeholder, placeholder)
	}
	return s
}

// quoteToken escapes a token and, when it starts with a word character, anchors
// it on a word boundary so "granite" does not rewrite "graniteware". A host
// such as "api.example.com" starts with a letter too, but its dots keep it from
// matching inside ordinary prose, and it should match anywhere it appears.
func quoteToken(s string) string {
	escaped := regexp.QuoteMeta(s)
	if s == "" {
		return escaped
	}
	prefix, suffix := "", ""
	if isWordChar(s[0]) {
		prefix = `\b`
	}
	if isWordChar(s[len(s)-1]) {
		suffix = `\b`
	}
	return prefix + escaped + suffix
}

func isWordChar(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}
