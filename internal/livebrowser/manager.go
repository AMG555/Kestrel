package livebrowser

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// ErrUnavailable means no browser backend is configured or installed, so a
// session cannot be started. Callers report it as "not available" rather than
// as a failure of the request.
var ErrUnavailable = errors.New("live browser is not available")

// Defaults for a session that does not configure its own.
const (
	// DefaultIdleTimeout is how long a session with no viewer or input is kept.
	DefaultIdleTimeout = 10 * time.Minute
	// DefaultMaxSessions bounds concurrent browser processes.
	DefaultMaxSessions = 4
	// DefaultWidth and DefaultHeight are the captured viewport in CSS pixels.
	DefaultWidth  = 1280
	DefaultHeight = 800
	// DefaultNavigateTimeout bounds one page navigation so a stalled request
	// cannot pin a tool call for the whole session or open timeout.
	DefaultNavigateTimeout = 20 * time.Second
)

// Options configures a Manager.
type Options struct {
	// Enabled gates the whole feature; when false nothing is launched.
	Enabled bool
	// Binary is an explicit browser executable; empty probes PATH.
	Binary string
	// RemoteURL attaches to an existing DevTools endpoint instead of launching.
	RemoteURL string
	// Headless runs the browser without a display. Operator streaming still
	// works: frames come from the DevTools screenshot API either way.
	Headless bool
	// NoSandbox disables the Chromium sandbox (needed in some containers).
	NoSandbox bool
	// Width and Height are the viewport in CSS pixels.
	Width, Height int
	// ScopeResolver binds a session started for a non-empty conversation ID to
	// that conversation's project scope. When nil, sessions are unscoped and
	// keep the legacy CheckNavigation behavior.
	ScopeResolver ScopeResolver
	// AllowPrivate permits navigation to loopback/private addresses.
	AllowPrivate bool
	// NetworkCapture enables bounded request-metadata capture from the page's
	// own network traffic (XHR/fetch, scripts, documents and WebSockets). Off
	// by default: no Network domain command is sent and nothing is retained.
	NetworkCapture bool
	// NavigateTimeout bounds one page navigation; zero uses
	// DefaultNavigateTimeout.
	NavigateTimeout time.Duration
	// IdleTimeout is how long a session with no activity is kept open.
	IdleTimeout time.Duration
	// MaxSessions bounds concurrent sessions.
	MaxSessions int
	// Now overrides the clock in tests.
	Now func() time.Time
}

func (o Options) viewport() (width, height int) {
	w, h := o.Width, o.Height
	if w <= 0 {
		w = DefaultWidth
	}
	if h <= 0 {
		h = DefaultHeight
	}
	return w, h
}

func (o Options) idle() time.Duration {
	if o.IdleTimeout > 0 {
		return o.IdleTimeout
	}
	return DefaultIdleTimeout
}

func (o Options) navigateTimeout() time.Duration {
	if o.NavigateTimeout > 0 {
		return o.NavigateTimeout
	}
	return DefaultNavigateTimeout
}

func (o Options) maxSessions() int {
	if o.MaxSessions > 0 {
		return o.MaxSessions
	}
	return DefaultMaxSessions
}

// Manager owns the process's browser sessions. It is safe for concurrent use.
type Manager struct {
	opts Options

	mu       sync.Mutex
	sessions map[string]*Session
	closed   bool

	stop chan struct{}
	once sync.Once
}

// NewManager returns a manager. When the feature is enabled it starts the idle
// reaper; a disabled manager is inert and every operation reports unavailable.
func NewManager(opts Options) *Manager {
	m := &Manager{
		opts:     opts,
		sessions: make(map[string]*Session),
		stop:     make(chan struct{}),
	}
	if opts.Enabled {
		go m.reap()
	}
	return m
}

// Enabled reports whether the feature is switched on in configuration.
func (m *Manager) Enabled() bool {
	return m != nil && m.opts.Enabled
}

// Available reports whether a session could be started: the feature is on and
// there is either a remote endpoint or a browser binary to launch.
func (m *Manager) Available() bool {
	if !m.Enabled() {
		return false
	}
	if m.opts.RemoteURL != "" {
		return true
	}
	return LocateBinary(m.opts.Binary) != ""
}

// UnavailableReason explains why Available is false, for an operator-facing
// message.
func (m *Manager) UnavailableReason() string {
	if !m.Enabled() {
		return "live browser is disabled (set browser.enabled: true)"
	}
	if m.opts.RemoteURL == "" && LocateBinary(m.opts.Binary) == "" {
		return "no browser binary found (install chromium or set browser.binary / " + BrowserBinaryEnv + ")"
	}
	return ""
}

// Create starts a browser session. conversationID, when set, ties the session to
// the run it belongs to.
func (m *Manager) Create(ctx context.Context, conversationID string) (*Session, error) {
	if m == nil || !m.opts.Enabled {
		return nil, ErrUnavailable
	}
	if !m.Available() {
		return nil, ErrUnavailable
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, errors.New("live browser manager is closed")
	}
	if len(m.sessions) >= m.opts.maxSessions() {
		m.mu.Unlock()
		return nil, fmt.Errorf("too many live browser sessions (limit %d)", m.opts.maxSessions())
	}
	m.mu.Unlock()

	// Resolve project scope before launching a browser process so a malformed,
	// empty or missing project scope fails closed without spawning anything.
	scope, err := m.resolveScope(ctx, conversationID)
	if err != nil {
		return nil, err
	}
	if scope != nil {
		conversationID = strings.TrimSpace(conversationID)
	}

	id, err := newSessionID()
	if err != nil {
		return nil, err
	}
	width, height := m.opts.viewport()
	launchCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	launched, err := launchBrowser(launchCtx, launchConfig{
		Binary:       m.opts.Binary,
		RemoteURL:    m.opts.RemoteURL,
		Headless:     m.opts.Headless,
		NoSandbox:    m.opts.NoSandbox,
		Width:        width,
		Height:       height,
		AllowPrivate: m.opts.AllowPrivate,
	})
	if err != nil {
		return nil, err
	}
	session := newSession(id, conversationID, launched.cdp, launched.guard, launched.cleanup, launched.version, width, height, Options{
		AllowPrivate:    m.opts.AllowPrivate,
		NetworkCapture:  m.opts.NetworkCapture,
		NavigateTimeout: m.opts.NavigateTimeout,
		IdleTimeout:     m.opts.idle(),
		Now:             m.opts.Now,
	}, scope)
	if err := session.startRequestInterception(launchCtx); err != nil {
		session.Close()
		return nil, err
	}
	if err := session.startNetworkCapture(launchCtx); err != nil {
		session.Close()
		return nil, err
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		session.Close()
		return nil, errors.New("live browser manager is closed")
	}
	// The limit is checked again under the lock that inserts, so a burst of
	// creates cannot overshoot it.
	if len(m.sessions) >= m.opts.maxSessions() {
		m.mu.Unlock()
		session.Close()
		return nil, fmt.Errorf("too many live browser sessions (limit %d)", m.opts.maxSessions())
	}
	m.sessions[id] = session
	m.mu.Unlock()
	return session, nil
}

// resolveScope resolves the project scope for a conversation ID. An empty
// conversation ID or a manager without a resolver is an unbound session; a
// non-empty conversation that resolves to no scope fails closed.
func (m *Manager) resolveScope(ctx context.Context, conversationID string) (*Scope, error) {
	if m == nil || m.opts.ScopeResolver == nil {
		return nil, nil
	}
	conversationID = strings.TrimSpace(conversationID)
	if conversationID == "" {
		return nil, nil
	}
	scope, err := m.opts.ScopeResolver(ctx, conversationID)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrScopeUnavailable, err)
	}
	if scope == nil {
		return nil, fmt.Errorf("%w: conversation %s has no project scope", ErrScopeUnavailable, conversationID)
	}
	return scope, nil
}

// Get returns a session by id.
func (m *Manager) Get(id string) (*Session, bool) {
	if m == nil {
		return nil, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[id]
	return s, ok
}

// List returns the status of every open session.
func (m *Manager) List() []Status {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	sessions := make([]*Session, 0, len(m.sessions))
	for _, s := range m.sessions {
		sessions = append(sessions, s)
	}
	m.mu.Unlock()

	out := make([]Status, 0, len(sessions))
	for _, s := range sessions {
		out = append(out, s.Status())
	}
	sortStatuses(out)
	return out
}

// CloseSession closes and forgets one session.
func (m *Manager) CloseSession(id string) bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	s, ok := m.sessions[id]
	if ok {
		delete(m.sessions, id)
	}
	m.mu.Unlock()
	if !ok {
		return false
	}
	s.Close()
	return true
}

// Close closes every session and stops the reaper. It is safe to call twice.
func (m *Manager) Close() {
	if m == nil {
		return
	}
	m.once.Do(func() {
		m.mu.Lock()
		m.closed = true
		sessions := m.sessions
		m.sessions = map[string]*Session{}
		m.mu.Unlock()
		close(m.stop)
		for _, s := range sessions {
			s.Close()
		}
	})
}

// reap closes sessions that have been idle past the timeout. The cadence is
// short enough to be responsive and long enough to cost nothing.
func (m *Manager) reap() {
	interval := m.opts.idle() / 4
	if interval < time.Second {
		interval = time.Second
	}
	if interval > 30*time.Second {
		interval = 30 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-m.stop:
			return
		case <-ticker.C:
			m.closeIdle()
		}
	}
}

func (m *Manager) closeIdle() {
	m.mu.Lock()
	var expired []*Session
	for id, s := range m.sessions {
		if s.Status().Closed || s.IdleFor() >= m.opts.idle() {
			expired = append(expired, s)
			delete(m.sessions, id)
		}
	}
	m.mu.Unlock()
	for _, s := range expired {
		s.Close()
	}
}

// newSessionID returns a random 128-bit hex id.
func newSessionID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate session id: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

// sortStatuses orders sessions newest first, with the id breaking ties so the
// console's list is stable when two sessions start in the same instant.
func sortStatuses(statuses []Status) {
	sort.Slice(statuses, func(i, j int) bool {
		if statuses[i].CreatedAt.Equal(statuses[j].CreatedAt) {
			return statuses[i].ID < statuses[j].ID
		}
		return statuses[i].CreatedAt.After(statuses[j].CreatedAt)
	})
}
