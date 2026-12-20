package mitm

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"kestrel/internal/traffic"

	"github.com/google/uuid"
	"go.uber.org/zap"
	"golang.org/x/net/http2"
)

// Options are runtime dependencies for a Server. They are separate from Config
// so tests can inject a resolver and upstream trust root without exposing test
// switches in configuration.
type Options struct {
	// Store receives captured exchanges. Nil creates a bounded in-memory store
	// (useful for tests); the application always passes its durable traffic store.
	Store traffic.Store
	// Logger receives operational warnings at debug/info level. Nil is safe.
	Logger *zap.Logger
	// Resolver overrides DNS resolution (tests).
	Resolver *net.Resolver
	// RootCAs overrides the trust pool used to verify upstream TLS servers.
	RootCAs *x509.CertPool
	// Demo must be true in hosted demo mode. New refuses to construct a server
	// when it is true: arbitrary proxy execution is never a demo capability.
	Demo bool
	// Now overrides the clock for CA loading/rotation tests.
	Now func() time.Time
}

// Status is the operator-visible snapshot of the proxy. It never contains CA
// private key material.
type Status struct {
	Running bool `json:"running"`
	// ListenAddr is the configured address and Addr is the bound address.
	ListenAddr     string   `json:"listen_addr"`
	Addr           string   `json:"addr,omitempty"`
	CA             CAStatus `json:"ca"`
	AllowedHosts   []string `json:"allowed_hosts,omitempty"`
	ScopeFile      string   `json:"scope_file,omitempty"`
	AllowPrivate   bool     `json:"allow_private"`
	MaxBodyBytes   int      `json:"max_body_bytes"`
	MaxConnections int      `json:"max_connections"`

	ActiveConnections int64 `json:"active_connections"`
	ActiveWebSockets  int64 `json:"active_websockets"`
	Requests          int64 `json:"requests"`
	Tunnels           int64 `json:"tunnels"`
	WebSockets        int64 `json:"websockets"`
	Denied            int64 `json:"denied"`
	Errors            int64 `json:"errors"`
	Recorded          int64 `json:"recorded"`
	Dropped           int64 `json:"dropped"`
}

// Server is a local, loopback-only HTTP interception proxy.
type Server struct {
	cfg       Config
	ca        *CA
	guard     *Guard
	store     traffic.Store
	logger    *zap.Logger
	rootCAs   *x509.CertPool
	transport *http.Transport

	mu       sync.Mutex
	listener net.Listener
	started  bool
	closed   bool
	conns    map[net.Conn]struct{}
	ctx      context.Context
	cancel   context.CancelFunc
	sem      chan struct{}
	wg       sync.WaitGroup

	activeConns    atomic.Int64
	activeWebSocks atomic.Int64
	requests       atomic.Int64
	tunnels        atomic.Int64
	websockets     atomic.Int64
	denied         atomic.Int64
	errors         atomic.Int64
	recorded       atomic.Int64
	dropped        atomic.Int64
}

// New validates cfg, builds the guard and loads/generates the local CA. It does
// not open a listener until Start is called. In demo mode it returns
// ErrDemoDisabled.
func New(cfg Config, opts Options) (*Server, error) {
	if opts.Demo {
		return nil, ErrDemoDisabled
	}
	cfg = cfg.Normalize()
	if err := ValidateConfig(cfg); err != nil {
		return nil, err
	}
	guard, err := NewGuard(cfg, opts.Resolver)
	if err != nil {
		return nil, err
	}
	ca, err := loadOrCreateCA(cfg.CADir, cfg.CAValidFor, cfg.CARotateBefore, opts.Now)
	if err != nil {
		return nil, err
	}
	store := opts.Store
	if store == nil {
		store = traffic.NewMemoryStore(1000)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{
		cfg:     cfg,
		ca:      ca,
		guard:   guard,
		store:   store,
		logger:  opts.Logger,
		rootCAs: opts.RootCAs,
		conns:   make(map[net.Conn]struct{}),
		ctx:     ctx,
		cancel:  cancel,
		sem:     make(chan struct{}, cfg.MaxConnections),
	}
	s.transport = &http.Transport{
		Proxy:                 nil, // never honor environment proxy variables
		DialContext:           s.dialContext,
		ForceAttemptHTTP2:     true,
		DisableCompression:    true,
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   cfg.ConnectTimeout,
		ResponseHeaderTimeout: cfg.ConnectTimeout,
		ExpectContinueTimeout: 1 * time.Second,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    opts.RootCAs,
		},
	}
	return s, nil
}

// Start binds the loopback listener and begins accepting clients.
func (s *Server) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return fmt.Errorf("mitm proxy is closed")
	}
	if s.started {
		return nil
	}
	ln, err := net.Listen("tcp", s.cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen mitm proxy on %s: %w", s.cfg.ListenAddr, err)
	}
	if err := ensureLoopbackAddr(ln.Addr()); err != nil {
		_ = ln.Close()
		return err
	}
	s.listener = ln
	s.started = true
	s.wg.Add(1)
	go s.acceptLoop(ln)
	return nil
}

// ensureLoopbackAddr verifies the actually-bound address is loopback, not just
// the configured hostname. This catches a hosts entry that resolves "localhost"
// to a routable interface.
func ensureLoopbackAddr(addr net.Addr) error {
	if addr == nil {
		return fmt.Errorf("mitm listener has no address")
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return fmt.Errorf("mitm listener address %q: %w", addr.String(), err)
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("mitm listener bound to non-loopback address %s", addr.String())
	}
	return nil
}

// Addr returns the actual bound address, or "" before Start.
func (s *Server) Addr() string {
	if s == nil {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listener == nil {
		return ""
	}
	return s.listener.Addr().String()
}

// Close stops the listener, closes active client connections and waits briefly
// for handlers to exit. It is idempotent and safe before Start.
func (s *Server) Close() {
	if s == nil {
		return
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	s.cancel()
	if s.listener != nil {
		_ = s.listener.Close()
		s.listener = nil
	}
	conns := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
	s.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
	if s.transport != nil {
		s.transport.CloseIdleConnections()
	}
	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
	}
}

// CA returns the local certificate authority (its public certificate and
// in-memory leaf issuance only; the private key is never returned by a getter
// intended for API callers).
func (s *Server) CA() *CA {
	if s == nil {
		return nil
	}
	return s.ca
}

// CertPEM returns the public CA certificate PEM.
func (s *Server) CertPEM() []byte {
	if s == nil || s.ca == nil {
		return nil
	}
	return s.ca.CertPEM()
}

// Status returns a safe snapshot for status endpoints and doctor/tests.
func (s *Server) Status() Status {
	if s == nil {
		return Status{}
	}
	s.mu.Lock()
	running := s.started && !s.closed
	addr := ""
	if s.listener != nil {
		addr = s.listener.Addr().String()
	}
	s.mu.Unlock()
	var caStatus CAStatus
	if s.ca != nil {
		caStatus = s.ca.Status()
	}
	return Status{
		Running:           running,
		ListenAddr:        s.cfg.ListenAddr,
		Addr:              addr,
		CA:                caStatus,
		AllowedHosts:      append([]string(nil), s.cfg.AllowedHosts...),
		ScopeFile:         s.cfg.ScopeFile,
		AllowPrivate:      s.cfg.AllowPrivate,
		MaxBodyBytes:      s.cfg.MaxBodyBytes,
		MaxConnections:    s.cfg.MaxConnections,
		ActiveConnections: s.activeConns.Load(),
		ActiveWebSockets:  s.activeWebSocks.Load(),
		Requests:          s.requests.Load(),
		Tunnels:           s.tunnels.Load(),
		WebSockets:        s.websockets.Load(),
		Denied:            s.denied.Load(),
		Errors:            s.errors.Load(),
		Recorded:          s.recorded.Load(),
		Dropped:           s.dropped.Load(),
	}
}

// trackConn records an outbound or upgraded connection so Close can unblock
// and close it. It returns false if the server is already closing/closed.
func (s *Server) trackConn(c net.Conn) (func(), bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		_ = c.Close()
		return nil, false
	}
	s.conns[c] = struct{}{}
	untrack := func() {
		s.mu.Lock()
		delete(s.conns, c)
		s.mu.Unlock()
	}
	return untrack, true
}

type managedConn struct {
	net.Conn
	once    sync.Once
	untrack func()
}

func (c *managedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() {
		if c.untrack != nil {
			c.untrack()
		}
	})
	return err
}

func (c *managedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Close()
}

func (s *Server) acceptLoop(ln net.Listener) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed || errors.Is(err, net.ErrClosed) {
				return
			}
			if ne, ok := err.(net.Error); ok && ne.Temporary() {
				time.Sleep(10 * time.Millisecond)
				continue
			}
			return
		}
		select {
		case s.sem <- struct{}{}:
		default:
			s.denied.Add(1)
			_ = conn.Close()
			continue
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			<-s.sem
			_ = conn.Close()
			return
		}
		s.conns[conn] = struct{}{}
		s.mu.Unlock()
		s.activeConns.Add(1)
		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			defer func() {
				<-s.sem
				s.activeConns.Add(-1)
				s.mu.Lock()
				delete(s.conns, c)
				s.mu.Unlock()
				_ = c.Close()
			}()
			s.handleConn(c)
		}(conn)
	}
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

func (s *Server) handleConn(raw net.Conn) {
	_ = raw.SetReadDeadline(time.Now().Add(s.cfg.ConnectTimeout))
	br := bufio.NewReaderSize(raw, 32*1024)
	bc := &bufferedConn{Conn: raw, r: br}
	peek, err := br.Peek(8)
	if err != nil && len(peek) == 0 {
		s.errors.Add(1)
		return
	}
	if len(peek) >= 8 && strings.EqualFold(string(peek[:8]), "CONNECT ") {
		s.handleConnect(bc, br)
		return
	}
	_ = raw.SetReadDeadline(time.Time{})
	s.serveHTTP1(bc, &proxyHandler{srv: s})
}

func (s *Server) handleConnect(conn *bufferedConn, br *bufio.Reader) {
	_ = conn.SetReadDeadline(time.Now().Add(s.cfg.ConnectTimeout))
	req, err := http.ReadRequest(br)
	if err != nil {
		s.errors.Add(1)
		writeRawStatus(conn, http.StatusBadRequest, "malformed proxy request")
		return
	}
	if !strings.EqualFold(req.Method, http.MethodConnect) {
		s.denied.Add(1)
		writeRawStatus(conn, http.StatusBadRequest, "only CONNECT is accepted on the tunnel listener")
		return
	}
	if req.Body != nil {
		_ = req.Body.Close()
	}
	if req.ContentLength != 0 || len(req.TransferEncoding) > 0 {
		s.denied.Add(1)
		writeRawStatus(conn, http.StatusBadRequest, "CONNECT request must not have a body")
		return
	}
	authority := req.RequestURI
	if authority == "" {
		s.denied.Add(1)
		writeRawStatus(conn, http.StatusBadRequest, "missing CONNECT target")
		return
	}
	if strings.HasPrefix(authority, "/") || strings.Contains(authority, "://") || strings.ContainsAny(authority, "/\\@?#") {
		s.denied.Add(1)
		writeRawStatus(conn, http.StatusBadRequest, "invalid CONNECT target")
		return
	}
	target, err := parseTarget(authority, "", "https", true)
	if err != nil {
		s.denied.Add(1)
		writeRawStatus(conn, http.StatusBadRequest, "invalid CONNECT target")
		return
	}
	if _, _, err := s.guard.ResolveAllowed(s.ctx, target.host); err != nil {
		s.denied.Add(1)
		writeRawStatus(conn, http.StatusForbidden, "destination is not permitted by mitm scope guard")
		if s.logger != nil {
			s.logger.Debug("mitm denied CONNECT", zap.String("host", target.host), zap.String("reason", err.Error()))
		}
		return
	}
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		s.errors.Add(1)
		return
	}
	// Some clients tunnel plain ws:// or http:// through CONNECT. Peek one byte
	// to distinguish a TLS handshake (record type 0x16) from plaintext HTTP; the
	// tunnel target is already validated and fixed either way.
	_ = conn.SetReadDeadline(time.Now().Add(s.cfg.ConnectTimeout))
	first, err := br.Peek(1)
	if err != nil {
		s.errors.Add(1)
		return
	}
	s.tunnels.Add(1)
	if first[0] != 0x16 {
		_ = conn.SetDeadline(time.Time{})
		plainTarget := *target
		plainTarget.scheme = "http"
		s.serveHTTP1(conn, &proxyHandler{srv: s, fixed: &plainTarget})
		return
	}
	tlsConn := tls.Server(conn, &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"h2", "http/1.1"},
		GetCertificate: func(hi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if hi != nil && hi.ServerName != "" {
				sni, err := CanonicalHost(hi.ServerName)
				if err != nil || sni != target.host {
					return nil, fmt.Errorf("SNI %q does not match CONNECT target %q", hi.ServerName, target.host)
				}
			}
			return s.ca.CertificateForHost(target.host)
		},
	})
	_ = tlsConn.SetDeadline(time.Now().Add(s.cfg.ConnectTimeout))
	if err := tlsConn.Handshake(); err != nil {
		s.errors.Add(1)
		if s.logger != nil {
			s.logger.Debug("mitm TLS handshake failed", zap.String("host", target.host), zap.Error(err))
		}
		return
	}
	_ = tlsConn.SetDeadline(time.Time{})
	handler := &proxyHandler{srv: s, fixed: target}
	if tlsConn.ConnectionState().NegotiatedProtocol == "h2" {
		s.serveHTTP2(tlsConn, handler)
		return
	}
	s.serveHTTP1(tlsConn, handler)
}

func parseTarget(authority, defaultPort, scheme string, requirePort bool) (*target, error) {
	authority = strings.TrimSpace(authority)
	if authority == "" {
		return nil, fmt.Errorf("empty target authority")
	}
	if strings.TrimSpace(authority) != authority {
		return nil, fmt.Errorf("target authority has surrounding whitespace")
	}
	host, port, err := net.SplitHostPort(authority)
	if err != nil {
		if defaultPort == "" || requirePort {
			return nil, fmt.Errorf("target authority %q must be host:port", authority)
		}
		host = authority
		port = defaultPort
	}
	if err := validatePort(port, false); err != nil {
		return nil, err
	}
	canonical, err := CanonicalHost(host)
	if err != nil {
		return nil, err
	}
	return &target{host: canonical, port: port, scheme: scheme}, nil
}

type target struct {
	host   string
	port   string
	scheme string
}

func (t *target) authority() string {
	return net.JoinHostPort(t.host, t.port)
}

func (t *target) defaultPort() string {
	if t.scheme == "https" {
		return "443"
	}
	return "80"
}

func (t *target) displayAuthority() string {
	if t.port == t.defaultPort() {
		if strings.Contains(t.host, ":") {
			return "[" + t.host + "]"
		}
		return t.host
	}
	return t.authority()
}

func (t *target) hostHeader() string {
	if t.port == t.defaultPort() {
		if strings.Contains(t.host, ":") {
			return "[" + t.host + "]"
		}
		return t.host
	}
	return t.authority()
}

func (t *target) requestURL(r *http.Request) string {
	path := "/"
	if r != nil && r.URL != nil {
		if p := r.URL.EscapedPath(); p != "" {
			path = p
		} else if r.URL.Path != "" {
			path = r.URL.Path
		}
		if r.URL.RawQuery != "" {
			path += "?" + r.URL.RawQuery
		}
	}
	return traffic.RedactURL(t.scheme + "://" + t.displayAuthority() + path)
}

func (s *Server) serveHTTP1(conn net.Conn, handler http.Handler) {
	tracked := newTrackedConn(conn)
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: s.cfg.ConnectTimeout,
		IdleTimeout:       s.cfg.IdleTimeout,
		MaxHeaderBytes:    1 << 20,
	}
	ln := &oneConnListener{conn: tracked, done: tracked.closed}
	_ = srv.Serve(ln)
}

func (s *Server) serveHTTP2(conn net.Conn, handler http.Handler) {
	h2 := &http2.Server{
		IdleTimeout:          s.cfg.IdleTimeout,
		MaxConcurrentStreams: 128,
	}
	h2.ServeConn(conn, &http2.ServeConnOpts{
		Handler: handler,
		Context: s.ctx,
	})
}

type trackedConn struct {
	net.Conn
	once   sync.Once
	closed chan struct{}
}

func newTrackedConn(c net.Conn) *trackedConn {
	return &trackedConn{Conn: c, closed: make(chan struct{})}
}

func (c *trackedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { close(c.closed) })
	return err
}

func (c *trackedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Close()
}

type oneConnListener struct {
	conn     net.Conn
	accepted bool
	done     <-chan struct{}
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	if !l.accepted {
		l.accepted = true
		return l.conn, nil
	}
	<-l.done
	return nil, net.ErrClosed
}

func (l *oneConnListener) Close() error { return nil }

func (l *oneConnListener) Addr() net.Addr { return l.conn.LocalAddr() }

func (s *Server) dialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if err := validatePort(port, false); err != nil {
		return nil, err
	}
	_, ips, err := s.guard.ResolveAllowed(ctx, host)
	if err != nil {
		return nil, err
	}
	dialer := &net.Dialer{Timeout: s.cfg.ConnectTimeout, KeepAlive: 30 * time.Second}
	var lastErr error
	for _, ip := range ips {
		raw, dialErr := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), port))
		if dialErr != nil {
			lastErr = dialErr
			continue
		}
		untrack, ok := s.trackConn(raw)
		if !ok {
			return nil, fmt.Errorf("mitm proxy is closed")
		}
		return &managedConn{Conn: raw, untrack: untrack}, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no permitted address for %s", host)
	}
	return nil, lastErr
}

func (s *Server) dialRaw(ctx context.Context, t *target) (net.Conn, error) {
	host, ips, err := s.guard.ResolveAllowed(ctx, t.host)
	if err != nil {
		return nil, err
	}
	dialer := &net.Dialer{Timeout: s.cfg.ConnectTimeout, KeepAlive: 30 * time.Second}
	var lastErr error
	for _, ip := range ips {
		raw, dialErr := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), t.port))
		if dialErr != nil {
			lastErr = dialErr
			continue
		}
		untrack, ok := s.trackConn(raw)
		if !ok {
			return nil, fmt.Errorf("mitm proxy is closed")
		}
		managed := &managedConn{Conn: raw, untrack: untrack}
		if t.scheme != "https" {
			return managed, nil
		}
		tlsConn := tls.Client(managed, &tls.Config{
			ServerName: host,
			MinVersion: tls.VersionTLS12,
			RootCAs:    s.rootCAs,
			NextProtos: []string{"http/1.1"},
		})
		if hsErr := tlsConn.HandshakeContext(ctx); hsErr != nil {
			_ = managed.Close()
			lastErr = hsErr
			continue
		}
		return tlsConn, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no permitted address for %s", host)
	}
	return nil, lastErr
}

type proxyHandler struct {
	srv   *Server
	fixed *target
}

func (h *proxyHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	var t *target
	if h.fixed != nil {
		t = h.fixed
		if err := validateTunnelRequest(t, r); err != nil {
			h.srv.denied.Add(1)
			http.Error(w, err.Error(), http.StatusMisdirectedRequest)
			return
		}
	} else {
		resolved, status, err := h.srv.resolvePlainTarget(r)
		if err != nil {
			h.srv.denied.Add(1)
			http.Error(w, err.Error(), status)
			return
		}
		t = resolved
	}
	h.srv.requests.Add(1)
	if isWebSocketUpgrade(r) {
		h.handleWebSocket(w, r, t, start)
		return
	}
	h.handleHTTP(w, r, t, start)
}

func (s *Server) resolvePlainTarget(r *http.Request) (*target, int, error) {
	if r == nil || r.URL == nil || !r.URL.IsAbs() {
		return nil, http.StatusBadRequest, fmt.Errorf("plain proxy requests require an absolute http URL")
	}
	if !strings.EqualFold(r.URL.Scheme, "http") {
		return nil, http.StatusBadRequest, fmt.Errorf("plain proxy requests only support http URLs; use CONNECT for https")
	}
	if r.URL.User != nil {
		return nil, http.StatusBadRequest, fmt.Errorf("target URL must not contain userinfo")
	}
	host, err := CanonicalHost(r.URL.Hostname())
	if err != nil {
		return nil, http.StatusBadRequest, fmt.Errorf("invalid target host")
	}
	port := r.URL.Port()
	if port == "" {
		port = "80"
	}
	if err := validatePort(port, false); err != nil {
		return nil, http.StatusBadRequest, err
	}
	if r.Host != "" && !hostHeaderMatches(r.Host, host, port, "http") {
		return nil, http.StatusMisdirectedRequest, fmt.Errorf("request Host does not match target URL")
	}
	t := &target{host: host, port: port, scheme: "http"}
	if _, _, err := s.guard.ResolveAllowed(r.Context(), host); err != nil {
		return nil, http.StatusForbidden, fmt.Errorf("destination is not permitted by mitm scope guard")
	}
	return t, http.StatusOK, nil
}

func validateTunnelRequest(t *target, r *http.Request) error {
	if r == nil {
		return fmt.Errorf("missing request")
	}
	if r.Host != "" && !hostHeaderMatches(r.Host, t.host, t.port, t.scheme) {
		return fmt.Errorf("request Host does not match CONNECT target")
	}
	if r.URL != nil && r.URL.IsAbs() && r.URL.Host != "" {
		if host, err := CanonicalHost(r.URL.Hostname()); err != nil || host != t.host {
			return fmt.Errorf("request URL host does not match CONNECT target")
		}
	}
	return nil
}

func hostHeaderMatches(hostHeader, targetHost, targetPort, scheme string) bool {
	h := strings.TrimSpace(hostHeader)
	if h == "" || strings.TrimSpace(h) != h {
		return false
	}
	if strings.ContainsAny(h, "/\\@?#") {
		return false
	}
	var host, port string
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		host = strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")
	} else if splitHost, splitPort, err := net.SplitHostPort(h); err == nil {
		host, port = splitHost, splitPort
	} else {
		host = h
	}
	canonical, err := CanonicalHost(host)
	if err != nil || canonical != targetHost {
		return false
	}
	if port == "" {
		defaultPort := "80"
		if scheme == "https" {
			defaultPort = "443"
		}
		return targetPort == defaultPort
	}
	if err := validatePort(port, false); err != nil {
		return false
	}
	return port == targetPort
}

func isWebSocketUpgrade(r *http.Request) bool {
	if r == nil || r.Header == nil {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket") {
		return false
	}
	return headerHasToken(r.Header.Values("Connection"), "upgrade")
}

func headerHasToken(values []string, token string) bool {
	for _, value := range values {
		for _, part := range strings.Split(value, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}

type captureReadCloser struct {
	rc    io.ReadCloser
	limit int
	mu    sync.Mutex
	buf   bytes.Buffer
	total int64
}

func newCaptureReadCloser(rc io.ReadCloser, limit int) *captureReadCloser {
	return &captureReadCloser{rc: rc, limit: limit}
}

func (c *captureReadCloser) Read(p []byte) (int, error) {
	n, err := c.rc.Read(p)
	if n > 0 {
		c.mu.Lock()
		c.total += int64(n)
		if c.buf.Len() < c.limit {
			take := n
			if remain := c.limit - c.buf.Len(); take > remain {
				take = remain
			}
			c.buf.Write(p[:take])
		}
		c.mu.Unlock()
	}
	return n, err
}

func (c *captureReadCloser) Close() error {
	if c.rc == nil {
		return nil
	}
	return c.rc.Close()
}

func (c *captureReadCloser) Captured() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buf.String()
}

func (c *captureReadCloser) Total() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.total
}

type boundedBuffer struct {
	limit int
	buf   bytes.Buffer
}

func (b *boundedBuffer) Write(p []byte) {
	if b.buf.Len() >= b.limit {
		return
	}
	take := len(p)
	if remain := b.limit - b.buf.Len(); take > remain {
		take = remain
	}
	b.buf.Write(p[:take])
}

func (b *boundedBuffer) String() string { return b.buf.String() }

func (h *proxyHandler) handleHTTP(w http.ResponseWriter, r *http.Request, t *target, start time.Time) {
	ex := &traffic.Exchange{
		ID:             uuid.NewString(),
		CreatedAt:      start,
		Method:         r.Method,
		URL:            t.requestURL(r),
		Host:           t.host,
		Scheme:         t.scheme,
		Source:         "mitm",
		RequestHeaders: traffic.RedactHeaders(r.Header),
	}

	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	outReq.URL = &url.URL{
		Scheme:   t.scheme,
		Host:     t.authority(),
		Path:     r.URL.Path,
		RawPath:  r.URL.RawPath,
		RawQuery: r.URL.RawQuery,
	}
	if outReq.Host == "" {
		outReq.Host = t.hostHeader()
	}
	removeHopByHop(outReq.Header)

	var capture *captureReadCloser
	if r.Body != nil {
		capture = newCaptureReadCloser(r.Body, h.srv.cfg.MaxBodyBytes)
		outReq.Body = capture
	}
	resp, err := h.srv.transport.RoundTrip(outReq)
	if capture != nil {
		ex.RequestBody = capture.Captured()
		ex.RequestBodySize = capture.Total()
		ex.RequestBodySHA = traffic.BodySHA256(ex.RequestBody)
	}
	if err != nil {
		ex.Error = err.Error()
		ex.DurationMS = time.Since(start).Milliseconds()
		h.srv.record(ex)
		h.srv.errors.Add(1)
		http.Error(w, "upstream request failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	ex.Status = resp.StatusCode
	ex.ResponseHeaders = traffic.RedactHeaders(resp.Header)

	copyResponseHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	var capBody boundedBuffer
	capBody.limit = h.srv.cfg.MaxBodyBytes
	total, copyErr := copyResponseBody(w, resp.Body, &capBody)
	ex.ResponseBody = capBody.String()
	ex.ResponseBodySize = total
	ex.ResponseBodySHA = traffic.BodySHA256(ex.ResponseBody)
	if copyErr != nil {
		ex.Error = copyErr.Error()
	}
	ex.DurationMS = time.Since(start).Milliseconds()
	h.srv.record(ex)
}

func copyResponseBody(w http.ResponseWriter, body io.Reader, capBody *boundedBuffer) (int64, error) {
	buf := make([]byte, 32*1024)
	var total int64
	flusher, _ := w.(http.Flusher)
	for {
		n, err := body.Read(buf)
		if n > 0 {
			capBody.Write(buf[:n])
			total += int64(n)
			if _, writeErr := w.Write(buf[:n]); writeErr != nil {
				return total, writeErr
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
		if err != nil {
			if err == io.EOF {
				return total, nil
			}
			return total, err
		}
	}
}

var hopByHopHeaders = []string{
	"Connection",
	"Proxy-Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Te",
	"Trailer",
	"Transfer-Encoding",
	"Upgrade",
}

func removeHopByHop(h http.Header) {
	if h == nil {
		return
	}
	for _, value := range h.Values("Connection") {
		for _, part := range strings.Split(value, ",") {
			if token := strings.TrimSpace(part); token != "" {
				h.Del(token)
			}
		}
	}
	for _, key := range hopByHopHeaders {
		h.Del(key)
	}
}

func cleanHeaders(src http.Header) http.Header {
	if len(src) == 0 {
		return nil
	}
	dst := src.Clone()
	removeHopByHop(dst)
	return dst
}

func copyResponseHeaders(dst, src http.Header) {
	cleaned := cleanHeaders(src)
	for key, values := range cleaned {
		for _, value := range values {
			dst.Add(key, value)
		}
	}
}

func (h *proxyHandler) handleWebSocket(w http.ResponseWriter, r *http.Request, t *target, start time.Time) {
	ex := &traffic.Exchange{
		ID:             uuid.NewString(),
		CreatedAt:      start,
		Method:         r.Method,
		URL:            t.requestURL(r),
		Host:           t.host,
		Scheme:         t.scheme,
		RequestHeaders: traffic.RedactHeaders(r.Header),
		Source:         "mitm",
	}
	failHandshake := func(status int, msg string, err error) {
		if err != nil {
			ex.Error = err.Error()
		}
		ex.Status = status
		ex.DurationMS = time.Since(start).Milliseconds()
		h.srv.record(ex)
		h.srv.errors.Add(1)
		http.Error(w, msg, status)
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.srv.cfg.ConnectTimeout)
	defer cancel()
	up, err := h.srv.dialRaw(ctx, t)
	if err != nil {
		failHandshake(http.StatusBadGateway, "upstream websocket connect failed", err)
		return
	}
	closeUp := true
	defer func() {
		if closeUp {
			_ = up.Close()
		}
	}()

	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	outReq.URL = &url.URL{
		Scheme:   t.scheme,
		Host:     t.authority(),
		Path:     r.URL.Path,
		RawPath:  r.URL.RawPath,
		RawQuery: r.URL.RawQuery,
	}
	if outReq.Host == "" {
		outReq.Host = t.hostHeader()
	}
	outReq.Header.Del("Proxy-Connection")
	outReq.Header.Del("Proxy-Authorization")
	_ = up.SetDeadline(time.Now().Add(h.srv.cfg.ConnectTimeout))
	if err := outReq.Write(up); err != nil {
		failHandshake(http.StatusBadGateway, "upstream websocket handshake failed", err)
		return
	}
	upReader := bufio.NewReader(up)
	resp, err := http.ReadResponse(upReader, outReq)
	if err != nil {
		failHandshake(http.StatusBadGateway, "upstream websocket handshake failed", err)
		return
	}
	_ = up.SetDeadline(time.Time{})

	ex.Status = resp.StatusCode
	ex.ResponseHeaders = traffic.RedactHeaders(resp.Header)
	if resp.StatusCode != http.StatusSwitchingProtocols {
		defer resp.Body.Close()
		copyResponseHeaders(w.Header(), resp.Header)
		w.WriteHeader(resp.StatusCode)
		var capBody boundedBuffer
		capBody.limit = h.srv.cfg.MaxBodyBytes
		total, copyErr := copyResponseBody(w, resp.Body, &capBody)
		ex.ResponseBody = capBody.String()
		ex.ResponseBodySize = total
		ex.ResponseBodySHA = traffic.BodySHA256(ex.ResponseBody)
		if copyErr != nil {
			ex.Error = copyErr.Error()
		}
		ex.DurationMS = time.Since(start).Milliseconds()
		h.srv.record(ex)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		failHandshake(http.StatusNotImplemented, "websocket upgrade requires an HTTP/1.1 connection", errors.New("response writer does not support hijacking"))
		return
	}
	clientConn, clientRW, err := hj.Hijack()
	if err != nil {
		failHandshake(http.StatusInternalServerError, "websocket upgrade failed", err)
		return
	}
	defer clientConn.Close()
	var response bytes.Buffer
	status := resp.Status
	if status == "" {
		status = fmt.Sprintf("%d %s", resp.StatusCode, http.StatusText(resp.StatusCode))
	}
	fmt.Fprintf(&response, "HTTP/1.1 %s\r\n", status)
	if err := resp.Header.Write(&response); err != nil {
		ex.Error = err.Error()
		ex.DurationMS = time.Since(start).Milliseconds()
		h.srv.record(ex)
		h.srv.errors.Add(1)
		return
	}
	response.WriteString("\r\n")
	if _, err := clientConn.Write(response.Bytes()); err != nil {
		ex.Error = err.Error()
		ex.DurationMS = time.Since(start).Milliseconds()
		h.srv.record(ex)
		h.srv.errors.Add(1)
		return
	}
	closeUp = false
	h.srv.websockets.Add(1)
	h.srv.activeWebSocks.Add(1)
	defer h.srv.activeWebSocks.Add(-1)
	ex.DurationMS = time.Since(start).Milliseconds()
	h.srv.record(ex)

	bidirectionalCopy(clientConn, clientRW.Reader, up, upReader)
}

func bidirectionalCopy(client net.Conn, clientReader io.Reader, upstream net.Conn, upstreamReader io.Reader) {
	done := make(chan struct{}, 2)
	copyOne := func(dst net.Conn, src io.Reader) {
		_, _ = io.Copy(dst, src)
		closeWrite(dst)
		done <- struct{}{}
	}
	go copyOne(upstream, clientReader)
	go copyOne(client, upstreamReader)
	<-done
	<-done
	_ = client.Close()
	_ = upstream.Close()
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
		return
	}
	_ = c.Close()
}

func (s *Server) record(ex *traffic.Exchange) {
	if ex == nil {
		return
	}
	if s.store == nil {
		s.dropped.Add(1)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.store.Record(ctx, ex); err != nil {
		s.dropped.Add(1)
		if s.logger != nil {
			s.logger.Debug("mitm traffic record dropped", zap.Error(err))
		}
		return
	}
	s.recorded.Add(1)
}

func writeRawStatus(conn net.Conn, status int, body string) {
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, _ = fmt.Fprintf(conn,
		"HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s",
		status, http.StatusText(status), len(body), body)
}
