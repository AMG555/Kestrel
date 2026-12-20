package mitm

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"kestrel/internal/traffic"

	"github.com/gorilla/websocket"
)

func newTestProxy(t *testing.T, cfg Config, opts Options) *Server {
	t.Helper()
	if cfg.CADir == "" {
		cfg.CADir = t.TempDir()
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "127.0.0.1:0"
	}
	if len(cfg.AllowedHosts) == 0 && cfg.ScopeFile == "" {
		cfg.AllowedHosts = []string{"127.0.0.1"}
	}
	srv, err := New(cfg, opts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(srv.Close)
	return srv
}

func proxyURLFor(srv *Server) *url.URL {
	return &url.URL{Scheme: "http", Host: srv.Addr()}
}

func upstreamPool(t *testing.T, srv *httptest.Server) *x509.CertPool {
	t.Helper()
	if tr, ok := srv.Client().Transport.(*http.Transport); ok && tr.TLSClientConfig != nil && tr.TLSClientConfig.RootCAs != nil {
		return tr.TLSClientConfig.RootCAs
	}
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	return pool
}

func proxiedHTTPSClient(srv *Server, forceH2 bool) *http.Client {
	tr := &http.Transport{
		Proxy:               http.ProxyURL(proxyURLFor(srv)),
		ForceAttemptHTTP2:   forceH2,
		DisableCompression:  true,
		TLSClientConfig:     &tls.Config{RootCAs: srv.CA().CertPool(), MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: 5 * time.Second,
	}
	return &http.Client{Transport: tr, Timeout: 10 * time.Second}
}

func waitForExchanges(t *testing.T, store traffic.Store, n int) []*traffic.Exchange {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		ex, err := store.List(context.Background(), traffic.Filter{Source: "mitm"})
		if err != nil {
			t.Fatalf("list traffic: %v", err)
		}
		if len(ex) >= n {
			return ex
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %d mitm exchanges, have %d", n, len(ex))
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestServerDemoRefusedAndValidation(t *testing.T) {
	cfg := Config{CADir: t.TempDir(), AllowedHosts: []string{"example.com"}, ListenAddr: "127.0.0.1:0"}
	if _, err := New(cfg, Options{Demo: true}); !errors.Is(err, ErrDemoDisabled) {
		t.Fatalf("New in demo mode = %v, want ErrDemoDisabled", err)
	}
	if _, err := New(Config{CADir: t.TempDir()}, Options{}); err == nil {
		t.Fatal("New without guard accepted")
	}
	if _, err := New(Config{CADir: t.TempDir(), AllowedHosts: []string{"example.com"}, ListenAddr: "0.0.0.0:0"}, Options{}); err == nil {
		t.Fatal("New with non-loopback bind accepted")
	}
}

func TestHTTPSInterceptCapturesRedactedBoundedExchange(t *testing.T) {
	const (
		reqBody  = "Q-request-body-that-is-definitely-longer-than-the-cap"
		respBody = "R-response-body-that-is-definitely-longer-than-the-cap-and-still-streams"
	)
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Method != http.MethodPost || r.URL.Path != "/echo/path" {
			t.Errorf("upstream got %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer upstream-secret" {
			t.Errorf("upstream did not receive Authorization")
		}
		if string(body) != reqBody {
			t.Errorf("upstream body = %q", body)
		}
		if r.URL.Query().Get("token") != "supersecret" {
			t.Errorf("upstream query token = %q", r.URL.Query().Get("token"))
		}
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Set-Cookie", "sid=session-secret; HttpOnly")
		w.Header().Set("X-Upstream", "yes")
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, respBody)
	}))
	defer upstream.Close()

	store := traffic.NewMemoryStore(100)
	srv := newTestProxy(t, Config{
		AllowedHosts: []string{"127.0.0.1"},
		AllowPrivate: true,
		MaxBodyBytes: 32,
	}, Options{Store: store, RootCAs: upstreamPool(t, upstream)})

	client := proxiedHTTPSClient(srv, false)
	target := strings.Replace(upstream.URL, "127.0.0.1", "127.0.0.1", 1) + "/echo/path?token=supersecret&x=1"
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, target, strings.NewReader(reqBody))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer upstream-secret")
	req.Header.Set("X-Client", "ok")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("proxied HTTPS request: %v", err)
	}
	defer resp.Body.Close()
	gotBody, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusCreated || string(gotBody) != respBody {
		t.Fatalf("client response = %d %q", resp.StatusCode, gotBody)
	}
	if resp.Header.Get("Set-Cookie") == "" {
		t.Fatal("client did not receive Set-Cookie header unchanged")
	}

	exList := waitForExchanges(t, store, 1)
	ex := exList[0]
	if ex.Source != "mitm" || ex.Method != http.MethodPost || ex.Status != http.StatusCreated ||
		ex.Scheme != "https" || ex.Host != "127.0.0.1" {
		t.Fatalf("exchange metadata = %+v", ex)
	}
	if strings.Contains(ex.URL, "supersecret") || !strings.Contains(ex.URL, "token=") || !strings.Contains(ex.URL, "x=1") {
		t.Fatalf("exchange URL not redacted properly: %q", ex.URL)
	}
	if got := ex.RequestHeaders.Get("Authorization"); got != traffic.Redacted {
		t.Fatalf("stored Authorization = %q, want %q", got, traffic.Redacted)
	}
	if got := ex.RequestHeaders.Get("X-Client"); got != "ok" {
		t.Fatalf("stored X-Client = %q", got)
	}
	if got := ex.ResponseHeaders.Get("Set-Cookie"); got != traffic.Redacted {
		t.Fatalf("stored Set-Cookie = %q, want %q", got, traffic.Redacted)
	}
	if got := ex.ResponseHeaders.Get("X-Upstream"); got != "yes" {
		t.Fatalf("stored X-Upstream = %q", got)
	}
	if len(ex.RequestBody) != 32 || ex.RequestBodySize != int64(len(reqBody)) || ex.RequestBody != reqBody[:32] {
		t.Fatalf("request body capture = len %d size %d %q", len(ex.RequestBody), ex.RequestBodySize, ex.RequestBody)
	}
	if ex.RequestBodySHA != traffic.BodySHA256(ex.RequestBody) {
		t.Fatal("request body hash does not match captured bytes")
	}
	if len(ex.ResponseBody) != 32 || ex.ResponseBodySize != int64(len(respBody)) || ex.ResponseBody != respBody[:32] {
		t.Fatalf("response body capture = len %d size %d %q", len(ex.ResponseBody), ex.ResponseBodySize, ex.ResponseBody)
	}
	if ex.ResponseBodySHA != traffic.BodySHA256(ex.ResponseBody) {
		t.Fatal("response body hash does not match captured bytes")
	}
	if ex.DurationMS < 0 {
		t.Fatal("negative duration")
	}
	st := srv.Status()
	if !st.Running || st.Requests != 1 || st.Tunnels != 1 || st.Recorded != 1 || st.Errors != 0 || st.Denied != 0 {
		t.Fatalf("status after request = %+v", st)
	}
}

func TestHTTPSInterceptHTTP2Negotiation(t *testing.T) {
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, r.Proto)
	}))
	upstream.EnableHTTP2 = true
	upstream.StartTLS()
	defer upstream.Close()

	store := traffic.NewMemoryStore(100)
	srv := newTestProxy(t, Config{
		AllowedHosts: []string{"127.0.0.1"},
		AllowPrivate: true,
	}, Options{Store: store, RootCAs: upstreamPool(t, upstream)})

	client := proxiedHTTPSClient(srv, true)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, upstream.URL+"/h2", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("proxied HTTP/2 request: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "HTTP/2.0" {
		t.Fatalf("upstream saw protocol %q, want HTTP/2.0", body)
	}
	exList := waitForExchanges(t, store, 1)
	if exList[0].URL == "" || exList[0].Status != http.StatusOK || exList[0].ResponseBody != "HTTP/2.0" {
		t.Fatalf("HTTP/2 exchange = %+v", exList[0])
	}
}

func TestPlainHTTPProxyRequestAndDeniedDestination(t *testing.T) {
	var hits atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path != "/plain" || r.URL.Query().Get("api_key") != "secret" {
			t.Errorf("upstream got %s", r.URL.String())
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "plain-ok")
	}))
	defer upstream.Close()

	store := traffic.NewMemoryStore(100)
	srv := newTestProxy(t, Config{
		AllowedHosts: []string{"127.0.0.1"},
		AllowPrivate: true,
	}, Options{Store: store})
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURLFor(srv))},
		Timeout:   10 * time.Second,
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, upstream.URL+"/plain?api_key=secret", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("plain proxied request: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(body) != "plain-ok" {
		t.Fatalf("plain response = %d %q", resp.StatusCode, body)
	}
	exList := waitForExchanges(t, store, 1)
	ex := exList[0]
	if ex.Scheme != "http" || ex.Host != "127.0.0.1" || strings.Contains(ex.URL, "secret") || !strings.Contains(ex.URL, "api_key=") {
		t.Fatalf("plain exchange = %+v", ex)
	}

	// A destination absent from allowed_hosts is refused before any upstream
	// connection; the upstream hit counter proves no request was forwarded.
	denyProxy := newTestProxy(t, Config{AllowedHosts: []string{"example.test"}, AllowPrivate: true}, Options{Store: traffic.NewMemoryStore(10)})
	denyClient := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURLFor(denyProxy))},
		Timeout:   10 * time.Second,
	}
	before := hits.Load()
	reqDeny, err := http.NewRequestWithContext(context.Background(), http.MethodGet, upstream.URL+"/plain", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp2, err := denyClient.Do(reqDeny)
	if err != nil {
		t.Fatalf("denied plain request transport error: %v", err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusForbidden {
		t.Fatalf("denied plain destination status = %d, want 403", resp2.StatusCode)
	}
	if hits.Load() != before {
		t.Fatal("denied plain request reached upstream")
	}
	if denyProxy.Status().Denied == 0 {
		t.Fatal("denied request did not increment denied counter")
	}
}

func TestDeniedAndMalformedConnectNeverDials(t *testing.T) {
	var accepted atomic.Int64
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	go func() {
		for {
			c, err := upstream.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			_ = c.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(upstream.Addr().String())

	rawConnect := func(addr, request string) (int, net.Conn, *bufio.Reader) {
		t.Helper()
		conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.WriteString(conn, request); err != nil {
			t.Fatalf("write CONNECT: %v", err)
		}
		br := bufio.NewReader(conn)
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read CONNECT response: %v", err)
		}
		var code int
		if _, err := fmt.Sscanf(line, "HTTP/1.1 %d", &code); err != nil {
			t.Fatalf("bad CONNECT status line %q: %v", line, err)
		}
		// Drain headers.
		for {
			l, err := br.ReadString('\n')
			if err != nil || l == "\r\n" || l == "\n" {
				break
			}
		}
		return code, conn, br
	}

	// Allowed host but private address without allow_private is denied.
	privateGuard := newTestProxy(t, Config{AllowedHosts: []string{"127.0.0.1"}}, Options{})
	code, conn, _ := rawConnect(privateGuard.Addr(), fmt.Sprintf("CONNECT 127.0.0.1:%s HTTP/1.1\r\nHost: 127.0.0.1:%s\r\n\r\n", port, port))
	_ = conn.Close()
	if code != http.StatusForbidden {
		t.Fatalf("private CONNECT status = %d, want 403", code)
	}

	// A host absent from the allowlist is denied even with allow_private.
	denyGuard := newTestProxy(t, Config{AllowedHosts: []string{"example.test"}, AllowPrivate: true}, Options{})
	code, conn, _ = rawConnect(denyGuard.Addr(), fmt.Sprintf("CONNECT 127.0.0.1:%s HTTP/1.1\r\nHost: 127.0.0.1:%s\r\n\r\n", port, port))
	_ = conn.Close()
	if code != http.StatusForbidden {
		t.Fatalf("unlisted CONNECT status = %d, want 403", code)
	}

	// Metadata is always denied even when explicitly allowlisted and private
	// access is enabled.
	metaGuard := newTestProxy(t, Config{
		AllowedHosts: []string{"169.254.169.254", "fd00:ec2::254", "metadata.google.internal"},
		AllowPrivate: true,
	}, Options{})
	for _, authority := range []string{"169.254.169.254:80", "[fd00:ec2::254]:80", "metadata.google.internal:80"} {
		code, conn, _ = rawConnect(metaGuard.Addr(), fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", authority, authority))
		_ = conn.Close()
		if code != http.StatusForbidden {
			t.Fatalf("metadata CONNECT %s status = %d, want 403", authority, code)
		}
	}

	// Malformed CONNECT targets are bad requests.
	for _, req := range []string{
		"CONNECT / HTTP/1.1\r\nHost: x\r\n\r\n",
		"CONNECT https://example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
		"CONNECT example.com HTTP/1.1\r\nHost: example.com\r\n\r\n",
		"CONNECT user@example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
		"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nContent-Length: 4\r\n\r\ndata",
	} {
		code, conn, _ = rawConnect(denyGuard.Addr(), req)
		_ = conn.Close()
		if code != http.StatusBadRequest {
			t.Fatalf("malformed CONNECT %q status = %d, want 400", req, code)
		}
	}

	if got := accepted.Load(); got != 0 {
		t.Fatalf("denied/malformed CONNECT reached upstream %d times", got)
	}
	if denyGuard.Status().Denied == 0 || metaGuard.Status().Denied == 0 || privateGuard.Status().Denied == 0 {
		t.Fatal("denied counters not incremented")
	}
}

func TestConnectSNIMismatchAndHostConfusionRejected(t *testing.T) {
	var hits atomic.Int64
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "should-not-be-called")
	}))
	defer upstream.Close()
	u, _ := url.Parse(upstream.URL)
	_, port, _ := net.SplitHostPort(u.Host)

	store := traffic.NewMemoryStore(10)
	srv := newTestProxy(t, Config{
		AllowedHosts: []string{"127.0.0.1"},
		AllowPrivate: true,
	}, Options{Store: store})

	// SNI must match the CONNECT target.
	conn, err := net.DialTimeout("tcp", srv.Addr(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = fmt.Fprintf(conn, "CONNECT 127.0.0.1:%s HTTP/1.1\r\nHost: 127.0.0.1:%s\r\n\r\n", port, port)
	br := bufio.NewReader(conn)
	line, _ := br.ReadString('\n')
	if !strings.Contains(line, "200") {
		t.Fatalf("CONNECT status line = %q", line)
	}
	for {
		l, err := br.ReadString('\n')
		if err != nil || l == "\r\n" {
			break
		}
	}
	tlsConn := tls.Client(conn, &tls.Config{InsecureSkipVerify: true, ServerName: "wrong.example.test"})
	if err := tlsConn.Handshake(); err == nil {
		tlsConn.Close()
		t.Fatal("SNI mismatch handshake succeeded")
	}
	_ = conn.Close()
	if srv.Status().Errors == 0 {
		t.Fatal("SNI mismatch not counted as error")
	}

	// A request inside a tunnel whose Host differs from the CONNECT target is
	// rejected with 421 and never reaches upstream.
	conn2, err := net.DialTimeout("tcp", srv.Addr(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn2.Close()
	_ = conn2.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = fmt.Fprintf(conn2, "CONNECT 127.0.0.1:%s HTTP/1.1\r\nHost: 127.0.0.1:%s\r\n\r\n", port, port)
	br2 := bufio.NewReader(conn2)
	line, _ = br2.ReadString('\n')
	if !strings.Contains(line, "200") {
		t.Fatalf("CONNECT status line = %q", line)
	}
	for {
		l, err := br2.ReadString('\n')
		if err != nil || l == "\r\n" {
			break
		}
	}
	tlsConn2 := tls.Client(conn2, &tls.Config{InsecureSkipVerify: true, ServerName: "127.0.0.1"})
	if err := tlsConn2.Handshake(); err != nil {
		t.Fatalf("matching SNI handshake: %v", err)
	}
	_, _ = io.WriteString(tlsConn2, "GET / HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(tlsConn2), nil)
	if err != nil {
		t.Fatalf("read 421 response: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMisdirectedRequest {
		t.Fatalf("host confusion status = %d, want 421", resp.StatusCode)
	}
	if hits.Load() != 0 {
		t.Fatal("host-confusion request reached upstream")
	}
	if srv.Status().Denied == 0 {
		t.Fatal("host confusion did not increment denied")
	}
}

func TestWebSocketTunnelPlainAndTLS(t *testing.T) {
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		for {
			mt, msg, err := c.ReadMessage()
			if err != nil {
				return
			}
			if err := c.WriteMessage(mt, append([]byte("echo:"), msg...)); err != nil {
				return
			}
		}
	})

	upstreamPlain := httptest.NewServer(handler)
	defer upstreamPlain.Close()
	upstreamTLS := httptest.NewTLSServer(handler)
	defer upstreamTLS.Close()

	store := traffic.NewMemoryStore(100)
	srv := newTestProxy(t, Config{
		AllowedHosts: []string{"127.0.0.1"},
		AllowPrivate: true,
	}, Options{Store: store, RootCAs: upstreamPool(t, upstreamTLS)})

	for _, tc := range []struct {
		name string
		url  string
		tls  bool
	}{
		{name: "plain", url: "ws" + strings.TrimPrefix(upstreamPlain.URL, "http") + "/ws?token=wss-secret", tls: false},
		{name: "tls", url: "wss" + strings.TrimPrefix(upstreamTLS.URL, "https") + "/ws?token=wss-secret", tls: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dialer := websocket.Dialer{
				Proxy: http.ProxyURL(proxyURLFor(srv)),
			}
			if tc.tls {
				dialer.TLSClientConfig = &tls.Config{RootCAs: srv.CA().CertPool(), MinVersion: tls.VersionTLS12}
			}
			conn, resp, err := dialer.Dial(tc.url, nil)
			if err != nil {
				var status int
				if resp != nil {
					status = resp.StatusCode
					if resp.Body != nil {
						_ = resp.Body.Close()
					}
				}
				t.Fatalf("dial websocket via proxy: %v (status %d)", err, status)
			}
			if resp.Body != nil {
				_ = resp.Body.Close()
			}
			if resp.StatusCode != http.StatusSwitchingProtocols {
				t.Fatalf("upgrade status = %d", resp.StatusCode)
			}
			if err := conn.WriteMessage(websocket.TextMessage, []byte("ping")); err != nil {
				conn.Close()
				t.Fatal(err)
			}
			_, msg, err := conn.ReadMessage()
			if err != nil {
				conn.Close()
				t.Fatal(err)
			}
			if string(msg) != "echo:ping" {
				conn.Close()
				t.Fatalf("websocket echo = %q", msg)
			}
			_ = conn.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""))
			_ = conn.Close()
		})
	}

	exList := waitForExchanges(t, store, 2)
	for _, ex := range exList {
		if ex.Status != http.StatusSwitchingProtocols || ex.Source != "mitm" {
			t.Fatalf("websocket exchange = %+v", ex)
		}
		if strings.Contains(ex.URL, "wss-secret") {
			t.Fatalf("websocket URL leaked token: %q", ex.URL)
		}
		if ex.ResponseHeaders.Get("Upgrade") == "" && ex.ResponseHeaders.Get("Sec-Websocket-Accept") == "" {
			t.Fatalf("websocket handshake headers missing: %+v", ex.ResponseHeaders)
		}
		if len(ex.ResponseBody) != 0 {
			t.Fatalf("websocket frame body should not be captured: %q", ex.ResponseBody)
		}
	}
	st := srv.Status()
	if st.WebSockets != 2 || st.Tunnels != 2 {
		t.Fatalf("websocket stats = %+v", st)
	}
}

type failingStore struct{}

func (failingStore) Record(context.Context, *traffic.Exchange) error { return errors.New("store down") }
func (failingStore) Get(context.Context, string) (*traffic.Exchange, bool, error) {
	return nil, false, nil
}
func (failingStore) List(context.Context, traffic.Filter) ([]*traffic.Exchange, error) {
	return nil, nil
}
func (failingStore) Delete(context.Context, string) (bool, error) { return false, nil }
func (failingStore) Clear(context.Context) (int, error)           { return 0, nil }
func (failingStore) Count(context.Context) (int, error)           { return 0, nil }

func TestRecordFailureDoesNotFailProxiedRequestAndUpstreamErrorRecorded(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "still-works")
	}))
	defer upstream.Close()

	srv := newTestProxy(t, Config{
		AllowedHosts: []string{"127.0.0.1"},
		AllowPrivate: true,
	}, Options{Store: failingStore{}})
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURLFor(srv))},
		Timeout:   10 * time.Second,
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, upstream.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("proxied request with failing store: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "still-works" {
		t.Fatalf("response = %d %q", resp.StatusCode, body)
	}
	if srv.Status().Dropped == 0 {
		t.Fatal("failed traffic record did not increment dropped")
	}

	// Upstream connect failure returns 502 and records an error exchange.
	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := closedLn.Addr().String()
	_ = closedLn.Close()
	store := traffic.NewMemoryStore(10)
	errSrv := newTestProxy(t, Config{
		AllowedHosts: []string{"127.0.0.1"},
		AllowPrivate: true,
	}, Options{Store: store})
	errClient := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURLFor(errSrv))},
		Timeout:   10 * time.Second,
	}
	reqUnreachable, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://"+closedAddr+"/unreachable", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp2, err := errClient.Do(reqUnreachable)
	if err != nil {
		t.Fatalf("proxied unreachable request: %v", err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusBadGateway {
		t.Fatalf("unreachable upstream status = %d, want 502", resp2.StatusCode)
	}
	exList := waitForExchanges(t, store, 1)
	if exList[0].Error == "" || exList[0].Status != 0 {
		t.Fatalf("unreachable exchange = %+v", exList[0])
	}
	if errSrv.Status().Errors == 0 {
		t.Fatal("upstream failure not counted")
	}
}

func TestLifecycleBoundsAndClose(t *testing.T) {
	store := traffic.NewMemoryStore(10)
	srv := newTestProxy(t, Config{
		AllowedHosts:   []string{"127.0.0.1"},
		AllowPrivate:   true,
		MaxConnections: 1,
		ConnectTimeout: 2 * time.Second,
	}, Options{Store: store})
	st := srv.Status()
	if !st.Running || st.Addr == "" || !strings.HasPrefix(st.Addr, "127.0.0.1:") {
		t.Fatalf("status after start = %+v", st)
	}
	statusJSON, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(statusJSON), "PRIVATE KEY") || strings.Contains(string(statusJSON), "kestrel-mitm-ca.key") {
		t.Fatalf("status JSON leaks CA key: %s", statusJSON)
	}
	if !strings.Contains(string(srv.CertPEM()), "BEGIN CERTIFICATE") {
		t.Fatal("CertPEM missing certificate")
	}

	// Hold one idle client connection; the connection limit should reject the
	// next one and Close should unblock/close the held connection quickly.
	held, err := net.DialTimeout("tcp", srv.Addr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, func() bool { return srv.Status().ActiveConnections == 1 })
	second, err := net.DialTimeout("tcp", srv.Addr(), 2*time.Second)
	if err == nil {
		_ = second.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, readErr := second.Read(make([]byte, 1))
		_ = second.Close()
		if readErr == nil {
			t.Fatal("second connection beyond max_connections stayed open")
		}
	}
	waitFor(t, 2*time.Second, func() bool { return srv.Status().Denied >= 1 })

	start := time.Now()
	srv.Close()
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("Close took %s with held connection", elapsed)
	}
	if srv.Status().Running {
		t.Fatal("status still running after Close")
	}
	if err := srv.Start(); err == nil {
		t.Fatal("Start after Close succeeded")
	}
	srv.Close() // idempotent
	if _, err := net.DialTimeout("tcp", st.Addr, 200*time.Millisecond); err == nil {
		t.Fatal("listener still accepting after Close")
	}
	_ = held.Close()
}

func TestCloseUnblocksActiveWebSocketAndTrackedUpstream(t *testing.T) {
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		for {
			if _, _, err := c.ReadMessage(); err != nil {
				return
			}
		}
	}))
	defer upstream.Close()

	srv := newTestProxy(t, Config{
		AllowedHosts: []string{"127.0.0.1"},
		AllowPrivate: true,
	}, Options{Store: traffic.NewMemoryStore(10)})
	dialer := websocket.Dialer{Proxy: http.ProxyURL(proxyURLFor(srv))}
	conn, resp, err := dialer.Dial("ws"+strings.TrimPrefix(upstream.URL, "http")+"/hold", nil)
	if err != nil {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		t.Fatalf("dial websocket: %v", err)
	}
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	defer conn.Close()
	waitFor(t, 2*time.Second, func() bool { return srv.Status().WebSockets == 1 })

	start := time.Now()
	srv.Close()
	if elapsed := time.Since(start); elapsed > 4*time.Second {
		t.Fatalf("Close took %s with active websocket", elapsed)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, err := conn.ReadMessage(); err == nil {
		t.Fatal("websocket still readable after proxy Close")
	}
	waitFor(t, 2*time.Second, func() bool { return srv.Status().ActiveWebSockets == 0 })
}

func waitFor(t *testing.T, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met before timeout")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
