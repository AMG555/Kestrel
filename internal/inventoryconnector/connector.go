// Package inventoryconnector implements the opt-in, named, one-shot HTTP JSON
// inventory fetch connectors used by company asset inventory sync. Connectors
// are default-off, require double opt-in, and enforce bounded, redirect-free,
// proxy-free HTTPS-by-default requests with DNS-resolved IP SSRF and cloud
// metadata guards. The package is a leaf so config and schema code can depend
// on its validation without importing the database layer.
package inventoryconnector

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"kestrel/internal/toolguard"
)

// Live connector bounds and defaults. A connector is an operator-configured
// outbound HTTP JSON GET; it is disabled by default and only reachable while
// both companies.inventory_sync_enabled and companies.sync_connectors.enabled
// are true.
const (
	defaultConnectorTimeoutSeconds = 15
	maxConnectorTimeoutSeconds     = 60
	defaultConnectorResponseBytes  = 1024 * 1024
	minConnectorResponseBytes      = 1024
	maxConnectorResponseBytes      = 4 * 1024 * 1024
	maxConnectors                  = 64
	maxConnectorCAFileBytes        = 1024 * 1024
	maxConnectorTokenBytes         = 8192
	connectorUserAgent             = "Kestrel-InventorySync/1.0"
)

var (
	connectorIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	tokenEnvPattern    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	sharedAddressSpace = &net.IPNet{IP: net.IPv4(100, 64, 0, 0), Mask: net.CIDRMask(10, 32)}
)

// ErrConnectorsDisabled marks a connector operation attempted while the
// feature is off. Callers fail closed instead of silently doing nothing.
var ErrConnectorsDisabled = errors.New("company inventory sync connectors are not enabled")

// ErrConnectorNotFound marks an unknown connector ID in an otherwise enabled
// connector set.
var ErrConnectorNotFound = errors.New("company inventory sync connector not found")

// SyncConnectorsConfig configures the opt-in live inventory fetch connectors.
// Every connector is a named, operator-configured HTTP GET returning the same
// strict JSON payload the offline sync accepts. No connector runs on a timer
// and no URL is accepted from an API request or CLI argument.
type SyncConnectorsConfig struct {
	// Enabled allows configured connectors to be fetched. Off by default;
	// companies.inventory_sync_enabled must also be true to fetch.
	Enabled bool `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	// AllowPrivate permits loopback/private/split-horizon destinations for an
	// internal CMDB or local lab. Cloud metadata and link-local targets remain
	// forbidden either way.
	AllowPrivate bool `yaml:"allow_private,omitempty" json:"allow_private,omitempty"`
	// AllowInsecureHTTP permits plain http:// connector URLs. Off by default so
	// a token-bearing request requires TLS unless the operator explicitly opts a
	// local lab in.
	AllowInsecureHTTP bool `yaml:"allow_insecure_http,omitempty" json:"allow_insecure_http,omitempty"`
	// TimeoutSeconds bounds one fetch (default 15, hard cap 60).
	TimeoutSeconds int `yaml:"timeout_seconds,omitempty" json:"timeout_seconds,omitempty"`
	// MaxResponseBytes bounds the response body read from a connector (default
	// 1 MiB, hard cap 4 MiB). The normal payload byte cap still applies on top.
	MaxResponseBytes int `yaml:"max_response_bytes,omitempty" json:"max_response_bytes,omitempty"`
	// Connectors maps a short connector ID to its endpoint definition.
	Connectors map[string]ConnectorConfig `yaml:"connectors,omitempty" json:"connectors,omitempty"`
}

// ConnectorConfig defines one named HTTP JSON inventory source.
type ConnectorConfig struct {
	// URL is the absolute connector endpoint. It must use https:// unless
	// AllowInsecureHTTP is set and must not embed credentials.
	URL string `yaml:"url,omitempty" json:"url,omitempty"`
	// TokenEnv names an environment variable whose value is sent as a Bearer
	// token. The token itself is never stored in config, logged or returned.
	TokenEnv string `yaml:"token_env,omitempty" json:"token_env,omitempty"`
	// CAFile is an optional PEM bundle used to verify the connector's TLS
	// certificate. Relative paths resolve against the config file directory.
	CAFile string `yaml:"ca_file,omitempty" json:"ca_file,omitempty"`
}

// EffectiveTimeout returns the bounded per-fetch timeout.
func (c SyncConnectorsConfig) EffectiveTimeout() time.Duration {
	seconds := boundedInt(c.TimeoutSeconds, defaultConnectorTimeoutSeconds, 1, maxConnectorTimeoutSeconds)
	return time.Duration(seconds) * time.Second
}

// EffectiveMaxResponseBytes returns the bounded response body cap.
func (c SyncConnectorsConfig) EffectiveMaxResponseBytes() int {
	return boundedInt(c.MaxResponseBytes, defaultConnectorResponseBytes, minConnectorResponseBytes, maxConnectorResponseBytes)
}

func boundedInt(v, def, minVal, maxVal int) int {
	if v <= 0 {
		return def
	}
	if v < minVal {
		return minVal
	}
	if v > maxVal {
		return maxVal
	}
	return v
}

// ValidateConfig checks connector definitions fail-closed. It is called even
// while the feature is disabled so a malformed entry cannot sit dormant and
// activate on a single boolean flip.
func ValidateConfig(cfg SyncConnectorsConfig) error {
	if len(cfg.Connectors) > maxConnectors {
		return fmt.Errorf("at most %d inventory connectors are allowed", maxConnectors)
	}
	if cfg.Enabled && len(cfg.Connectors) == 0 {
		return errors.New("enabled sync_connectors requires at least one connector")
	}
	ids := make([]string, 0, len(cfg.Connectors))
	for id := range cfg.Connectors {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		connector := cfg.Connectors[id]
		if !connectorIDPattern.MatchString(id) {
			return fmt.Errorf("connector ID %q must match [a-z0-9][a-z0-9_-]{0,63}", id)
		}
		if _, err := validateConnectorURL(connector.URL, cfg.AllowInsecureHTTP); err != nil {
			return fmt.Errorf("connector %q: %w", id, err)
		}
		if connector.TokenEnv != "" && !tokenEnvPattern.MatchString(connector.TokenEnv) {
			return fmt.Errorf("connector %q: token_env %q must be an environment variable name", id, connector.TokenEnv)
		}
		if hasControlRunes(connector.CAFile) {
			return fmt.Errorf("connector %q: ca_file contains control characters", id)
		}
	}
	return nil
}

func validateConnectorURL(raw string, allowInsecureHTTP bool) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("url is required")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, errors.New("url is not a valid absolute URL")
	}
	if u.Opaque != "" {
		return nil, errors.New("url must be absolute with a host")
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https":
	case "http":
		if !allowInsecureHTTP {
			return nil, errors.New("url must use https (set sync_connectors.allow_insecure_http only for a local lab)")
		}
	default:
		return nil, fmt.Errorf("url scheme %q is not http or https", u.Scheme)
	}
	if u.User != nil {
		return nil, errors.New("url must not embed credentials; use token_env instead")
	}
	if u.Fragment != "" {
		return nil, errors.New("url must not contain a fragment")
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" {
		return nil, errors.New("url has no host")
	}
	if toolguard.IsCloudMetadataEndpoint(host) {
		return nil, errors.New("url points at a cloud metadata endpoint")
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return nil, errors.New("url has an invalid port")
		}
	}
	return u, nil
}

// ConnectorSet is the validated, immutable set of configured connectors.
type ConnectorSet struct {
	cfg        SyncConnectorsConfig
	connectors map[string]*Connector
}

// NewConnectorSet builds the configured connector set. It returns (nil, nil)
// while the feature is disabled so the caller fails closed without reading
// tokens, CA files or making any network request.
func NewConnectorSet(cfg SyncConnectorsConfig) (*ConnectorSet, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	if err := ValidateConfig(cfg); err != nil {
		return nil, err
	}
	set := &ConnectorSet{cfg: cfg, connectors: make(map[string]*Connector, len(cfg.Connectors))}
	ids := make([]string, 0, len(cfg.Connectors))
	for id := range cfg.Connectors {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		connectorCfg := cfg.Connectors[id]
		connector, err := newConnector(id, connectorCfg, cfg)
		if err != nil {
			return nil, fmt.Errorf("connector %q: %w", id, err)
		}
		set.connectors[id] = connector
	}
	return set, nil
}

// Enabled reports whether the set can fetch connectors.
func (s *ConnectorSet) Enabled() bool {
	return s != nil && s.cfg.Enabled
}

// IDs lists configured connector IDs in deterministic sorted order.
func (s *ConnectorSet) IDs() []string {
	if s == nil {
		return nil
	}
	ids := make([]string, 0, len(s.connectors))
	for id := range s.connectors {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// Connector returns one configured connector by ID.
func (s *ConnectorSet) Connector(id string) (*Connector, error) {
	if !s.Enabled() {
		return nil, ErrConnectorsDisabled
	}
	id = strings.TrimSpace(id)
	connector, ok := s.connectors[id]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrConnectorNotFound, id)
	}
	return connector, nil
}

// Connector performs a bounded GET against one configured HTTP JSON endpoint.
type Connector struct {
	id               string
	cfg              ConnectorConfig
	timeout          time.Duration
	maxResponseBytes int
	client           *http.Client
}

func newConnector(id string, cfg ConnectorConfig, root SyncConnectorsConfig) (*Connector, error) {
	parsed, err := validateConnectorURL(cfg.URL, root.AllowInsecureHTTP)
	if err != nil {
		return nil, err
	}
	if cfg.TokenEnv != "" {
		if _, err := connectorToken(cfg.TokenEnv); err != nil {
			return nil, err
		}
	}
	timeout := root.EffectiveTimeout()
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if strings.TrimSpace(cfg.CAFile) != "" {
		pool, err := loadConnectorCAPool(cfg.CAFile)
		if err != nil {
			return nil, err
		}
		tlsConfig.RootCAs = pool
	}

	var transport *http.Transport
	if base, ok := http.DefaultTransport.(*http.Transport); ok {
		transport = base.Clone()
	} else {
		transport = &http.Transport{}
	}
	// Never honor proxy environment variables: a proxy could bypass the dial
	// address checks below or receive the bearer token for another host.
	transport.Proxy = nil
	transport.TLSClientConfig = tlsConfig
	transport.TLSHandshakeTimeout = timeout
	transport.ResponseHeaderTimeout = timeout
	transport.ExpectContinueTimeout = time.Second
	dialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	allowPrivate := root.AllowPrivate
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return dialConnector(ctx, dialer, network, addr, allowPrivate)
	}
	client := &http.Client{
		Timeout:   timeout,
		Transport: transport,
		// Never follow redirects: a 3xx could steer the token-bearing request
		// at a host the URL/dial guard never approved.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return &Connector{
		id:               id,
		cfg:              ConnectorConfig{URL: parsed.String(), TokenEnv: cfg.TokenEnv, CAFile: cfg.CAFile},
		timeout:          timeout,
		maxResponseBytes: root.EffectiveMaxResponseBytes(),
		client:           client,
	}, nil
}

// ID returns the connector's configured ID.
func (c *Connector) ID() string {
	if c == nil {
		return ""
	}
	return c.id
}

func connectorToken(envName string) (string, error) {
	raw, ok := os.LookupEnv(envName)
	token := strings.TrimSpace(raw)
	if !ok || token == "" {
		return "", fmt.Errorf("token environment variable %s is not set to a non-empty value", envName)
	}
	if len(token) > maxConnectorTokenBytes {
		return "", fmt.Errorf("token environment variable %s exceeds %d bytes", envName, maxConnectorTokenBytes)
	}
	for _, r := range token {
		if r < 0x21 || r > 0x7e {
			return "", fmt.Errorf("token environment variable %s contains characters outside visible ASCII", envName)
		}
	}
	return token, nil
}

func loadConnectorCAPool(path string) (*x509.CertPool, error) {
	path = strings.TrimSpace(path)
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("read ca_file: %w", err)
	}
	defer file.Close()
	pemBytes, err := io.ReadAll(io.LimitReader(file, maxConnectorCAFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read ca_file: %w", err)
	}
	if len(pemBytes) > maxConnectorCAFileBytes {
		return nil, fmt.Errorf("ca_file exceeds %d bytes", maxConnectorCAFileBytes)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, errors.New("ca_file does not contain a valid PEM certificate")
	}
	return pool, nil
}

// Fetch performs one bounded GET and returns the raw response body. Success
// requires a 2xx status, a JSON content type and a body within both the
// connector response cap and no larger than the normal sync payload cap when
// parsed by the caller. Errors never include the token or full request URL.
func (c *Connector) Fetch(ctx context.Context) ([]byte, error) {
	if c == nil || c.client == nil {
		return nil, errors.New("inventory connector is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	token := ""
	if c.cfg.TokenEnv != "" {
		var err error
		token, err = connectorToken(c.cfg.TokenEnv)
		if err != nil {
			return nil, fmt.Errorf("connector %q: %w", c.id, err)
		}
	}
	reqCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, c.cfg.URL, http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("connector %q: build request failed", c.id)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", connectorUserAgent)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("connector %q: fetch failed: %s", c.id, safeFetchCause(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("connector %q returned HTTP status %d", c.id, resp.StatusCode)
	}
	contentType := strings.TrimSpace(resp.Header.Get("Content-Type"))
	mediaType, _, parseErr := mime.ParseMediaType(contentType)
	if parseErr != nil || mediaType == "" {
		return nil, fmt.Errorf("connector %q returned a missing or invalid Content-Type (want application/json)", c.id)
	}
	mediaType = strings.ToLower(mediaType)
	if mediaType != "application/json" && !strings.HasSuffix(mediaType, "+json") {
		return nil, fmt.Errorf("connector %q returned an unsupported Content-Type (want application/json)", c.id)
	}
	body, err := readConnectorBounded(resp.Body, c.maxResponseBytes)
	if err != nil {
		return nil, fmt.Errorf("connector %q: %w", c.id, err)
	}
	if strings.TrimSpace(string(body)) == "" {
		return nil, fmt.Errorf("connector %q returned an empty response body", c.id)
	}
	return body, nil
}

// safeFetchCause unwraps net/url errors so a URL query string is never echoed
// into an error, log or API response.
func safeFetchCause(err error) string {
	var urlErr *url.Error
	if errors.As(err, &urlErr) && urlErr.Err != nil {
		return urlErr.Err.Error()
	}
	if err == nil {
		return "unknown error"
	}
	return "network error"
}

func dialConnector(ctx context.Context, dialer *net.Dialer, network, addr string, allowPrivate bool) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("invalid connector address")
	}
	host = strings.TrimSuffix(strings.ToLower(strings.Trim(host, "[]")), ".")
	if toolguard.IsCloudMetadataEndpoint(host) {
		return nil, errors.New("refusing cloud metadata endpoint")
	}
	ips, err := resolveConnectorHost(ctx, host)
	if err != nil {
		return nil, err
	}
	for _, ip := range ips {
		if err := checkConnectorIP(ip, allowPrivate); err != nil {
			return nil, err
		}
	}
	var lastErr error
	for _, ip := range ips {
		conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("no usable address")
	}
	return nil, fmt.Errorf("connect failed: %s", lastErr.Error())
}

func resolveConnectorHost(ctx context.Context, host string) ([]net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("resolve connector host %q: %w", host, err)
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("connector host %q did not resolve to any address", host)
	}
	ips := make([]net.IP, 0, len(addrs))
	for _, addr := range addrs {
		ips = append(ips, addr.IP)
	}
	return ips, nil
}

func checkConnectorIP(ip net.IP, allowPrivate bool) error {
	if ip == nil {
		return errors.New("connector resolved to an invalid address")
	}
	if isConnectorMetadataIP(ip) || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified() || ip.IsMulticast() || ip.IsInterfaceLocalMulticast() {
		return errors.New("connector destination is a metadata, link-local, unspecified or multicast address")
	}
	if !allowPrivate {
		if ip.IsLoopback() || ip.IsPrivate() || !ip.IsGlobalUnicast() || sharedAddressSpace.Contains(ip) {
			return fmt.Errorf("connector destination %s is private or local (set companies.sync_connectors.allow_private only for an internal CMDB or local lab)", ip.String())
		}
	}
	return nil
}

func isConnectorMetadataIP(ip net.IP) bool {
	if toolguard.IsCloudMetadataEndpoint(ip.String()) {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		if ip4[0] == 100 && ip4[1] == 100 && ip4[2] == 100 && ip4[3] == 200 {
			return true
		}
		// Oracle Cloud instance metadata service.
		if ip4[0] == 192 && ip4[1] == 0 && ip4[2] == 0 && ip4[3] == 192 {
			return true
		}
	}
	return false
}

func hasControlRunes(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func readConnectorBounded(r io.Reader, maxBytes int) ([]byte, error) {
	if maxBytes <= 0 {
		maxBytes = defaultConnectorResponseBytes
	}
	data, err := io.ReadAll(io.LimitReader(r, int64(maxBytes)+1))
	if err != nil {
		return nil, fmt.Errorf("read connector response: %w", err)
	}
	if len(data) > maxBytes {
		return nil, fmt.Errorf("connector response exceeds %d bytes", maxBytes)
	}
	return data, nil
}
