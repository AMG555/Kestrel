// Package oob implements a native out-of-band (OAST) interaction client that
// speaks the Interactsh protocol, so the verification oracle's out-of-band rung
// works out of the box rather than only for an embedder that supplies its own
// callback sink.
//
// The client registers a correlation identity with a public Interactsh server
// (or a self-hosted one), hands back a payload hostname, and later polls the
// server for interactions recorded against that identity. The server encrypts
// what it returns to the registering client alone: a fresh AES key is wrapped
// with the client's RSA public key (OAEP/SHA-256) and each interaction is
// encrypted with that key (AES-CTR). Nothing about a callback is readable to
// anyone who did not register it.
package oob

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"kestrel/internal/atomicfile"
)

const (
	// SessionVersion is the on-disk schema version of a saved session.
	SessionVersion = 1
	// DefaultServer is the public Interactsh server used when none is given.
	DefaultServer = "oast.pro"
	// defaultTimeout bounds a single register/poll/deregister round trip.
	defaultTimeout = 15 * time.Second
	// idLengths match the Interactsh convention: a 20-character correlation id
	// and a 13-character nonce make up the payload label.
	correlationIDLength = 20
	secretKeyLength     = 16
	nonceLength         = 13
)

// Interaction is one out-of-band callback recorded by the server, decrypted
// with the session key. Not every field is populated for every protocol: a DNS
// hit has a QType, an HTTP hit has a raw request/response.
type Interaction struct {
	Protocol      string `json:"protocol"`
	UniqueID      string `json:"unique-id"`
	FullID        string `json:"full-id"`
	QType         string `json:"q-type,omitempty"`
	RawRequest    string `json:"raw-request,omitempty"`
	RawResponse   string `json:"raw-response,omitempty"`
	RemoteAddress string `json:"remote-address,omitempty"`
	Timestamp     string `json:"timestamp,omitempty"`
}

// matches reports whether an interaction is evidence for token. An empty token
// matches any interaction, since a registered session is already unique to one
// engagement.
func (i Interaction) matches(token string) bool {
	if token == "" {
		return true
	}
	for _, field := range []string{i.FullID, i.UniqueID, i.RawRequest, i.RawResponse, i.RemoteAddress} {
		if strings.Contains(field, token) {
			return true
		}
	}
	return false
}

// Session is a registered correlation identity. It carries the private key
// needed to decrypt interactions, so a saved session is written 0600 and is the
// only secret involved.
type Session struct {
	Version       int       `json:"version"`
	Server        string    `json:"server"` // normalized base URL, e.g. https://oast.pro
	CorrelationID string    `json:"correlation_id"`
	SecretKey     string    `json:"secret_key"`
	Nonce         string    `json:"nonce"`
	PayloadDomain string    `json:"payload_domain"`
	PrivateKeyPEM string    `json:"private_key_pem"`
	CreatedAt     time.Time `json:"created_at"`
}

// Client registers and polls against an Interactsh server. Server may be a bare
// host ("oast.pro") or a full base URL ("http://127.0.0.1:8080"); Token, when
// set, is sent as a bearer Authorization header for a private server.
type Client struct {
	Server string
	Token  string
	HTTP   *http.Client
}

func (c *Client) httpClient() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: defaultTimeout}
}

// baseURL normalizes the configured server into a scheme-qualified base URL
// without a trailing slash.
func (c *Client) baseURL() string {
	s := strings.TrimSpace(c.Server)
	if s == "" {
		s = DefaultServer
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	return strings.TrimRight(s, "/")
}

// host returns the server's host[:port] for building a payload domain.
func (c *Client) host() string {
	u, err := url.Parse(c.baseURL())
	if err != nil || u.Host == "" {
		return strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(c.Server), "https://"), "http://")
	}
	return u.Host
}

// Register creates a correlation identity on the server and returns the session
// that owns it. The returned PayloadDomain is the hostname to embed in a
// payload; interactions recorded for it are later retrieved with Poll.
func (c *Client) Register(ctx context.Context) (*Session, error) {
	cid, err := randomString(correlationIDLength)
	if err != nil {
		return nil, err
	}
	sec, err := randomString(secretKeyLength)
	if err != nil {
		return nil, err
	}
	nonce, err := randomString(nonceLength)
	if err != nil {
		return nil, err
	}

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("generate session key: %w", err)
	}
	privPEM, pubPEM, err := encodeKeyPair(priv)
	if err != nil {
		return nil, err
	}

	body, err := json.Marshal(map[string]string{
		"public-key":     base64.StdEncoding.EncodeToString(pubPEM),
		"secret-key":     sec,
		"correlation-id": cid,
	})
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL()+"/register", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.Token != "" {
		req.Header.Set("Authorization", c.Token)
	}

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("interactsh registration failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("interactsh registration rejected (%d): %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}

	return &Session{
		Version:       SessionVersion,
		Server:        c.baseURL(),
		CorrelationID: cid,
		SecretKey:     sec,
		Nonce:         nonce,
		PayloadDomain: cid + nonce + "." + c.host(),
		PrivateKeyPEM: string(privPEM),
		CreatedAt:     time.Now().UTC(),
	}, nil
}

// Poll retrieves and decrypts the interactions recorded for a session. It
// returns an empty slice when the server has observed no callback yet.
func (c *Client) Poll(ctx context.Context, sess *Session) ([]Interaction, error) {
	if sess == nil {
		return nil, fmt.Errorf("nil session")
	}
	query := url.Values{"id": {sess.CorrelationID}, "secret": {sess.SecretKey}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL()+"/poll?"+query.Encode(), http.NoBody)
	if err != nil {
		return nil, err
	}
	if c.Token != "" {
		req.Header.Set("Authorization", c.Token)
	}

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("interactsh poll failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("interactsh poll rejected (%d): %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}

	var payload struct {
		Data   []string `json:"data"`
		AESKey string   `json:"aes_key"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&payload); err != nil {
		return nil, fmt.Errorf("interactsh poll returned invalid JSON: %w", err)
	}
	if len(payload.Data) == 0 || payload.AESKey == "" {
		return nil, nil
	}

	aesKey, err := decryptAESKey(sess.PrivateKeyPEM, payload.AESKey)
	if err != nil {
		return nil, err
	}

	out := make([]Interaction, 0, len(payload.Data))
	for _, raw := range payload.Data {
		in, err := decryptRecord(aesKey, raw)
		if err != nil {
			// A single undecryptable record must not discard the rest; surface
			// it as an interaction-shaped error entry so the caller still sees
			// that a callback occurred.
			out = append(out, Interaction{Protocol: "decrypt-error", RawResponse: err.Error()})
			continue
		}
		out = append(out, in)
	}
	return out, nil
}

// Deregister removes the correlation identity from the server. It is best
// effort: a server that has already dropped the session is not an error.
func (c *Client) Deregister(ctx context.Context, sess *Session) error {
	if sess == nil {
		return fmt.Errorf("nil session")
	}
	body, err := json.Marshal(map[string]string{
		"correlation-id": sess.CorrelationID,
		"secret-key":     sess.SecretKey,
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL()+"/deregister", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.Token != "" {
		req.Header.Set("Authorization", c.Token)
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return fmt.Errorf("interactsh deregister failed: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 512))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("interactsh deregister rejected (%d)", resp.StatusCode)
	}
	return nil
}

// Save writes a session atomically, 0600, since it holds the decryption key.
func Save(path string, sess *Session) error {
	if sess == nil {
		return fmt.Errorf("nil session")
	}
	data, err := json.MarshalIndent(sess, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.WriteFile(path, data, 0o600)
}

// Load reads a saved session and rejects an unsupported schema version.
func Load(path string) (*Session, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var s Session
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("parse session file %s: %w", path, err)
	}
	if s.Version != SessionVersion {
		return nil, fmt.Errorf("session file %s has unsupported version %d", path, s.Version)
	}
	return &s, nil
}

// Sink adapts a registered session to the verification oracle's callback-sink
// shape (a Poll(ctx, token) (bool, error) method), so the out-of-band rung runs
// against a real server instead of an embedder-supplied stub.
type Sink struct {
	Client  *Client
	Session *Session
}

// Poll reports whether an interaction matching token has been observed for the
// session. An empty token matches any interaction.
func (s *Sink) Poll(ctx context.Context, token string) (bool, error) {
	if s == nil || s.Client == nil || s.Session == nil {
		return false, nil
	}
	interactions, err := s.Client.Poll(ctx, s.Session)
	if err != nil {
		return false, err
	}
	for _, in := range interactions {
		if in.matches(strings.TrimSpace(token)) {
			return true, nil
		}
	}
	return false, nil
}

func randomString(n int) (string, error) {
	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	for i := range buf {
		buf[i] = alphabet[int(buf[i])%len(alphabet)]
	}
	return string(buf), nil
}

func encodeKeyPair(priv *rsa.PrivateKey) (privPEM, pubPEM []byte, err error) {
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal private key: %w", err)
	}
	privPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})

	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal public key: %w", err)
	}
	pubPEM = pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	return privPEM, pubPEM, nil
}

func decryptAESKey(privateKeyPEM, encAESKeyB64 string) ([]byte, error) {
	block, _ := pem.Decode([]byte(privateKeyPEM))
	if block == nil {
		return nil, fmt.Errorf("session private key is not valid PEM")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse session private key: %w", err)
	}
	priv, ok := key.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("session private key is not RSA")
	}
	enc, err := base64.StdEncoding.DecodeString(encAESKeyB64)
	if err != nil {
		return nil, fmt.Errorf("decode wrapped AES key: %w", err)
	}
	aesKey, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, priv, enc, nil)
	if err != nil {
		return nil, fmt.Errorf("unwrap AES key: %w", err)
	}
	return aesKey, nil
}

func decryptRecord(aesKey []byte, rawB64 string) (Interaction, error) {
	raw, err := base64.StdEncoding.DecodeString(rawB64)
	if err != nil {
		return Interaction{}, fmt.Errorf("decode record: %w", err)
	}
	if len(raw) < aes.BlockSize {
		return Interaction{}, fmt.Errorf("record shorter than IV")
	}
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return Interaction{}, fmt.Errorf("aes cipher: %w", err)
	}
	plain := make([]byte, len(raw)-aes.BlockSize)
	cipher.NewCTR(block, raw[:aes.BlockSize]).XORKeyStream(plain, raw[aes.BlockSize:])

	var in Interaction
	if err := json.Unmarshal(plain, &in); err != nil {
		return Interaction{}, fmt.Errorf("parse record: %w", err)
	}
	return in, nil
}
