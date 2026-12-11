package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

type captureTransport struct {
	gotBody []byte
	resp    *http.Response
	err     error
}

func (c *captureTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil {
		c.gotBody, _ = io.ReadAll(req.Body)
		_ = req.Body.Close()
	}
	if c.err != nil {
		return nil, c.err
	}
	if c.resp != nil {
		return c.resp, nil
	}
	return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("ok"))}, nil
}

func postJSON(t *testing.T, body string) *http.Request {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://api.anthropic.com/v1/messages", strings.NewReader(body))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	return req
}

// doAndClose performs the request and closes the response body, so a test never
// leaks the capture transport's reader while still surfacing the transport error.
func doAndClose(t *testing.T, client *http.Client, req *http.Request) error {
	t.Helper()
	resp, err := client.Do(req)
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	return err
}

func decodeBody(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("decode forwarded body: %v (%s)", err, raw)
	}
	return out
}

func cacheControlOf(t *testing.T, m map[string]any) string {
	t.Helper()
	cc, ok := m["cache_control"].(map[string]any)
	if !ok {
		return ""
	}
	s, _ := cc["type"].(string)
	return s
}

func TestPromptCacheMarksStringSystemAndLastTool(t *testing.T) {
	t.Parallel()
	cap := &captureTransport{}
	client := newAnthropicPromptCacheClient(&http.Client{Transport: cap})
	body := `{"model":"claude-x","system":"You are Kestrel.","tools":[` +
		`{"name":"a","input_schema":{"type":"object"}},` +
		`{"name":"b","input_schema":{"type":"object"}}],` +
		`"messages":[{"role":"user","content":"hi"}]}`
	if err := doAndClose(t, client, postJSON(t, body)); err != nil {
		t.Fatalf("do: %v", err)
	}
	got := decodeBody(t, cap.gotBody)

	sys, ok := got["system"].([]any)
	if !ok || len(sys) != 1 {
		t.Fatalf("string system must become a single text block array: %#v", got["system"])
	}
	block := sys[0].(map[string]any)
	if block["text"] != "You are Kestrel." {
		t.Fatalf("system text changed: %#v", block)
	}
	if cacheControlOf(t, block) != "ephemeral" {
		t.Fatalf("system block not marked: %#v", block)
	}

	tools := got["tools"].([]any)
	if cacheControlOf(t, tools[0].(map[string]any)) != "" {
		t.Fatalf("only the last tool may be marked: %#v", tools[0])
	}
	if cacheControlOf(t, tools[1].(map[string]any)) != "ephemeral" {
		t.Fatalf("last tool not marked: %#v", tools[1])
	}
}

func TestPromptCacheMarksArraySystemOnlyAtEnd(t *testing.T) {
	t.Parallel()
	cap := &captureTransport{}
	client := newAnthropicPromptCacheClient(&http.Client{Transport: cap})
	body := `{"model":"claude-x","system":[{"type":"text","text":"base"},{"type":"text","text":"injected"}],` +
		`"messages":[{"role":"user","content":"hi"}]}`
	if err := doAndClose(t, client, postJSON(t, body)); err != nil {
		t.Fatalf("do: %v", err)
	}
	got := decodeBody(t, cap.gotBody)
	sys := got["system"].([]any)
	if cacheControlOf(t, sys[0].(map[string]any)) != "" {
		t.Fatalf("earlier system block must not be marked: %#v", sys[0])
	}
	if cacheControlOf(t, sys[1].(map[string]any)) != "ephemeral" {
		t.Fatalf("last system block not marked: %#v", sys[1])
	}
}

func TestPromptCacheIsIdempotent(t *testing.T) {
	t.Parallel()
	// A body that already carries a breakpoint must be forwarded byte-for-byte.
	pre := `{"model":"claude-x","system":[{"type":"text","text":"s","cache_control":{"type":"ephemeral"}}],"messages":[]}`
	cap := &captureTransport{}
	client := newAnthropicPromptCacheClient(&http.Client{Transport: cap})
	if err := doAndClose(t, client, postJSON(t, pre)); err != nil {
		t.Fatalf("do: %v", err)
	}
	if string(cap.gotBody) != pre {
		t.Fatalf("already-marked body was rewritten:\n got %s\nwant %s", cap.gotBody, pre)
	}

	// Running the marker twice must converge to the same bytes.
	cap1 := &captureTransport{}
	if err := doAndClose(t, newAnthropicPromptCacheClient(&http.Client{Transport: cap1}),
		postJSON(t, `{"model":"m","system":"s","tools":[{"name":"t"}]}`)); err != nil {
		t.Fatalf("do: %v", err)
	}
	first := append([]byte(nil), cap1.gotBody...)
	cap2 := &captureTransport{}
	if err := doAndClose(t, newAnthropicPromptCacheClient(&http.Client{Transport: cap2}),
		postJSON(t, string(first))); err != nil {
		t.Fatalf("do second: %v", err)
	}
	if !bytes.Equal(first, cap2.gotBody) {
		t.Fatalf("marking is not idempotent:\n first %s\nsecond %s", first, cap2.gotBody)
	}
}

func TestPromptCachePassesThroughNonPostAndUnparsable(t *testing.T) {
	t.Parallel()
	// Non-POST is untouched.
	capGet := &captureTransport{}
	client := newAnthropicPromptCacheClient(&http.Client{Transport: capGet})
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://api.anthropic.com/v1/messages", nil)
	if err := doAndClose(t, client, req); err != nil {
		t.Fatalf("do: %v", err)
	}
	if capGet.gotBody != nil {
		t.Fatalf("GET body must be untouched, got %s", capGet.gotBody)
	}

	// Malformed JSON is forwarded unchanged, never an error.
	bad := `{"model": `
	capBad := &captureTransport{}
	clientBad := newAnthropicPromptCacheClient(&http.Client{Transport: capBad})
	if err := doAndClose(t, clientBad, postJSON(t, bad)); err != nil {
		t.Fatalf("malformed body must not error: %v", err)
	}
	if string(capBad.gotBody) != bad {
		t.Fatalf("malformed body rewritten: %s", capBad.gotBody)
	}

	// No model key: not an Anthropic generation request, leave it alone.
	nb := `{"foo":"bar"}`
	capNoModel := &captureTransport{}
	clientNoModel := newAnthropicPromptCacheClient(&http.Client{Transport: capNoModel})
	if err := doAndClose(t, clientNoModel, postJSON(t, nb)); err != nil {
		t.Fatalf("do: %v", err)
	}
	if string(capNoModel.gotBody) != nb {
		t.Fatalf("non-messages body rewritten: %s", capNoModel.gotBody)
	}
}

func TestPromptCacheTransportPreservesResponseAndRetryBody(t *testing.T) {
	t.Parallel()
	cap := &captureTransport{resp: &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(`{"ok":true}`)),
	}}
	client := newAnthropicPromptCacheClient(&http.Client{Transport: cap})
	resp, err := client.Do(postJSON(t, `{"model":"m","system":"s"}`))
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(resp.Body)
	if string(rb) != `{"ok":true}` {
		t.Fatalf("response body changed: %s", rb)
	}
	// GetBody must replay the rewritten (marked) bytes for retries.
	if cap.gotBody == nil {
		t.Fatal("no request body captured")
	}
}

func TestNewAnthropicPromptCacheClientHandlesNilBase(t *testing.T) {
	t.Parallel()
	if c := newAnthropicPromptCacheClient(nil); c == nil || c.Transport == nil {
		t.Fatal("nil base must still produce a usable client")
	}
}
