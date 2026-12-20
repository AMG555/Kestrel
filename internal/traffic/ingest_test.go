package traffic

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestNormalizeIngestRedactsAndBounds(t *testing.T) {
	longBody := strings.Repeat("a", MaxIngestBodyBytes+128)
	req := IngestRequest{
		Source: "browser",
		Exchanges: []IngestExchange{{
			Method:    "post",
			URL:       "https://user:pass@Example.test/api?token=secret&ok=1",
			Status:    201,
			CreatedAt: "2026-12-20T10:11:12Z",
			RequestHeaders: IngestHeaders{
				"authorization": {"Bearer top-secret"},
				"X-Trace":       {"one", "two"},
			},
			ResponseHeaders: IngestHeaders{
				"Set-Cookie": {"session=abc"},
				"X-Custom":   {"visible"},
			},
			RequestBody:  longBody,
			ResponseBody: "ok",
			Error:        strings.Repeat("e", MaxIngestErrorLen+10),
		}},
	}
	source, exchanges, err := NormalizeIngest(req, time.Unix(0, 0))
	if err != nil {
		t.Fatalf("NormalizeIngest: %v", err)
	}
	if source != "browser" || len(exchanges) != 1 {
		t.Fatalf("source=%q len=%d", source, len(exchanges))
	}
	ex := exchanges[0]
	if ex.ID == "" || ex.Method != "POST" || ex.Host != "example.test" || ex.Scheme != "https" {
		t.Fatalf("normalized exchange = %+v", ex)
	}
	if strings.Contains(ex.URL, "pass") || strings.Contains(ex.URL, "secret") {
		t.Fatalf("url not redacted: %q", ex.URL)
	}
	if ex.RequestHeaders.Get("Authorization") != Redacted {
		t.Fatalf("authorization header = %q", ex.RequestHeaders.Get("Authorization"))
	}
	if got := ex.RequestHeaders.Values("X-Trace"); len(got) != 2 || got[0] != "one" || got[1] != "two" {
		t.Fatalf("x-trace values = %v", got)
	}
	if ex.ResponseHeaders.Get("Set-Cookie") != Redacted || ex.ResponseHeaders.Get("X-Custom") != "visible" {
		t.Fatalf("response headers = %v", ex.ResponseHeaders)
	}
	if len(ex.RequestBody) > MaxIngestBodyBytes || ex.RequestBodySize != int64(len(longBody)) {
		t.Fatalf("request body len=%d size=%d", len(ex.RequestBody), ex.RequestBodySize)
	}
	if ex.RequestBodySHA != BodySHA256(ex.RequestBody) {
		t.Fatal("request body hash does not match stored bytes")
	}
	if ex.ResponseBody != "ok" || ex.ResponseBodySize != 2 {
		t.Fatalf("response body = %q size=%d", ex.ResponseBody, ex.ResponseBodySize)
	}
	if len(ex.Error) != MaxIngestErrorLen {
		t.Fatalf("error length = %d, want %d", len(ex.Error), MaxIngestErrorLen)
	}
	if ex.Source != "browser" {
		t.Fatalf("source = %q", ex.Source)
	}
	if got := ex.CreatedAt.Format(time.RFC3339); got != "2026-12-20T10:11:12Z" {
		t.Fatalf("created_at = %s", got)
	}
}

func TestNormalizeIngestRejectsInvalidBatches(t *testing.T) {
	valid := IngestExchange{Method: "GET", URL: "https://example.test/"}
	cases := []struct {
		name string
		req  IngestRequest
	}{
		{"empty", IngestRequest{Exchanges: nil}},
		{"too many", IngestRequest{Exchanges: make([]IngestExchange, MaxIngestBatch+1)}},
		{"bad source", IngestRequest{Source: "bad source", Exchanges: []IngestExchange{valid}}},
		{"bad method", IngestRequest{Exchanges: []IngestExchange{{Method: "GET POST", URL: "https://example.test/"}}}},
		{"missing url", IngestRequest{Exchanges: []IngestExchange{{Method: "GET"}}}},
		{"bad scheme", IngestRequest{Exchanges: []IngestExchange{{Method: "GET", URL: "file:///etc/passwd"}}}},
		{"missing host", IngestRequest{Exchanges: []IngestExchange{{Method: "GET", URL: "https:///path"}}}},
		{"bad status", IngestRequest{Exchanges: []IngestExchange{{Method: "GET", URL: "https://example.test/", Status: 1000}}}},
		{"negative duration", IngestRequest{Exchanges: []IngestExchange{{Method: "GET", URL: "https://example.test/", DurationMS: -1}}}},
		{"bad header", IngestRequest{Exchanges: []IngestExchange{{Method: "GET", URL: "https://example.test/", RequestHeaders: IngestHeaders{"Bad Header": {"x"}}}}}},
		{"bad created", IngestRequest{Exchanges: []IngestExchange{{Method: "GET", URL: "https://example.test/", CreatedAt: "yesterday"}}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := NormalizeIngest(tc.req, time.Now()); err == nil {
				t.Fatal("expected rejection")
			}
		})
	}
}

func TestNormalizeIngestDefaultsSourceAndAcceptsStringHeaders(t *testing.T) {
	var req IngestRequest
	raw := `{"source":"","exchanges":[{"method":"GET","url":"https://example.test/","request_headers":{"X-One":"a","X-Two":["b","c"]}}]}`
	if err := json.Unmarshal([]byte(raw), &req); err != nil {
		t.Fatal(err)
	}
	source, exchanges, err := NormalizeIngest(req, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if source != "ingest" || len(exchanges) != 1 {
		t.Fatalf("source=%q len=%d", source, len(exchanges))
	}
	if got := exchanges[0].RequestHeaders.Values("X-Two"); len(got) != 2 {
		t.Fatalf("X-Two = %v", got)
	}
}

func TestClipIngestBodyKeepsValidUTF8(t *testing.T) {
	body := strings.Repeat("x", MaxIngestBodyBytes-1) + "é"
	clipped, size := clipIngestBody(body)
	if size != int64(len(body)) {
		t.Fatalf("size = %d, want %d", size, len(body))
	}
	if len(clipped) > MaxIngestBodyBytes || !utf8.ValidString(clipped) {
		t.Fatalf("clipped len=%d valid=%v", len(clipped), utf8.ValidString(clipped))
	}
	if clipped != strings.Repeat("x", MaxIngestBodyBytes-1) {
		t.Fatal("unexpected clipped content")
	}
}
