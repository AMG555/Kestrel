package app

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"kestrel/internal/mcp/builtin"
)

func gzipBytes(t *testing.T, s string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write([]byte(s)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func zlibBytes(t *testing.T, s string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	if _, err := zw.Write([]byte(s)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func flateBytes(t *testing.T, s string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw, err := flate.NewWriter(&buf, flate.DefaultCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := zw.Write([]byte(s)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestDecodeCompressedEvidence(t *testing.T) {
	const marker = "DECODED_BODY_MARKER=compressed-response-value-12345"
	for _, tc := range []struct {
		name string
		raw  string
	}{
		{"gzip", "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n" + string(gzipBytes(t, "body text\n"+marker+"\n"))},
		{"zlib", string(zlibBytes(t, "deflate body\n"+marker+"\n"))},
		{"raw deflate", string(flateBytes(t, "raw deflate body\n"+marker+"\n"))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			variants := decodeCompressedEvidence(tc.raw)
			found := false
			for _, v := range variants {
				if strings.Contains(v, marker) {
					found = true
				}
			}
			if !found {
				t.Fatalf("decoded variants %d did not contain marker", len(variants))
			}
		})
	}
	if got := decodeCompressedEvidence("plain text response with no compression at all"); len(got) != 0 {
		t.Fatalf("plain text produced decoded variants: %q", got)
	}
	if got := decodeCompressedEvidence("\x1f\x8bnot actually gzip"); len(got) != 0 {
		t.Fatalf("corrupt gzip produced decoded variants: %q", got)
	}
}

func TestRecordVulnerabilityAcceptsEvidenceFromCompressedToolOutput(t *testing.T) {
	const marker = "COMPRESSED_SECRET_BODY=observed-compressed-value-12345"
	// Tool results are persisted as JSON text, so binary compressed bodies
	// reach the provenance check as base64 or byte-escape strings.
	hexEscape := func(b []byte) string {
		var sb strings.Builder
		for _, c := range b {
			sb.WriteString(fmt.Sprintf(`\x%02x`, c))
		}
		return sb.String()
	}
	compressed := map[string]string{
		"gzip-base64":  "HTTP/1.1 200 OK\nContent-Encoding: gzip\n\n" + base64.StdEncoding.EncodeToString(gzipBytes(t, "HTTP/1.1 200 OK\n\n"+marker+"\n")),
		"zlib-escaped": "HTTP/1.1 200 OK\nContent-Encoding: deflate\n\n" + hexEscape(zlibBytes(t, "HTTP/1.1 200 OK\n\n"+marker+"\n")),
		"flate-base64": base64.StdEncoding.EncodeToString(flateBytes(t, "HTTP/1.1 200 OK\n\n"+marker+"\n")),
	}
	for name, output := range compressed {
		t.Run(name, func(t *testing.T) {
			server, ctx, db, conv := newRecordVulnerabilityEnv(t)
			saveObservation(t, db, conv, "http-compressed-test",
				map[string]interface{}{"url": "https://target.test/compressed"},
				output)
			result, _, err := server.CallTool(ctx, builtin.ToolRecordVulnerability, recordArgs("https://target.test/compressed", marker))
			if err != nil {
				t.Fatalf("call error: %v", err)
			}
			if result == nil || result.IsError {
				t.Fatalf("evidence observed in compressed output was refused: %s", toolResultText(result))
			}
			if got := countRecorded(t, db); got != 1 {
				t.Fatalf("recorded %d findings, want 1", got)
			}
		})
	}
}

func TestRecordVulnerabilityStillRefusesUnobservedEvidenceWithCompressedOutput(t *testing.T) {
	server, ctx, db, conv := newRecordVulnerabilityEnv(t)
	saveObservation(t, db, conv, "http-compressed-test",
		map[string]interface{}{"url": "https://target.test/compressed"},
		base64.StdEncoding.EncodeToString(gzipBytes(t, "HTTP/1.1 200 OK\n\nCOMPRESSED_SECRET_BODY=observed-compressed-value-12345\n")))
	result, _, err := server.CallTool(ctx, builtin.ToolRecordVulnerability, recordArgs(
		"https://target.test/compressed",
		"COMPRESSED_SECRET_BODY=some-other-unobserved-value-99999",
	))
	if err != nil {
		t.Fatalf("call error: %v", err)
	}
	if result == nil || !result.IsError {
		t.Fatalf("fabricated evidence was accepted from a compressed response: %#v", result)
	}
	if got := countRecorded(t, db); got != 0 {
		t.Fatalf("recorded %d findings from fabricated evidence, want 0", got)
	}
}
