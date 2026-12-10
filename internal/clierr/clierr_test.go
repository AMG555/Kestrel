package clierr

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestCodeOf(t *testing.T) {
	if got := CodeOf(nil); got != CodeRuntime {
		t.Fatalf("nil error code = %q, want %q", got, CodeRuntime)
	}
	if got := CodeOf(errors.New("boom")); got != CodeRuntime {
		t.Fatalf("plain error code = %q, want runtime", got)
	}
	if got := CodeOf(Wrap(CodeQualityGate, errors.New("gated"))); got != CodeQualityGate {
		t.Fatalf("wrapped code = %q", got)
	}
	// Errors wrapped twice keep the outermost code and still Unwrap.
	inner := Wrap(CodeExportFailed, errors.New("inner"))
	outer := fmt.Errorf("outer: %w", inner)
	if got := CodeOf(outer); got != CodeExportFailed {
		t.Fatalf("nested wrap code = %q", got)
	}
}

func TestReport_TextMode(t *testing.T) {
	var buf bytes.Buffer
	Report(&buf, Wrap(CodeConfig, errors.New("bad yaml")), 1, "Failed to load config", false)
	if got := buf.String(); got != "Failed to load config: bad yaml\n" {
		t.Fatalf("text output = %q", got)
	}

	buf.Reset()
	Report(&buf, errors.New("plain"), 2, "", false)
	if got := buf.String(); got != "plain\n" {
		t.Fatalf("text output = %q", got)
	}
}

func TestReport_JSONMode(t *testing.T) {
	var buf bytes.Buffer
	err := Wrap(CodeIncomplete, errors.New("assessment incomplete")).WithDetails(map[string]any{"reasons": 3})
	Report(&buf, err, 3, "", true)

	var payload struct {
		OK    bool `json:"ok"`
		Error struct {
			Code     string         `json:"code"`
			Message  string         `json:"message"`
			ExitCode int            `json:"exit_code"`
			Details  map[string]any `json:"details"`
		} `json:"error"`
	}
	if e := json.Unmarshal(buf.Bytes(), &payload); e != nil {
		t.Fatalf("invalid JSON %q: %v", buf.String(), e)
	}
	if payload.OK {
		t.Fatal("ok must be false on error")
	}
	if payload.Error.Code != string(CodeIncomplete) {
		t.Fatalf("code = %q", payload.Error.Code)
	}
	if payload.Error.ExitCode != 3 {
		t.Fatalf("exit_code = %d", payload.Error.ExitCode)
	}
	if payload.Error.Details["reasons"] != float64(3) {
		t.Fatalf("details = %v", payload.Error.Details)
	}
	// Single line output is required for line-oriented log ingestion.
	if strings.Count(strings.TrimRight(buf.String(), "\n"), "\n") != 0 {
		t.Fatalf("JSON error must be a single line: %q", buf.String())
	}
}

func TestReport_NilIsNoop(t *testing.T) {
	var buf bytes.Buffer
	Report(&buf, nil, 0, "x", false)
	Report(&buf, nil, 0, "x", true)
	if buf.Len() != 0 {
		t.Fatalf("nil error should write nothing, wrote %q", buf.String())
	}
}

func TestWrapPreservesDetails(t *testing.T) {
	inner := New(CodeAuthorizationInvalid, "not authorized").WithDetails(map[string]any{"status": "expired"})
	outer := Wrap(CodeAuthorizationInvalid, inner)
	if got := DetailsOf(outer); got["status"] != "expired" {
		t.Fatalf("details = %v, want the inner details preserved", got)
	}
	if got := CodeOf(outer); got != CodeAuthorizationInvalid {
		t.Fatalf("code = %q", got)
	}
}
