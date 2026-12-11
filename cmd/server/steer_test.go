package main

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"kestrel/internal/clierr"
	"kestrel/internal/config"
	"kestrel/internal/database"
	"kestrel/internal/steering"

	"go.uber.org/zap"
)

func steerTestConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg := &config.Config{}
	cfg.Database.Path = filepath.Join(t.TempDir(), "steer-cli.db")
	return cfg
}

func TestRunSteerAddListClear(t *testing.T) {
	cfg := steerTestConfig(t)

	var out bytes.Buffer
	if err := runSteerCommand(&out, steerCommandOptions{
		Action:         "add",
		ConversationID: "run-1",
		Kind:           "focus",
		Target:         "auth flow",
		Text:           "prioritize login",
		Actor:          "alice",
	}, cfg); err != nil {
		t.Fatalf("add: %v", err)
	}
	if !strings.Contains(out.String(), "Recorded focus steering directive") || !strings.Contains(out.String(), "focus: auth flow") {
		t.Fatalf("add output: %s", out.String())
	}

	out.Reset()
	if err := runSteerCommand(&out, steerCommandOptions{Action: "list", ConversationID: "run-1"}, cfg); err != nil {
		t.Fatalf("list: %v", err)
	}
	if !strings.Contains(out.String(), "1 steering directive(s)") || !strings.Contains(out.String(), "pending") {
		t.Fatalf("list output: %s", out.String())
	}

	out.Reset()
	if err := runSteerCommand(&out, steerCommandOptions{Action: "clear", ConversationID: "run-1"}, cfg); err != nil {
		t.Fatalf("clear: %v", err)
	}
	if !strings.Contains(out.String(), "Removed 1 steering directive") {
		t.Fatalf("clear output: %s", out.String())
	}
}

func TestRunSteerListJSONIsEmptyArray(t *testing.T) {
	cfg := steerTestConfig(t)
	db, err := database.NewDB(cfg.Database.Path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	db.Close()

	var out bytes.Buffer
	if err := runSteerCommand(&out, steerCommandOptions{Action: "list", ConversationID: "none", JSON: true}, cfg); err != nil {
		t.Fatalf("list json: %v", err)
	}
	if strings.TrimSpace(out.String()) != "[]" {
		t.Fatalf("empty JSON list should be [], got %q", out.String())
	}
}

func TestRunSteerAddJSONRoundTrips(t *testing.T) {
	cfg := steerTestConfig(t)
	var out bytes.Buffer
	if err := runSteerCommand(&out, steerCommandOptions{
		Action:         "add",
		ConversationID: "run-2",
		Kind:           "exclude",
		Target:         "/admin",
		JSON:           true,
	}, cfg); err != nil {
		t.Fatalf("add json: %v", err)
	}
	var got steering.Directive
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.ConversationID != "run-2" || got.Kind != steering.KindExclude || got.Status != steering.StatusPending {
		t.Fatalf("round-trip = %+v", got)
	}
}

func TestRunSteerErrors(t *testing.T) {
	cfg := steerTestConfig(t)
	var out bytes.Buffer

	// add without a conversation.
	if err := runSteerCommand(&out, steerCommandOptions{Action: "add", Kind: "note", Text: "x"}, cfg); err == nil || clierr.CodeOf(err) != clierr.CodeUsage {
		t.Fatalf("add without conversation: want usage, got %v", err)
	}
	// add a focus directive without a target.
	if err := runSteerCommand(&out, steerCommandOptions{Action: "add", ConversationID: "run", Kind: "focus"}, cfg); err == nil || clierr.CodeOf(err) != clierr.CodeUsage {
		t.Fatalf("focus without target: want usage, got %v", err)
	}
	// list without a conversation.
	if err := runSteerCommand(&out, steerCommandOptions{Action: "list"}, cfg); err == nil || clierr.CodeOf(err) != clierr.CodeUsage {
		t.Fatalf("list without conversation: want usage, got %v", err)
	}
	// unknown action.
	if err := runSteerCommand(&out, steerCommandOptions{Action: "frob"}, cfg); err == nil || clierr.CodeOf(err) != clierr.CodeUsage {
		t.Fatalf("unknown action: want usage, got %v", err)
	}
}
