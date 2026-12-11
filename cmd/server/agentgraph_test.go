package main

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"kestrel/internal/agentgraph"
	"kestrel/internal/clierr"
	"kestrel/internal/config"
	"kestrel/internal/database"

	"go.uber.org/zap"
)

func agentGraphTestConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg := &config.Config{}
	cfg.Database.Path = filepath.Join(t.TempDir(), "agentgraph-cli.db")
	return cfg
}

func seedAgentGraph(t *testing.T, cfg *config.Config, convID string) {
	t.Helper()
	db, err := database.NewDB(cfg.Database.Path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.SaveAgentGraph(&agentgraph.Snapshot{
		ConversationID: convID,
		ProjectID:      "proj-1",
		Orchestration:  "supervisor",
		RootID:         "coordinator",
		Agents: []agentgraph.Agent{
			{ID: "coordinator", Status: agentgraph.StatusRunning},
			{ID: "recon", ParentID: "coordinator", Status: agentgraph.StatusWaiting, Role: "recon"},
		},
	}); err != nil {
		t.Fatal(err)
	}
}

func TestRunAgentGraphShowListDelete(t *testing.T) {
	cfg := agentGraphTestConfig(t)
	seedAgentGraph(t, cfg, "run-1")

	var out bytes.Buffer
	if err := runAgentGraphCommand(&out, agentGraphCommandOptions{Action: "show", ConversationID: "run-1"}, cfg); err != nil {
		t.Fatalf("show: %v", err)
	}
	text := out.String()
	for _, want := range []string{"run-1", "coordinator [running]", "recon [waiting]", "resumable yes"} {
		if !strings.Contains(text, want) {
			t.Fatalf("show output missing %q: %s", want, text)
		}
	}

	out.Reset()
	if err := runAgentGraphCommand(&out, agentGraphCommandOptions{Action: "list", ProjectID: "proj-1"}, cfg); err != nil {
		t.Fatalf("list: %v", err)
	}
	if !strings.Contains(out.String(), "run-1") || !strings.Contains(out.String(), "resumable") {
		t.Fatalf("list output: %s", out.String())
	}

	out.Reset()
	if err := runAgentGraphCommand(&out, agentGraphCommandOptions{Action: "delete", ConversationID: "run-1"}, cfg); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if !strings.Contains(out.String(), "Deleted") {
		t.Fatalf("delete output: %s", out.String())
	}
}

func TestRunAgentGraphJSONListIsEmptyArray(t *testing.T) {
	cfg := agentGraphTestConfig(t)
	db, err := database.NewDB(cfg.Database.Path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	db.Close()

	var out bytes.Buffer
	if err := runAgentGraphCommand(&out, agentGraphCommandOptions{Action: "list", ProjectID: "p", JSON: true}, cfg); err != nil {
		t.Fatalf("list json: %v", err)
	}
	if strings.TrimSpace(out.String()) != "[]" {
		t.Fatalf("empty JSON list should be [], got %q", out.String())
	}
}

func TestRunAgentGraphShowJSONRoundTrips(t *testing.T) {
	cfg := agentGraphTestConfig(t)
	seedAgentGraph(t, cfg, "run-2")

	var out bytes.Buffer
	if err := runAgentGraphCommand(&out, agentGraphCommandOptions{Action: "show", ConversationID: "run-2", JSON: true}, cfg); err != nil {
		t.Fatalf("show json: %v", err)
	}
	var got agentgraph.Snapshot
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.ConversationID != "run-2" || len(got.Agents) != 2 {
		t.Fatalf("round-trip = %+v", got)
	}
}

func TestRunAgentGraphErrors(t *testing.T) {
	cfg := agentGraphTestConfig(t)
	var out bytes.Buffer

	// list without a project.
	if err := runAgentGraphCommand(&out, agentGraphCommandOptions{Action: "list"}, cfg); err == nil || clierr.CodeOf(err) != clierr.CodeUsage {
		t.Fatalf("missing project: want usage, got %v", err)
	}
	// unknown action.
	if err := runAgentGraphCommand(&out, agentGraphCommandOptions{Action: "frob", ProjectID: "p"}, cfg); err == nil || clierr.CodeOf(err) != clierr.CodeUsage {
		t.Fatalf("unknown action: want usage, got %v", err)
	}
	// show without a conversation.
	if err := runAgentGraphCommand(&out, agentGraphCommandOptions{Action: "show"}, cfg); err == nil || clierr.CodeOf(err) != clierr.CodeUsage {
		t.Fatalf("show without conversation: want usage, got %v", err)
	}
	// show an unrecorded run.
	if err := runAgentGraphCommand(&out, agentGraphCommandOptions{Action: "show", ConversationID: "absent"}, cfg); err == nil || clierr.CodeOf(err) != clierr.CodeNotFound {
		t.Fatalf("show missing: want not_found, got %v", err)
	}
	// delete an unrecorded run.
	if err := runAgentGraphCommand(&out, agentGraphCommandOptions{Action: "delete", ConversationID: "absent"}, cfg); err == nil || clierr.CodeOf(err) != clierr.CodeNotFound {
		t.Fatalf("delete missing: want not_found, got %v", err)
	}
}
