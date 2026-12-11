package agentgraph

import (
	"fmt"
	"strings"
	"testing"
)

func TestFromTeamBuildsCoordinatorAndChildren(t *testing.T) {
	g := FromTeam("supervisor", "coordinator", "Coordinator", []Member{
		{ID: "recon", Name: "Recon", Role: "recon"},
		{ID: "exploit", Name: "Exploit"},
		{ID: ""},                   // skipped
		{ID: "recon", Name: "Dup"}, // duplicate skipped
	})
	if err := g.Normalize(); err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	if len(g.Agents) != 3 {
		t.Fatalf("agents = %d, want 3: %+v", len(g.Agents), g.Agents)
	}
	root := g.Root()
	if root == nil || root.Status != StatusRunning {
		t.Fatalf("root = %+v", root)
	}
	for _, c := range g.Children("coordinator") {
		if c.ParentID != "coordinator" || c.Status != StatusWaiting {
			t.Fatalf("child = %+v", c)
		}
	}
	if got := g.Find("recon"); got == nil || got.Role != "recon" {
		t.Fatalf("recon = %+v", got)
	}
}

func TestNormalizeSortsRootFirstThenByID(t *testing.T) {
	g := &Snapshot{
		ConversationID: " run-1 ",
		RootID:         "coordinator",
		Agents: []Agent{
			{ID: "zeta", ParentID: "coordinator", Status: " completed "},
			{ID: "coordinator", Status: StatusRunning},
			{ID: "alpha", ParentID: "coordinator", Status: ""},
		},
	}
	if err := g.Normalize(); err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	if g.ConversationID != "run-1" {
		t.Fatalf("conversation not trimmed: %q", g.ConversationID)
	}
	order := []string{g.Agents[0].ID, g.Agents[1].ID, g.Agents[2].ID}
	want := []string{"coordinator", "alpha", "zeta"}
	for i := range want {
		if order[i] != want[i] {
			t.Fatalf("order = %v, want %v", order, want)
		}
	}
	if g.Agents[1].Status != StatusWaiting {
		t.Fatalf("empty status should default to waiting: %+v", g.Agents[1])
	}
	if g.Agents[2].Status != StatusCompleted {
		t.Fatalf("status not canonicalized: %+v", g.Agents[2])
	}
	if g.Version != 1 {
		t.Fatalf("version = %d, want 1", g.Version)
	}
}

func TestValidateRejectsBadGraphs(t *testing.T) {
	cases := []struct {
		name string
		g    Snapshot
		want string
	}{
		{"no root", Snapshot{RootID: "", Agents: []Agent{{ID: "a", Status: StatusRunning}}}, "root"},
		{"root missing", Snapshot{RootID: "nope", Agents: []Agent{{ID: "a", ParentID: "nope", Status: StatusRunning}}}, "not in the snapshot"},
		{"duplicate id", Snapshot{RootID: "r", Agents: []Agent{{ID: "r", Status: StatusRunning}, {ID: "r", Status: StatusWaiting}}}, "duplicate"},
		{"bad status", Snapshot{RootID: "r", Agents: []Agent{{ID: "r", Status: "sleeping"}}}, "invalid status"},
		{"root has parent", Snapshot{RootID: "r", Agents: []Agent{{ID: "r", ParentID: "x", Status: StatusRunning}, {ID: "x", ParentID: "r", Status: StatusWaiting}}}, "must not have a parent"},
		{"child no parent", Snapshot{RootID: "r", Agents: []Agent{{ID: "r", Status: StatusRunning}, {ID: "c", Status: StatusWaiting}}}, "has no parent"},
		{"child unknown parent", Snapshot{RootID: "r", Agents: []Agent{{ID: "r", Status: StatusRunning}, {ID: "c", ParentID: "ghost", Status: StatusWaiting}}}, "unknown parent"},
		{"cycle", Snapshot{RootID: "r", Agents: []Agent{{ID: "r", Status: StatusRunning}, {ID: "a", ParentID: "b", Status: StatusWaiting}, {ID: "b", ParentID: "a", Status: StatusWaiting}}}, "cycle"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			g := tc.g
			err := g.Validate()
			if err == nil {
				t.Fatalf("expected an error")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not mention %q", err, tc.want)
			}
		})
	}
}

func TestNormalizeBoundsAgentsAndFields(t *testing.T) {
	agents := make([]Agent, 0, MaxAgents+5)
	for i := 0; i < MaxAgents+5; i++ {
		agents = append(agents, Agent{ID: fmt.Sprintf("a-%d", i), ParentID: "r"})
	}
	agents = append(agents, Agent{ID: "r"})
	g := &Snapshot{RootID: "r", Agents: agents}
	if err := g.Normalize(); err == nil || !strings.Contains(err.Error(), "too many agents") {
		t.Fatalf("an over-large graph should be rejected, got %v", err)
	}

	long := strings.Repeat("x", MaxSummaryRunes+10)
	g2 := &Snapshot{RootID: "r", Agents: []Agent{{ID: "r"}, {ID: "c", ParentID: "r", Summary: long}}}
	if err := g2.Normalize(); err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	if len([]rune(g2.Find("c").Summary)) != MaxSummaryRunes {
		t.Fatalf("summary not truncated: %d", len([]rune(g2.Find("c").Summary)))
	}
}

func TestSetStatusAndResumable(t *testing.T) {
	g := FromTeam("deep", "coordinator", "Coordinator", []Member{{ID: "recon"}})
	if err := g.Normalize(); err != nil {
		t.Fatal(err)
	}
	if !g.Resumable() {
		t.Fatal("a fresh graph is resumable")
	}
	if err := g.SetStatus("recon", StatusCompleted, "done"); err != nil {
		t.Fatalf("set: %v", err)
	}
	if err := g.SetStatus("coordinator", "COMPLETED", ""); err != nil {
		t.Fatalf("set: %v", err)
	}
	if err := g.SetStatus("ghost", StatusRunning, ""); err == nil {
		t.Fatal("setting an unknown agent should fail")
	}
	if err := g.SetStatus("recon", "sleeping", ""); err == nil {
		t.Fatal("setting an invalid status should fail")
	}
	if g.Resumable() {
		t.Fatalf("a fully terminal graph is not resumable: %+v", g.Agents)
	}
	if got := g.Find("recon"); got.Summary != "done" {
		t.Fatalf("summary not recorded: %+v", got)
	}
}

func TestTerminalAndBudgetPausedIsResumable(t *testing.T) {
	for _, s := range []Status{StatusRunning, StatusWaiting, StatusBudgetPaused} {
		if Terminal(s) {
			t.Errorf("%q should not be terminal", s)
		}
	}
	for _, s := range []Status{StatusCompleted, StatusStopped, StatusCrashed, StatusFailed} {
		if !Terminal(s) {
			t.Errorf("%q should be terminal", s)
		}
	}
	g := &Snapshot{RootID: "r", Agents: []Agent{{ID: "r", Status: StatusBudgetPaused}}}
	if !g.Resumable() {
		t.Fatal("a budget-paused graph is resumable")
	}
}
