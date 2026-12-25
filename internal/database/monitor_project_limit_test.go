package database

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"kestrel/internal/mcp"

	"go.uber.org/zap"
)

func TestGetToolExecutionsForProjectZeroLimitDoesNotTruncateAtMonitorPage(t *testing.T) {
	db, err := NewDB(filepath.Join(t.TempDir(), "project-limit.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	proj, err := db.CreateProject(&Project{Name: "Limit"})
	if err != nil {
		t.Fatal(err)
	}
	conv, err := db.CreateConversation("limit", ConversationCreateMeta{ProjectID: proj.ID})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for i := 0; i < 120; i++ {
		exec := &mcp.ToolExecution{
			ID:             fmt.Sprintf("exec-%03d", i),
			ToolName:       "http-framework-test",
			Arguments:      map[string]interface{}{"url": "http://127.0.0.1:3000/"},
			Status:         "completed",
			Result:         &mcp.ToolResult{Content: []mcp.Content{{Type: "text", Text: "ok"}}},
			StartTime:      now.Add(time.Duration(i) * time.Second),
			ConversationID: conv.ID,
		}
		if err := db.SaveToolExecution(exec); err != nil {
			t.Fatal(err)
		}
	}
	all, err := db.GetToolExecutionsForProject(proj.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 120 {
		t.Fatalf("limit 0 returned %d executions, want all 120", len(all))
	}
	page, err := db.GetToolExecutionsForProject(proj.ID, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(page) != 100 {
		t.Fatalf("explicit limit 100 returned %d, want 100", len(page))
	}
}
