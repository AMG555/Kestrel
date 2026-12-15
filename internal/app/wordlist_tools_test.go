package app

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"
	"kestrel/internal/wordlist"

	"go.uber.org/zap"
)

func newWordlistToolEnv(t *testing.T, enabled bool, dir string) *mcp.Server {
	t.Helper()
	server := mcp.NewServer(zap.NewNop())
	registerWordlistTools(server, wordlist.NewLibrary(enabled, dir), zap.NewNop())
	return server
}

func TestWordlistToolsDisabledSayWhy(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "wordlists")
	server := newWordlistToolEnv(t, false, dir)
	ctx := context.Background()

	result, _, err := server.CallTool(ctx, builtin.ToolWordlistList, nil)
	if err != nil || result == nil || result.IsError {
		t.Fatalf("list result=%#v err=%v", result, err)
	}
	text := toolResultText(result)
	if !strings.Contains(text, `"enabled": false`) || !strings.Contains(text, "disabled") {
		t.Fatalf("disabled list does not explain itself: %s", text)
	}
	if strings.Contains(text, `"path"`) {
		t.Fatalf("disabled list reported a path: %s", text)
	}

	result, _, err = server.CallTool(ctx, builtin.ToolWordlistGet, map[string]interface{}{"name": "paths-common"})
	if err != nil {
		t.Fatalf("get err = %v", err)
	}
	if result == nil || !result.IsError || !strings.Contains(toolResultText(result), "disabled") {
		t.Fatalf("disabled get = %#v", result)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("disabled tools created %q", dir)
	}
}

func TestWordlistToolsListAndSample(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "wordlists")
	server := newWordlistToolEnv(t, true, dir)
	ctx := context.Background()

	result, _, err := server.CallTool(ctx, builtin.ToolWordlistList, nil)
	if err != nil || result == nil || result.IsError {
		t.Fatalf("list result=%#v err=%v", result, err)
	}
	var listed struct {
		Enabled bool `json:"enabled"`
		Count   int  `json:"count"`
		Lists   []struct {
			Name    string `json:"name"`
			Path    string `json:"path"`
			Entries int    `json:"entries"`
		} `json:"lists"`
	}
	if err := json.Unmarshal([]byte(toolResultText(result)), &listed); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	if !listed.Enabled || listed.Count == 0 || len(listed.Lists) != listed.Count {
		t.Fatalf("listed = %+v", listed)
	}
	for _, list := range listed.Lists {
		if list.Path == "" || list.Entries == 0 {
			t.Fatalf("list %q is incomplete: %+v", list.Name, list)
		}
		if _, err := os.Stat(list.Path); err != nil {
			t.Fatalf("linked %q path is not installed: %v", list.Name, err)
		}
	}

	result, _, err = server.CallTool(ctx, builtin.ToolWordlistGet, map[string]interface{}{
		"name": "paths-common", "query": "admin", "limit": float64(3),
	})
	if err != nil || result == nil || result.IsError {
		t.Fatalf("get result=%#v err=%v", result, err)
	}
	var sampled struct {
		Name     string   `json:"name"`
		Entries  []string `json:"entries"`
		Returned int      `json:"returned"`
	}
	if err := json.Unmarshal([]byte(toolResultText(result)), &sampled); err != nil {
		t.Fatalf("decode get: %v", err)
	}
	if sampled.Name != "paths-common" || sampled.Returned == 0 || len(sampled.Entries) > 3 {
		t.Fatalf("sampled = %+v", sampled)
	}
	for _, entry := range sampled.Entries {
		if !strings.Contains(strings.ToLower(entry), "admin") {
			t.Fatalf("get returned %q for query admin", entry)
		}
	}

	// An unknown name and a missing name are mistakes, not empty results.
	result, _, err = server.CallTool(ctx, builtin.ToolWordlistGet, map[string]interface{}{"name": "nope"})
	if err != nil || result == nil || !result.IsError || !strings.Contains(toolResultText(result), "unknown") {
		t.Fatalf("unknown name = %#v err=%v", result, err)
	}
	result, _, err = server.CallTool(ctx, builtin.ToolWordlistGet, nil)
	if err != nil || result == nil || !result.IsError || !strings.Contains(toolResultText(result), "name is required") {
		t.Fatalf("missing name = %#v err=%v", result, err)
	}
}
