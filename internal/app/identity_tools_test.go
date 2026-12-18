package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kestrel/internal/authsession"
	"kestrel/internal/config"
	"kestrel/internal/database"
	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"

	"go.uber.org/zap"
)

func newIdentityTestingEnv(t *testing.T, enabled bool, scopeJSON string, configure func(*config.Config), dir string) (*mcp.Server, context.Context, *database.DB, *database.Project) {
	t.Helper()
	db, err := database.NewDB(filepath.Join(t.TempDir(), "identity.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	proj, err := db.CreateProject(&database.Project{Name: "Identity", ScopeJSON: scopeJSON})
	if err != nil {
		t.Fatal(err)
	}
	conv, err := db.CreateConversation("identity", database.ConversationCreateMeta{ProjectID: proj.ID})
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.IdentityTesting.Enabled = enabled
	cfg.IdentityTesting.AllowPrivate = true
	cfg.IdentityTesting.TimeoutSeconds = 5
	cfg.IdentityTesting.MaxBodyBytes = 64 * 1024
	if configure != nil {
		configure(cfg)
	}
	server := mcp.NewServer(zap.NewNop())
	registerIdentityTestingTools(server, db, cfg, zap.NewNop())
	ctx := mcp.WithMCPConversationID(context.Background(), conv.ID)
	return server, ctx, db, proj
}

func TestIdentityTestingDisabledByDefault(t *testing.T) {
	server, _, _, _ := newIdentityTestingEnv(t, false, "", nil, t.TempDir())
	if server.ToolExists(builtin.ToolCompareIdentityAccess) {
		t.Fatal("compare_identity_access must not register when identity_testing.enabled is false")
	}
	server2 := mcp.NewServer(zap.NewNop())
	registerIdentityTestingTools(server2, nil, nil, zap.NewNop())
	if server2.ToolExists(builtin.ToolCompareIdentityAccess) {
		t.Fatal("identity testing tool registered with nil db/config")
	}
}

func TestIdentityTestingCompareWithSavedSessionAndHeaders(t *testing.T) {
	fixture := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Header.Get("Authorization") == "Bearer admin-token":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"object":"record","owner":"admin"}`))
		case strings.Contains(r.Header.Get("Cookie"), "session=viewer-cookie"):
			http.Error(w, "forbidden", http.StatusForbidden)
		default:
			http.Error(w, "unauthorized", http.StatusUnauthorized)
		}
	}))
	t.Cleanup(fixture.Close)

	dir := t.TempDir()
	sessionPath := filepath.Join(dir, "viewer.json")
	if err := authsession.Save(sessionPath, &authsession.Session{
		Version:   authsession.SessionVersion,
		CreatedAt: time.Now().UTC(),
		LoginURL:  fixture.URL + "/login",
		Cookies:   []authsession.SavedCookie{{Name: "session", Value: "viewer-cookie", Domain: "127.0.0.1", Path: "/"}},
	}); err != nil {
		t.Fatal(err)
	}
	scope := fmt.Sprintf(`{"targets":[%q],"exclude":[]}`, fixture.URL)
	server, ctx, _, proj := newIdentityTestingEnv(t, true, scope, func(cfg *config.Config) {
		cfg.IdentityTesting.Profiles = map[string]config.IdentityProfileConfig{
			"admin":  {Headers: map[string]string{"Authorization": "Bearer admin-token"}},
			"viewer": {SessionFile: sessionPath},
		}
	}, dir)
	if !server.ToolExists(builtin.ToolCompareIdentityAccess) {
		t.Fatal("compare_identity_access not registered when enabled")
	}

	result, _, err := server.CallTool(ctx, builtin.ToolCompareIdentityAccess, map[string]interface{}{
		"url":        fixture.URL + "/records/1?token=query-secret",
		"identities": []interface{}{"admin", "viewer", "anonymous"},
	})
	if err != nil || result == nil || result.IsError {
		t.Fatalf("compare result=%#v err=%v text=%s", result, err, toolResultText(result))
	}
	text := toolResultText(result)
	for _, secret := range []string{"admin-token", "viewer-cookie", "query-secret"} {
		if strings.Contains(text, secret) {
			t.Fatalf("tool output leaked credential %q: %s", secret, text)
		}
	}
	var out struct {
		ProjectID  string `json:"project_id"`
		Method     string `json:"method"`
		Identities []struct {
			Identity   string `json:"identity"`
			StatusCode int    `json:"status_code"`
		} `json:"identities"`
		Comparison struct {
			Observation       string   `json:"observation"`
			SuccessIdentities []string `json:"success_identities"`
		} `json:"comparison"`
	}
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("decode output: %v\n%s", err, text)
	}
	if out.ProjectID != proj.ID || out.Method != http.MethodGet {
		t.Fatalf("unexpected summary: %+v", out)
	}
	if len(out.Identities) != 3 || out.Identities[0].StatusCode != 200 ||
		out.Identities[1].StatusCode != 403 || out.Identities[2].StatusCode != 401 {
		t.Fatalf("unexpected identity observations: %+v", out.Identities)
	}
	if out.Comparison.Observation != "success_differs" ||
		len(out.Comparison.SuccessIdentities) != 1 || out.Comparison.SuccessIdentities[0] != "admin" {
		t.Fatalf("unexpected comparison: %+v", out.Comparison)
	}
}

func TestIdentityTestingRejectsUnknownAndReadOnlyMethods(t *testing.T) {
	fixture := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(fixture.Close)
	scope := fmt.Sprintf(`{"targets":[%q],"exclude":[]}`, fixture.URL)
	server, ctx, _, _ := newIdentityTestingEnv(t, true, scope, func(cfg *config.Config) {
		cfg.IdentityTesting.Profiles = map[string]config.IdentityProfileConfig{
			"admin": {Headers: map[string]string{"Authorization": "Bearer token"}},
		}
	}, t.TempDir())

	cases := []struct {
		name string
		args map[string]interface{}
		want string
	}{
		{
			name: "unknown identity",
			args: map[string]interface{}{"url": fixture.URL, "identities": []interface{}{"admin", "ghost"}},
			want: "not configured",
		},
		{
			name: "reserved anonymous configured",
			args: map[string]interface{}{"url": fixture.URL, "identities": []interface{}{"admin", "anonymous"}},
			want: "reserved",
		},
		{
			name: "single identity",
			args: map[string]interface{}{"url": fixture.URL, "identities": []interface{}{"admin"}},
			want: "at least two identities",
		},
		{
			name: "write method",
			args: map[string]interface{}{"url": fixture.URL, "method": "POST", "identities": []interface{}{"admin", "anonymous"}},
			want: "read-only",
		},
	}
	// Configure an "anonymous" profile only for the reserved-name case.
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "reserved anonymous configured" {
				server2, ctx2, _, _ := newIdentityTestingEnv(t, true, scope, func(cfg *config.Config) {
					cfg.IdentityTesting.Profiles = map[string]config.IdentityProfileConfig{
						"admin":     {Headers: map[string]string{"Authorization": "Bearer token"}},
						"anonymous": {Headers: map[string]string{"X-Anon": "yes"}},
					}
				}, t.TempDir())
				result, _, err := server2.CallTool(ctx2, builtin.ToolCompareIdentityAccess, tc.args)
				if err != nil || result == nil || !result.IsError || !strings.Contains(toolResultText(result), tc.want) {
					t.Fatalf("reserved name result=%v err=%v text=%s", result, err, toolResultText(result))
				}
				return
			}
			result, _, err := server.CallTool(ctx, builtin.ToolCompareIdentityAccess, tc.args)
			if err != nil || result == nil || !result.IsError || !strings.Contains(toolResultText(result), tc.want) {
				t.Fatalf("result=%v err=%v text=%s", result, err, toolResultText(result))
			}
		})
	}
}
