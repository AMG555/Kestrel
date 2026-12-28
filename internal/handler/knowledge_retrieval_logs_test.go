package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
	"kestrel/internal/database"
	"kestrel/internal/knowledge"
	"kestrel/internal/security"
)

func TestKnowledgeRetrievalLogsScopeToAccessibleConversations(t *testing.T) {
	gin.SetMode(gin.TestMode)
	sessionDB, err := database.NewDB(filepath.Join(t.TempDir(), "knowledge-rbac-session.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer sessionDB.Close()

	// Keep retrieval logs in a separate knowledge database to prove the
	// authorization filter does not assume both tables share one connection.
	knowledgeDB, err := database.NewKnowledgeDB(filepath.Join(t.TempDir(), "knowledge-rbac-logs.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer knowledgeDB.Close()

	u1, err := sessionDB.CreateRBACUser("retrieval-u1", "Retrieval U1", "hash", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	u2, err := sessionDB.CreateRBACUser("retrieval-u2", "Retrieval U2", "hash", true, nil)
	if err != nil {
		t.Fatal(err)
	}

	pShared, err := sessionDB.CreateProject(&database.Project{Name: "shared-project"})
	if err != nil {
		t.Fatal(err)
	}
	if err := sessionDB.SetResourceOwner("project", pShared.ID, u1.ID); err != nil {
		t.Fatal(err)
	}
	if err := sessionDB.AssignResourceToUser(u1.ID, "project", pShared.ID); err != nil {
		t.Fatal(err)
	}

	cOwn, err := sessionDB.CreateConversation("owned", database.ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	if err := sessionDB.SetResourceOwner("conversation", cOwn.ID, u1.ID); err != nil {
		t.Fatal(err)
	}
	if err := sessionDB.AssignResourceToUser(u1.ID, "conversation", cOwn.ID); err != nil {
		t.Fatal(err)
	}
	cAssigned, err := sessionDB.CreateConversation("assigned", database.ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	if err := sessionDB.SetResourceOwner("conversation", cAssigned.ID, u2.ID); err != nil {
		t.Fatal(err)
	}
	if err := sessionDB.AssignResourceToUser(u1.ID, "conversation", cAssigned.ID); err != nil {
		t.Fatal(err)
	}
	cProject, err := sessionDB.CreateConversation("project-inherited", database.ConversationCreateMeta{ProjectID: pShared.ID})
	if err != nil {
		t.Fatal(err)
	}
	cForeign, err := sessionDB.CreateConversation("foreign", database.ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	if err := sessionDB.SetResourceOwner("conversation", cForeign.ID, u2.ID); err != nil {
		t.Fatal(err)
	}

	ownedMsg, err := sessionDB.AddMessage(cOwn.ID, "user", "owned question", nil)
	if err != nil {
		t.Fatal(err)
	}
	foreignMsg, err := sessionDB.AddMessage(cForeign.ID, "user", "foreign question", nil)
	if err != nil {
		t.Fatal(err)
	}

	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	seedLog := func(id, conversationID, messageID, query string, at time.Time) {
		t.Helper()
		if _, err := knowledgeDB.Exec(
			"INSERT INTO knowledge_retrieval_logs (id, conversation_id, message_id, query, risk_type, retrieved_items, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
			id, conversationID, messageID, query, "", "[]", at,
		); err != nil {
			t.Fatalf("seed retrieval log %s: %v", id, err)
		}
	}
	seedLog("log-own", cOwn.ID, ownedMsg.ID, "owned", base.Add(time.Minute))
	seedLog("log-assigned", cAssigned.ID, "", "assigned", base.Add(2*time.Minute))
	seedLog("log-project", cProject.ID, "", "project", base.Add(3*time.Minute))
	seedLog("log-foreign", cForeign.ID, foreignMsg.ID, "foreign", base.Add(4*time.Minute))
	seedLog("log-orphan", "deleted-conversation", "", "orphan", base.Add(5*time.Minute))
	seedLog("log-empty", "", "", "empty", base.Add(6*time.Minute))

	handler := NewKnowledgeHandler(knowledge.NewManager(knowledgeDB.DB, t.TempDir(), zap.NewNop()), nil, nil, sessionDB, zap.NewNop())

	request := func(session *security.Session, query string) *httptest.ResponseRecorder {
		t.Helper()
		router := gin.New()
		router.Use(func(c *gin.Context) {
			if session != nil {
				c.Set(security.ContextSessionKey, *session)
			}
			c.Next()
		})
		router.GET("/api/knowledge/retrieval-logs", handler.GetRetrievalLogs)
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/knowledge/retrieval-logs"+query, nil)
		router.ServeHTTP(rec, req)
		return rec
	}
	logIDs := func(rec *httptest.ResponseRecorder) []string {
		t.Helper()
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, body %s", rec.Code, rec.Body.String())
		}
		var body struct {
			Logs []struct {
				ID string `json:"id"`
			} `json:"logs"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		ids := make([]string, 0, len(body.Logs))
		for _, log := range body.Logs {
			ids = append(ids, log.ID)
		}
		return ids
	}

	assigned := &security.Session{UserID: u1.ID, Scope: database.RBACScopeAssigned}
	wantVisible := []string{"log-project", "log-assigned", "log-own"}
	if got := logIDs(request(assigned, "")); !reflect.DeepEqual(got, wantVisible) {
		t.Fatalf("assigned logs = %v, want %v", got, wantVisible)
	}
	if got := logIDs(request(assigned, "?limit=1")); !reflect.DeepEqual(got, []string{"log-project"}) {
		t.Fatalf("assigned limit=1 logs = %v, want [log-project]", got)
	}
	if got := logIDs(request(assigned, "?conversationId="+cOwn.ID)); !reflect.DeepEqual(got, []string{"log-own"}) {
		t.Fatalf("assigned conversation filter = %v, want [log-own]", got)
	}
	if got := logIDs(request(assigned, "?messageId="+ownedMsg.ID)); !reflect.DeepEqual(got, []string{"log-own"}) {
		t.Fatalf("assigned message filter = %v, want [log-own]", got)
	}
	if got := logIDs(request(assigned, "?conversationId="+cProject.ID)); !reflect.DeepEqual(got, []string{"log-project"}) {
		t.Fatalf("assigned inherited project conversation filter = %v, want [log-project]", got)
	}

	all := &security.Session{UserID: "admin", Scope: database.RBACScopeAll}
	wantAll := []string{"log-empty", "log-orphan", "log-foreign", "log-project", "log-assigned", "log-own"}
	if got := logIDs(request(all, "")); !reflect.DeepEqual(got, wantAll) {
		t.Fatalf("all-scope logs = %v, want %v", got, wantAll)
	}

	permissionAll := &security.Session{
		UserID:           "auditor",
		Scope:            database.RBACScopeAssigned,
		PermissionScopes: map[string]string{"knowledge:read": database.RBACScopeAll},
	}
	if got := logIDs(request(permissionAll, "")); !reflect.DeepEqual(got, wantAll) {
		t.Fatalf("knowledge:read all-scope logs = %v, want %v", got, wantAll)
	}

	for _, tc := range []struct {
		name  string
		query string
	}{
		{name: "foreign conversation filter", query: "?conversationId=" + cForeign.ID},
		{name: "foreign message filter", query: "?messageId=" + foreignMsg.ID},
		{name: "own conversation with foreign message", query: "?conversationId=" + cOwn.ID + "&messageId=" + foreignMsg.ID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := request(assigned, tc.query)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want 403, body %s", rec.Code, rec.Body.String())
			}
		})
	}

	t.Run("missing session fails closed", func(t *testing.T) {
		rec := request(nil, "")
		if rec.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403, body %s", rec.Code, rec.Body.String())
		}
	})
}
