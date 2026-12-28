package handler

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
	"kestrel/internal/database"
)

func TestProjectTestObjectsEndpoints(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "testobjects.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	obj, err := db.RecordTestObject(&database.TestObject{
		ProjectID:  "proj-1",
		Kind:       "account",
		Identifier: "runner@example.com",
	})
	if err != nil {
		t.Fatal(err)
	}

	h := NewProjectHandler(db, zap.NewNop())
	r := gin.New()
	r.GET("/projects/:id/test-objects", h.ListTestObjects)
	r.PATCH("/projects/:id/test-objects/:objectId", h.UpdateTestObjectStatus)

	// List.
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/projects/proj-1/test-objects", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("list: %d %s", w.Code, w.Body.String())
	}
	var listResp struct {
		TestObjects []*database.TestObject `json:"test_objects"`
		Total       int                    `json:"total"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	if listResp.Total != 1 || len(listResp.TestObjects) != 1 {
		t.Fatalf("unexpected list response: %+v", listResp)
	}

	// Status filter excludes it once cleaned.
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/projects/proj-1/test-objects?status=active", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("active filter: %d", w.Code)
	}
	if err := json.Unmarshal(w.Body.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	if listResp.Total != 1 {
		t.Fatalf("active filter should include the object, got total=%d", listResp.Total)
	}

	// Patch to cleaned.
	w = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPatch, "/projects/proj-1/test-objects/"+obj.ID,
		bytes.NewBufferString(`{"status":"cleaned"}`))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("patch: %d %s", w.Code, w.Body.String())
	}
	var updated database.TestObject
	if err := json.Unmarshal(w.Body.Bytes(), &updated); err != nil {
		t.Fatal(err)
	}
	if updated.Status != database.TestObjectStatusCleaned {
		t.Fatalf("status = %q, want cleaned", updated.Status)
	}

	// Another project's test object cannot be mutated through this project path.
	foreign, err := db.RecordTestObject(&database.TestObject{
		ProjectID:  "proj-2",
		Kind:       "account",
		Identifier: "other@example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPatch, "/projects/proj-1/test-objects/"+foreign.ID,
		bytes.NewBufferString(`{"status":"cleaned"}`))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for cross-project object, got %d: %s", w.Code, w.Body.String())
	}
	saved, err := db.GetTestObject(foreign.ID)
	if err != nil {
		t.Fatal(err)
	}
	if saved.Status != database.TestObjectStatusActive {
		t.Fatalf("cross-project update mutated status to %q", saved.Status)
	}

	// Unknown id is a 404.
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPatch, "/projects/proj-1/test-objects/nope",
		bytes.NewBufferString(`{"status":"cleaned"}`))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown object, got %d", w.Code)
	}
}
