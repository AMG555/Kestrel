package handler

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"kestrel/internal/database"
	"kestrel/internal/security"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

func TestLoginDoesNotMaskInternalErrorsAsIncorrectPassword(t *testing.T) {
	gin.SetMode(gin.TestMode)
	h := NewAuthHandler(security.NewAuthManager(12), nil, "", zap.NewNop())
	r := gin.New()
	r.POST("/login", h.Login)

	body, _ := json.Marshal(map[string]string{"username": "admin", "password": "test-only-password"})
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/login", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)

	if w.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want %d; body=%s", w.Code, http.StatusInternalServerError, w.Body.String())
	}
	if bytes.Contains(w.Body.Bytes(), []byte("incorrect password")) {
		t.Fatalf("internal error masked as credential failure: %s", w.Body.String())
	}
}

func TestLoginInvalidPasswordStillReturnsUnauthorized(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db, err := database.NewDB(filepath.Join(t.TempDir(), "login.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	manager := security.NewAuthManager(12)
	if _, err := manager.AttachRBACStore(db); err != nil {
		t.Fatal(err)
	}
	h := NewAuthHandler(manager, nil, "", zap.NewNop())
	r := gin.New()
	r.POST("/login", h.Login)

	body, _ := json.Marshal(map[string]string{"username": "admin", "password": "wrong-password"})
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/login", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d; body=%s", w.Code, http.StatusUnauthorized, w.Body.String())
	}
	if !bytes.Contains(w.Body.Bytes(), []byte("incorrect password")) {
		t.Fatalf("unexpected body: %s", w.Body.String())
	}
}
