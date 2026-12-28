package handler

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
	"kestrel/internal/config"
)

func TestSkillsHandlerRejectsTraversalPaths(t *testing.T) {
	base := t.TempDir()
	skillsRoot := filepath.Join(base, "skills")
	if err := os.MkdirAll(filepath.Join(skillsRoot, "safe"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(skillsRoot, "safe", "SKILL.md"), []byte("---\nname: safe\ndescription: safe\n---\nbody\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(base, "config.yaml")
	if err := os.WriteFile(configPath, []byte("secret-config-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A parent SKILL.md makes the historical traversal reachable for the write path.
	if err := os.WriteFile(filepath.Join(base, "SKILL.md"), []byte("---\nname: parent\ndescription: parent\n---\nbody\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	h := NewSkillsHandler(&config.Config{SkillsDir: skillsRoot}, configPath, zap.NewNop())
	r := gin.New()
	r.GET("/skills/:name/file", h.GetSkillPackageFile)
	r.PUT("/skills/:name/file", h.PutSkillPackageFile)
	r.GET("/skills/:name/files", h.ListSkillPackageFiles)
	r.DELETE("/skills/:name", h.DeleteSkill)
	r.PUT("/skills/:name", h.UpdateSkill)

	// Read traversal: would have resolved skillsRoot/.. to config.yaml.
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/skills/../file?path=config.yaml", nil))
	if w.Code == http.StatusOK || strings.Contains(w.Body.String(), "secret-config-value") {
		t.Fatalf("read traversal leaked config: status=%d body=%s", w.Code, w.Body.String())
	}

	// List traversal.
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/skills/../files", nil))
	if w.Code == http.StatusOK {
		t.Fatalf("list traversal succeeded: %s", w.Body.String())
	}

	// Write traversal.
	body := `{"path":"config.yaml","content":"overwritten"}`
	req := httptest.NewRequest(http.MethodPut, "/skills/../file", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code == http.StatusOK {
		t.Fatalf("write traversal succeeded: %s", w.Body.String())
	}
	if got, err := os.ReadFile(configPath); err != nil || string(got) != "secret-config-value\n" {
		t.Fatalf("config file modified through traversal: %q %v", got, err)
	}

	// Delete traversal: would have attempted os.RemoveAll on the parent directory.
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodDelete, "/skills/..", nil))
	if w.Code == http.StatusOK {
		t.Fatalf("delete traversal succeeded: %s", w.Body.String())
	}
	if _, err := os.Stat(configPath); err != nil {
		t.Fatalf("parent directory was deleted: %v", err)
	}

	// Update traversal must not write a parent SKILL.md.
	updateBody := `{"description":"hijacked","content":"pwned"}`
	req = httptest.NewRequest(http.MethodPut, "/skills/..", bytes.NewBufferString(updateBody))
	req.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code == http.StatusOK {
		t.Fatalf("update traversal succeeded: %s", w.Body.String())
	}
	if got, err := os.ReadFile(filepath.Join(base, "SKILL.md")); err != nil || strings.Contains(string(got), "pwned") {
		t.Fatalf("parent SKILL.md modified through traversal: %q %v", got, err)
	}

	// Legitimate package read still works.
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/skills/safe/file?path=SKILL.md", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "name: safe") {
		t.Fatalf("legitimate read failed: %d %s", w.Code, w.Body.String())
	}
}
