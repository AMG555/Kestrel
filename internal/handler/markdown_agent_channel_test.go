package handler

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestMarkdownAgentChannelModelRoundTripCRUD(t *testing.T) {
	gin.SetMode(gin.TestMode)
	dir := t.TempDir()
	h := NewMarkdownAgentsHandler(dir)
	r := gin.New()
	r.GET("/agents", h.ListMarkdownAgents)
	r.POST("/agents", h.CreateMarkdownAgent)
	r.GET("/agents/:filename", h.GetMarkdownAgent)
	r.PUT("/agents/:filename", h.UpdateMarkdownAgent)

	send := func(method, path string, body any) *httptest.ResponseRecorder {
		var reader *bytes.Reader
		if body != nil {
			raw, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			reader = bytes.NewReader(raw)
		} else {
			reader = bytes.NewReader(nil)
		}
		w := httptest.NewRecorder()
		req := httptest.NewRequest(method, path, reader)
		req.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(w, req)
		return w
	}

	create := markdownAgentBody{
		Filename:    "recon.md",
		ID:          "recon",
		Name:        "Recon",
		Description: "Recon specialist",
		Instruction: "Enumerate the target.",
		Model:       " worker-model ",
		Effort:      " high ",
		Channel:     " worker-a ",
	}
	if w := send(http.MethodPost, "/agents", create); w.Code != http.StatusOK {
		t.Fatalf("create: %d %s", w.Code, w.Body.String())
	}
	raw, err := os.ReadFile(filepath.Join(dir, "recon.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"model: worker-model", "effort: high", "channel: worker-a"} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("created markdown missing %q:\n%s", want, raw)
		}
	}

	var got struct {
		Model   string `json:"model"`
		Effort  string `json:"effort"`
		Channel string `json:"channel"`
		Raw     string `json:"raw"`
	}
	w := send(http.MethodGet, "/agents/recon.md", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("get: %d %s", w.Code, w.Body.String())
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Model != "worker-model" || got.Effort != "high" || got.Channel != "worker-a" {
		t.Fatalf("get body = %+v", got)
	}
	if !strings.Contains(got.Raw, "channel: worker-a") {
		t.Fatalf("get raw missing channel:\n%s", got.Raw)
	}

	var listBody struct {
		Agents []struct {
			Filename string `json:"filename"`
			Model    string `json:"model"`
			Effort   string `json:"effort"`
			Channel  string `json:"channel"`
		} `json:"agents"`
	}
	w = send(http.MethodGet, "/agents", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("list: %d %s", w.Code, w.Body.String())
	}
	if err := json.Unmarshal(w.Body.Bytes(), &listBody); err != nil {
		t.Fatal(err)
	}
	if len(listBody.Agents) != 1 || listBody.Agents[0].Model != "worker-model" || listBody.Agents[0].Effort != "high" || listBody.Agents[0].Channel != "worker-a" {
		t.Fatalf("list body = %+v", listBody.Agents)
	}

	update := markdownAgentBody{
		Filename:    "recon.md",
		ID:          "recon",
		Name:        "Recon",
		Description: "Recon specialist",
		Instruction: "Enumerate the target carefully.",
		Model:       "",
		Effort:      "low",
		Channel:     "worker-b",
	}
	if w := send(http.MethodPut, "/agents/recon.md", update); w.Code != http.StatusOK {
		t.Fatalf("update: %d %s", w.Code, w.Body.String())
	}
	w = send(http.MethodGet, "/agents/recon.md", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("get after update: %d %s", w.Code, w.Body.String())
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Model != "" || got.Effort != "low" || got.Channel != "worker-b" {
		t.Fatalf("updated body = %+v", got)
	}
	if strings.Contains(got.Raw, "model:") {
		t.Fatalf("cleared model persisted in raw markdown:\n%s", got.Raw)
	}
}
