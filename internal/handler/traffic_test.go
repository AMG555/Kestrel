package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kestrel/internal/database"
	"kestrel/internal/traffic"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

func newTrafficHandlerRouter(t *testing.T, enabled bool) (*gin.Engine, *database.TrafficStore) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	db, err := database.NewDB(filepath.Join(t.TempDir(), "traffic-handler.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })

	store := database.NewTrafficStore(db, 0)
	h := NewTrafficHandler(store, enabled, zap.NewNop())

	router := gin.New()
	router.GET("/traffic", h.List)
	router.GET("/traffic/export", h.Export)
	router.GET("/traffic/:id", h.Get)
	router.DELETE("/traffic", h.Clear)
	router.DELETE("/traffic/:id", h.Delete)
	router.POST("/traffic/:id/replay", h.Replay)
	return router, store
}

func seedTrafficExchange(t *testing.T, store *database.TrafficStore, id string) {
	t.Helper()
	if err := store.Record(t.Context(), &traffic.Exchange{
		ID:              id,
		CreatedAt:       time.Now().UTC().Truncate(time.Second),
		Method:          http.MethodGet,
		URL:             "https://example.test/" + id,
		Host:            "example.test",
		Scheme:          "https",
		Status:          http.StatusOK,
		ResponseBody:    "recorded",
		ResponseBodySHA: traffic.BodySHA256("recorded"),
		Source:          "probe",
	}); err != nil {
		t.Fatalf("seed %s: %v", id, err)
	}
}

func TestTrafficHandlerListAndGet(t *testing.T) {
	router, store := newTrafficHandlerRouter(t, true)
	seedTrafficExchange(t, store, "ex-1")

	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/traffic?host=example.test", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("list status %d: %s", response.Code, response.Body.String())
	}
	var listing struct {
		Enabled   bool                `json:"enabled"`
		Count     int                 `json:"count"`
		Exchanges []*traffic.Exchange `json:"exchanges"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &listing); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	if !listing.Enabled {
		t.Fatal("enabled should be reported from the handler")
	}
	if listing.Count != 1 || len(listing.Exchanges) != 1 || listing.Exchanges[0].ID != "ex-1" {
		t.Fatalf("listing = %+v", listing)
	}

	response = httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/traffic/ex-1", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("get status %d: %s", response.Code, response.Body.String())
	}
	var got traffic.Exchange
	if err := json.Unmarshal(response.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode get: %v", err)
	}
	if got.ID != "ex-1" || got.ResponseBody != "recorded" {
		t.Fatalf("got = %+v", got)
	}

	response = httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/traffic/missing", nil))
	if response.Code != http.StatusNotFound {
		t.Fatalf("missing id status = %d, want 404", response.Code)
	}
}

func TestTrafficHandlerDeleteAndClear(t *testing.T) {
	router, store := newTrafficHandlerRouter(t, false)
	seedTrafficExchange(t, store, "ex-1")
	seedTrafficExchange(t, store, "ex-2")

	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodDelete, "/traffic/ex-1", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("delete status %d: %s", response.Code, response.Body.String())
	}
	if _, ok, _ := store.Get(t.Context(), "ex-1"); ok {
		t.Fatal("exchange was not deleted")
	}

	response = httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodDelete, "/traffic/ex-1", nil))
	if response.Code != http.StatusNotFound {
		t.Fatalf("second delete status = %d, want 404", response.Code)
	}

	response = httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodDelete, "/traffic", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("clear status %d: %s", response.Code, response.Body.String())
	}
	if n, _ := store.Count(t.Context()); n != 0 {
		t.Fatalf("store not empty after clear: %d", n)
	}
}

func TestTrafficHandlerExportHAR(t *testing.T) {
	router, store := newTrafficHandlerRouter(t, true)
	seedTrafficExchange(t, store, "ex-1")

	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/traffic/export", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("export status %d: %s", response.Code, response.Body.String())
	}
	if cd := response.Header().Get("Content-Disposition"); !strings.Contains(cd, ".har") {
		t.Fatalf("Content-Disposition = %q", cd)
	}
	var doc struct {
		Log struct {
			Version string `json:"version"`
			Entries []struct {
				Request struct {
					URL string `json:"url"`
				} `json:"request"`
			} `json:"entries"`
		} `json:"log"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &doc); err != nil {
		t.Fatalf("HAR is not valid JSON: %v", err)
	}
	if doc.Log.Version != traffic.HARVersion {
		t.Fatalf("HAR version = %q", doc.Log.Version)
	}
	if len(doc.Log.Entries) != 1 || !strings.Contains(doc.Log.Entries[0].Request.URL, "ex-1") {
		t.Fatalf("entries = %+v", doc.Log.Entries)
	}
}

func TestTrafficHandlerReplayReissues(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte("live"))
	}))
	defer target.Close()

	router, store := newTrafficHandlerRouter(t, true)
	if err := store.Record(t.Context(), &traffic.Exchange{
		ID:        "orig-1",
		CreatedAt: time.Now().UTC(),
		Method:    http.MethodGet,
		URL:       target.URL + "/again",
		Host:      "127.0.0.1",
		Scheme:    "http",
	}); err != nil {
		t.Fatal(err)
	}

	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/traffic/orig-1/replay", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("replay status %d: %s", response.Code, response.Body.String())
	}
	var replayed traffic.Exchange
	if err := json.Unmarshal(response.Body.Bytes(), &replayed); err != nil {
		t.Fatalf("decode replay: %v", err)
	}
	if replayed.ReplayedFrom != "orig-1" {
		t.Fatalf("replayed_from = %q", replayed.ReplayedFrom)
	}
	if replayed.Status != http.StatusAccepted || replayed.ResponseBody != "live" {
		t.Fatalf("replay result = %+v", replayed)
	}
	if n, _ := store.Count(t.Context()); n != 2 {
		t.Fatalf("replay was not persisted: count = %d", n)
	}

	response = httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/traffic/absent/replay", nil))
	if response.Code != http.StatusNotFound {
		t.Fatalf("replay of absent id = %d, want 404", response.Code)
	}
}

func TestTrafficHandlerUnavailableStore(t *testing.T) {
	gin.SetMode(gin.TestMode)
	h := NewTrafficHandler(nil, false, zap.NewNop())
	router := gin.New()
	router.GET("/traffic", h.List)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/traffic", nil))
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", response.Code)
	}
}

func TestTrafficHandlerListFilterQuery(t *testing.T) {
	router, store := newTrafficHandlerRouter(t, true)
	seedTrafficExchange(t, store, "ex-1")

	q := url.Values{}
	q.Set("status", "200")
	q.Set("url_contains", "ex-1")
	q.Set("limit", "10")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/traffic?"+q.Encode(), nil))
	if response.Code != http.StatusOK {
		t.Fatalf("status %d: %s", response.Code, response.Body.String())
	}
	var listing struct {
		Count int `json:"count"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &listing); err != nil {
		t.Fatal(err)
	}
	if listing.Count != 1 {
		t.Fatalf("filtered count = %d", listing.Count)
	}
}

func newTrafficIngestRouter(t *testing.T, ingestEnabled bool, max int) (*gin.Engine, *database.TrafficStore) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	db, err := database.NewDB(filepath.Join(t.TempDir(), "traffic-ingest.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	store := database.NewTrafficStore(db, max)
	h := NewTrafficHandler(store, false, zap.NewNop())
	h.SetIngestEnabled(ingestEnabled)
	router := gin.New()
	router.POST("/traffic/ingest", h.Ingest)
	router.GET("/traffic", h.List)
	return router, store
}

func TestTrafficHandlerIngestDisabledByDefault(t *testing.T) {
	router, store := newTrafficIngestRouter(t, false, 0)
	body := `{"source":"browser","exchanges":[{"method":"GET","url":"https://example.test/"}]}`
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/traffic/ingest", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403: %s", response.Code, response.Body.String())
	}
	if n, _ := store.Count(t.Context()); n != 0 {
		t.Fatalf("store count = %d, want 0", n)
	}
}

func TestTrafficHandlerIngestStoresRedactedClippedBatch(t *testing.T) {
	router, store := newTrafficIngestRouter(t, true, 0)
	longBody := strings.Repeat("b", traffic.MaxIngestBodyBytes+25)
	payload := map[string]interface{}{
		"source": "browser",
		"exchanges": []map[string]interface{}{
			{
				"method":          "GET",
				"url":             "https://operator:secret@example.test/path?token=abc&keep=1",
				"status":          200,
				"duration_ms":     42,
				"request_headers": map[string]interface{}{"Authorization": "Bearer hidden", "X-Keep": []string{"1", "2"}},
				"request_body":    longBody,
				"response_body":   "hello",
			},
			{
				"method": "POST",
				"url":    "https://api.example.test/submit",
				"status": 500,
				"error":  "upstream failed",
			},
		},
	}
	raw, _ := json.Marshal(payload)
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/traffic/ingest", strings.NewReader(string(raw)))
	request.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", response.Code, response.Body.String())
	}
	var result struct {
		Ingested  int      `json:"ingested"`
		Source    string   `json:"source"`
		IDs       []string `json:"ids"`
		Truncated int      `json:"truncated"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.Ingested != 2 || result.Source != "browser" || len(result.IDs) != 2 || result.Truncated != 1 {
		t.Fatalf("ingest response = %+v", result)
	}
	exchanges, err := store.List(t.Context(), traffic.Filter{Source: "browser"})
	if err != nil {
		t.Fatal(err)
	}
	if len(exchanges) != 2 {
		t.Fatalf("stored count = %d", len(exchanges))
	}
	var first *traffic.Exchange
	for _, ex := range exchanges {
		if ex.ID == result.IDs[0] {
			first = ex
			break
		}
	}
	if first == nil {
		t.Fatal("first ingested exchange not found")
	}
	if strings.Contains(first.URL, "secret") || strings.Contains(first.URL, "abc") {
		t.Fatalf("stored URL not redacted: %q", first.URL)
	}
	if first.RequestHeaders.Get("Authorization") != traffic.Redacted {
		t.Fatalf("authorization stored as %q", first.RequestHeaders.Get("Authorization"))
	}
	if len(first.RequestBody) != traffic.MaxIngestBodyBytes || first.RequestBodySize != int64(len(longBody)) {
		t.Fatalf("stored body len=%d size=%d", len(first.RequestBody), first.RequestBodySize)
	}
	if first.Host != "example.test" || first.CreatedAt.IsZero() {
		t.Fatalf("derived fields wrong: host=%q created=%v", first.Host, first.CreatedAt)
	}
}

func TestTrafficHandlerIngestRejectsBadBatchAtomically(t *testing.T) {
	router, store := newTrafficIngestRouter(t, true, 0)
	payload := `{"source":"browser","exchanges":[{"method":"GET","url":"https://example.test/ok"},{"method":"GET","url":"file:///etc/passwd"}]}`
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/traffic/ingest", strings.NewReader(payload))
	router.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("status = %d: %s", response.Code, response.Body.String())
	}
	if n, _ := store.Count(t.Context()); n != 0 {
		t.Fatalf("partial batch was stored: count = %d", n)
	}
}

func TestTrafficHandlerIngestRequestSizeLimit(t *testing.T) {
	router, store := newTrafficIngestRouter(t, true, 0)
	oversize := `{"source":"browser","exchanges":[{"method":"GET","url":"https://example.test/","request_body":"` + strings.Repeat("x", traffic.MaxIngestRequestBytes+512) + `"}]}`
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/traffic/ingest", strings.NewReader(oversize))
	router.ServeHTTP(response, request)
	if response.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413: %s", response.Code, response.Body.String())
	}
	if n, _ := store.Count(t.Context()); n != 0 {
		t.Fatalf("oversize payload stored: count = %d", n)
	}
}

func TestTrafficHandlerIngestTrimsToStoreCap(t *testing.T) {
	router, store := newTrafficIngestRouter(t, true, 2)
	for i := 0; i < 3; i++ {
		payload := `{"source":"browser","exchanges":[{"method":"GET","url":"https://example.test/` + string(rune('a'+i)) + `"}]}`
		response := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodPost, "/traffic/ingest", strings.NewReader(payload))
		router.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("request %d status = %d: %s", i, response.Code, response.Body.String())
		}
	}
	if n, _ := store.Count(t.Context()); n != 2 {
		t.Fatalf("store count = %d, want 2", n)
	}
}
