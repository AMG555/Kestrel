package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kestrel/internal/clierr"
	"kestrel/internal/config"
	"kestrel/internal/database"
	"kestrel/internal/inventoryconnector"
)

func companyTestConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg := &config.Config{}
	cfg.Database.Path = filepath.Join(t.TempDir(), "company-cli.db")
	return cfg
}

func companyTestProject(t *testing.T, cfg *config.Config, name string) *database.Project {
	t.Helper()
	var created *database.Project
	err := withCompanyDB(cfg, func(db *database.DB) error {
		p, err := db.CreateProject(&database.Project{Name: name})
		if err != nil {
			return err
		}
		created = p
		return nil
	})
	if err != nil {
		t.Fatalf("create project: %v", err)
	}
	return created
}

func companyTestRun(t *testing.T, cfg *config.Config, opts companyCommandOptions) (string, error) {
	t.Helper()
	var out bytes.Buffer
	err := runCompanyCommand(&out, opts, cfg)
	return out.String(), err
}

func TestRunCompanyLifecycleAndOverview(t *testing.T) {
	cfg := companyTestConfig(t)
	p1 := companyTestProject(t, cfg, "Portal")
	p2 := companyTestProject(t, cfg, "API")

	if _, err := companyTestRun(t, cfg, companyCommandOptions{Action: "create"}); err == nil || clierr.CodeOf(err) != clierr.CodeUsage {
		t.Fatalf("create without name: want usage, got %v", err)
	}
	out, err := companyTestRun(t, cfg, companyCommandOptions{Action: "create", Name: "Acme Labs", Description: "primary", JSON: true})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	var company database.Company
	if err := json.Unmarshal([]byte(out), &company); err != nil {
		t.Fatalf("decode created: %v (%s)", err, out)
	}
	if company.ID == "" || company.Slug != "acme-labs" {
		t.Fatalf("created company = %+v", company)
	}
	if _, err := companyTestRun(t, cfg, companyCommandOptions{Action: "create", Name: "Dup", Slug: "acme-labs"}); err == nil || clierr.CodeOf(err) != clierr.CodeUsage {
		t.Fatalf("duplicate slug: want usage, got %v", err)
	}

	// List in text and JSON.
	out, err = companyTestRun(t, cfg, companyCommandOptions{Action: "list", Query: "acme"})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if !strings.Contains(out, "Acme Labs") || !strings.Contains(out, "projects=0") {
		t.Fatalf("list output = %q", out)
	}
	out, err = companyTestRun(t, cfg, companyCommandOptions{Action: "list", JSON: true, Limit: 10})
	if err != nil {
		t.Fatalf("list json: %v", err)
	}
	var list struct {
		Companies []database.Company `json:"companies"`
		Total     int                `json:"total"`
	}
	if err := json.Unmarshal([]byte(out), &list); err != nil || list.Total != 1 || len(list.Companies) != 1 {
		t.Fatalf("list json = %+v, %v", list, err)
	}

	// Update by slug.
	out, err = companyTestRun(t, cfg, companyCommandOptions{Action: "update", Args: []string{"acme-labs"}, Name: "Acme Holdings", JSON: true})
	if err != nil {
		t.Fatalf("update: %v", err)
	}
	var updated database.Company
	if err := json.Unmarshal([]byte(out), &updated); err != nil || updated.Name != "Acme Holdings" {
		t.Fatalf("updated = %+v, %v", updated, err)
	}

	// Attach both projects, check idempotency and errors.
	out, err = companyTestRun(t, cfg, companyCommandOptions{Action: "attach", Args: []string{"acme-labs", p1.ID}, JSON: true})
	if err != nil || !strings.Contains(out, `"attached": true`) {
		t.Fatalf("attach p1: %q, %v", out, err)
	}
	out, err = companyTestRun(t, cfg, companyCommandOptions{Action: "attach", Args: []string{company.ID, p2.ID}})
	if err != nil || !strings.Contains(out, "Attached project") {
		t.Fatalf("attach p2: %q, %v", out, err)
	}
	out, err = companyTestRun(t, cfg, companyCommandOptions{Action: "attach", Args: []string{company.ID, p2.ID}})
	if err != nil || !strings.Contains(out, "already attached") {
		t.Fatalf("idempotent attach: %q, %v", out, err)
	}
	if _, err := companyTestRun(t, cfg, companyCommandOptions{Action: "attach", Args: []string{company.ID}}); err == nil || clierr.CodeOf(err) != clierr.CodeUsage {
		t.Fatalf("attach missing project: want usage, got %v", err)
	}
	if _, err := companyTestRun(t, cfg, companyCommandOptions{Action: "attach", Args: []string{company.ID, "missing-project"}}); err == nil || clierr.CodeOf(err) != clierr.CodeNotFound {
		t.Fatalf("attach missing project id: want not_found, got %v", err)
	}

	// Add an asset and vulnerability to p1 so overview counts are exercised.
	err = withCompanyDB(cfg, func(db *database.DB) error {
		if _, err := db.UpsertAssets([]*database.Asset{{ProjectID: p1.ID, Host: "portal.example.test", Port: 443}}, "", true); err != nil {
			return err
		}
		_, err := db.CreateVulnerability(&database.Vulnerability{Title: "Finding", Severity: "high", ProjectID: p1.ID})
		return err
	})
	if err != nil {
		t.Fatalf("seed overview data: %v", err)
	}

	out, err = companyTestRun(t, cfg, companyCommandOptions{Action: "show", Args: []string{"acme-labs"}, JSON: true})
	if err != nil {
		t.Fatalf("show: %v", err)
	}
	var shown database.Company
	if err := json.Unmarshal([]byte(out), &shown); err != nil || shown.ProjectCount != 2 {
		t.Fatalf("shown = %+v, %v", shown, err)
	}
	out, err = companyTestRun(t, cfg, companyCommandOptions{Action: "overview", Args: []string{company.ID}, JSON: true})
	if err != nil {
		t.Fatalf("overview: %v", err)
	}
	var overview database.CompanyOverview
	if err := json.Unmarshal([]byte(out), &overview); err != nil {
		t.Fatalf("decode overview: %v (%s)", err, out)
	}
	if overview.ProjectCount != 2 || overview.AssetCount != 1 || overview.VulnerabilityCount != 1 {
		t.Fatalf("overview counts = projects %d assets %d vulns %d", overview.ProjectCount, overview.AssetCount, overview.VulnerabilityCount)
	}
	if len(overview.Projects) != 2 {
		t.Fatalf("overview projects = %+v", overview.Projects)
	}
	out, err = companyTestRun(t, cfg, companyCommandOptions{Action: "overview", Args: []string{company.ID}})
	if err != nil || !strings.Contains(out, "projects: 2") || !strings.Contains(out, "assets: 1") || !strings.Contains(out, "vulnerabilities: 1") {
		t.Fatalf("overview text = %q, %v", out, err)
	}

	// Attaching the same project to a second company is rejected.
	second, err := companyTestRun(t, cfg, companyCommandOptions{Action: "create", Name: "Second Co", JSON: true})
	if err != nil {
		t.Fatalf("create second: %v", err)
	}
	var secondCompany database.Company
	if err := json.Unmarshal([]byte(second), &secondCompany); err != nil {
		t.Fatal(err)
	}
	if _, err := companyTestRun(t, cfg, companyCommandOptions{Action: "attach", Args: []string{secondCompany.ID, p1.ID}}); err == nil {
		t.Fatalf("attach to second company succeeded: %v", err)
	}
	if _, err := companyTestRun(t, cfg, companyCommandOptions{Action: "attach", Args: []string{secondCompany.ID, p1.ID}, JSON: true}); err == nil || clierr.CodeOf(err) != clierr.CodeUsage {
		t.Fatalf("attach to second company JSON error = %v", err)
	}

	// Detach p1; project must remain.
	out, err = companyTestRun(t, cfg, companyCommandOptions{Action: "detach", Args: []string{company.ID, p1.ID}, JSON: true})
	if err != nil || !strings.Contains(out, `"detached": true`) {
		t.Fatalf("detach: %q, %v", out, err)
	}
	out, err = companyTestRun(t, cfg, companyCommandOptions{Action: "detach", Args: []string{company.ID, p1.ID}})
	if err != nil || !strings.Contains(out, "was not attached") {
		t.Fatalf("idempotent detach: %q, %v", out, err)
	}
	err = withCompanyDB(cfg, func(db *database.DB) error {
		_, err := db.GetProject(p1.ID)
		return err
	})
	if err != nil {
		t.Fatalf("project removed by detach: %v", err)
	}

	// Delete company keeps projects.
	out, err = companyTestRun(t, cfg, companyCommandOptions{Action: "delete", Args: []string{"acme-labs"}})
	if err != nil || !strings.Contains(out, "detached, not deleted") {
		t.Fatalf("delete: %q, %v", out, err)
	}
	if _, err := companyTestRun(t, cfg, companyCommandOptions{Action: "show", Args: []string{"acme-labs"}}); err == nil || clierr.CodeOf(err) != clierr.CodeNotFound {
		t.Fatalf("show deleted: want not_found, got %v", err)
	}
	if _, err := companyTestRun(t, cfg, companyCommandOptions{Action: "bogus"}); err == nil || clierr.CodeOf(err) != clierr.CodeUsage {
		t.Fatalf("unknown action: want usage, got %v", err)
	}
}

func TestRunCompanySyncFailClosedAndBounded(t *testing.T) {
	cfg := companyTestConfig(t)
	p1 := companyTestProject(t, cfg, "Sync Project")
	p2 := companyTestProject(t, cfg, "Other Sync Project")
	out, err := companyTestRun(t, cfg, companyCommandOptions{Action: "create", Name: "Sync Co", JSON: true})
	if err != nil {
		t.Fatal(err)
	}
	var company database.Company
	if err := json.Unmarshal([]byte(out), &company); err != nil {
		t.Fatal(err)
	}
	writePayload := func(body string) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "inventory.json")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	validPayload := `{"source":"offline-cmdb","project_ids":["` + p1.ID + `"],"assets":[{"project_id":"` + p1.ID + `","host":"cli-sync.example.test","port":443,"title":"Synced"}]}`

	// Default config: sync disabled -> config error, no writes.
	file := writePayload(validPayload)
	if _, err := companyTestRun(t, cfg, companyCommandOptions{Action: "sync", Args: []string{company.ID}, File: file}); err == nil || clierr.CodeOf(err) != clierr.CodeConfig {
		t.Fatalf("disabled sync: want config, got %v", err)
	}
	if ids, _ := readCompanyProjectIDs(t, cfg, company.ID); len(ids) != 0 {
		t.Fatalf("disabled sync attached projects: %v", ids)
	}

	cfg.Companies.InventorySyncEnabled = true
	cfg.Companies.MaxSyncBytes = 2048
	cfg.Companies.MaxSyncAssets = 1
	cfg.Companies.MaxSyncProjects = 1

	if _, err := companyTestRun(t, cfg, companyCommandOptions{Action: "sync", Args: []string{company.ID}}); err == nil || clierr.CodeOf(err) != clierr.CodeUsage {
		t.Fatalf("sync missing file: want usage, got %v", err)
	}
	if _, err := companyTestRun(t, cfg, companyCommandOptions{Action: "sync", Args: []string{"missing-company"}, File: file}); err == nil || clierr.CodeOf(err) != clierr.CodeNotFound {
		t.Fatalf("sync missing company: want not_found, got %v", err)
	}
	for name, tc := range map[string]struct {
		body string
		code clierr.Code
	}{
		"invalid json":           {"{", clierr.CodeUsage},
		"unknown field":          {`{"project_ids":["` + p1.ID + `"],"extra":1}`, clierr.CodeUsage},
		"too many projects":      {`{"project_ids":["` + p1.ID + `","` + p2.ID + `"]}`, clierr.CodeUsage},
		"too many assets":        {`{"project_ids":["` + p1.ID + `"],"assets":[{"project_id":"` + p1.ID + `","host":"a.test"},{"project_id":"` + p1.ID + `","host":"b.test"}]}`, clierr.CodeUsage},
		"asset not attached":     {`{"assets":[{"project_id":"` + p1.ID + `","host":"a.test"}]}`, clierr.CodeUsage},
		"invalid asset":          {`{"project_ids":["` + p1.ID + `"],"assets":[{"project_id":"` + p1.ID + `","host":"a.test","port":70000}]}`, clierr.CodeUsage},
		"project does not exist": {`{"project_ids":["missing-project"]}`, clierr.CodeNotFound},
		"payload too large":      {"{" + strings.Repeat(" ", 3000) + `"project_ids":["` + p1.ID + `"]}`, clierr.CodeUsage},
	} {
		badFile := writePayload(tc.body)
		if _, err := companyTestRun(t, cfg, companyCommandOptions{Action: "sync", Args: []string{company.ID}, File: badFile}); err == nil || clierr.CodeOf(err) != tc.code {
			t.Fatalf("%s: want %s, got %v", name, tc.code, err)
		}
		if ids, _ := readCompanyProjectIDs(t, cfg, company.ID); len(ids) != 0 {
			t.Fatalf("%s: rejected sync attached projects: %v", name, ids)
		}
	}

	// Successful sync records digest/counts and is idempotent for assets.
	out, err = companyTestRun(t, cfg, companyCommandOptions{Action: "sync", Args: []string{company.ID}, File: file, JSON: true})
	if err != nil {
		t.Fatalf("sync success: %v", err)
	}
	var summary map[string]interface{}
	if err := json.Unmarshal([]byte(out), &summary); err != nil {
		t.Fatalf("decode sync: %v (%s)", err, out)
	}
	sum := sha256.Sum256([]byte(validPayload))
	if summary["digest"] != hex.EncodeToString(sum[:]) || summary["attached_projects"].(float64) != 1 || summary["asset_count"].(float64) != 1 {
		t.Fatalf("sync summary = %+v", summary)
	}
	assets := summary["assets"].(map[string]interface{})
	if assets["created"].(float64) != 1 {
		t.Fatalf("sync assets = %+v", assets)
	}
	if ids, _ := readCompanyProjectIDs(t, cfg, company.ID); len(ids) != 1 || ids[0] != p1.ID {
		t.Fatalf("attached ids = %v", ids)
	}
	// Repeat sync: membership unchanged, asset deduplicated rather than duplicated.
	out, err = companyTestRun(t, cfg, companyCommandOptions{Action: "sync", Args: []string{company.ID}, File: file, JSON: true})
	if err != nil {
		t.Fatalf("repeat sync: %v", err)
	}
	if err := json.Unmarshal([]byte(out), &summary); err != nil {
		t.Fatal(err)
	}
	if summary["attached_projects"].(float64) != 0 {
		t.Fatalf("repeat attached = %v", summary["attached_projects"])
	}
	err = withCompanyDB(cfg, func(db *database.DB) error {
		_, total, err := db.ListAssets(50, 0, database.AssetListFilter{CompanyID: company.ID}, database.RBACListAccess{Scope: database.RBACScopeAll})
		if err != nil {
			return err
		}
		if total != 1 {
			t.Fatalf("repeat sync asset total = %d, want 1", total)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// Text output path.
	text, err := companyTestRun(t, cfg, companyCommandOptions{Action: "sync", Args: []string{company.ID}, File: file})
	if err != nil || !strings.Contains(text, "payload sha256:") || !strings.Contains(text, "assets: created=0 updated=1") {
		t.Fatalf("sync text = %q, %v", text, err)
	}

	// Conflict with another company writes nothing.
	secondOut, err := companyTestRun(t, cfg, companyCommandOptions{Action: "create", Name: "Winner Co", JSON: true})
	if err != nil {
		t.Fatal(err)
	}
	var second database.Company
	if err := json.Unmarshal([]byte(secondOut), &second); err != nil {
		t.Fatal(err)
	}
	if _, err := companyTestRun(t, cfg, companyCommandOptions{Action: "attach", Args: []string{second.ID, p2.ID}}); err != nil {
		t.Fatal(err)
	}
	conflictFile := writePayload(`{"project_ids":["` + p2.ID + `"]}`)
	if _, err := companyTestRun(t, cfg, companyCommandOptions{Action: "sync", Args: []string{company.ID}, File: conflictFile}); err == nil || clierr.CodeOf(err) != clierr.CodeUsage {
		t.Fatalf("conflict sync: want usage, got %v", err)
	}
	if ids, _ := readCompanyProjectIDs(t, cfg, company.ID); len(ids) != 1 || ids[0] != p1.ID {
		t.Fatalf("conflict sync changed attachments: %v", ids)
	}
}

func TestRunCompanySyncFromStdin(t *testing.T) {
	cfg := companyTestConfig(t)
	p1 := companyTestProject(t, cfg, "Stdin Project")
	out, err := companyTestRun(t, cfg, companyCommandOptions{Action: "create", Name: "Stdin Co", JSON: true})
	if err != nil {
		t.Fatal(err)
	}
	var company database.Company
	if err := json.Unmarshal([]byte(out), &company); err != nil {
		t.Fatal(err)
	}
	cfg.Companies.InventorySyncEnabled = true

	payload := `{"source":"stdin-source","project_ids":["` + p1.ID + `"]}`
	stdinFile, err := os.CreateTemp(t.TempDir(), "stdin-*.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stdinFile.WriteString(payload); err != nil {
		t.Fatal(err)
	}
	if _, err := stdinFile.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	oldStdin := os.Stdin
	os.Stdin = stdinFile
	t.Cleanup(func() {
		os.Stdin = oldStdin
		_ = stdinFile.Close()
	})
	out, err = companyTestRun(t, cfg, companyCommandOptions{Action: "sync", Args: []string{company.ID}, File: "-", JSON: true})
	if err != nil {
		t.Fatalf("stdin sync: %v", err)
	}
	var summary map[string]interface{}
	if err := json.Unmarshal([]byte(out), &summary); err != nil || summary["source"] != "stdin-source" || summary["attached_projects"].(float64) != 1 {
		t.Fatalf("stdin summary = %+v, %v", summary, err)
	}
}

func readCompanyProjectIDs(t *testing.T, cfg *config.Config, companyID string) ([]string, error) {
	t.Helper()
	var ids []string
	err := withCompanyDB(cfg, func(db *database.DB) error {
		var err error
		ids, err = db.ListCompanyProjectIDs(companyID)
		return err
	})
	if err != nil {
		t.Logf("read company project ids: %v", err)
	}
	return ids, err
}

func TestRunCompanySyncConnector(t *testing.T) {
	const token = "cli-connector-token-9a2f"
	t.Setenv("KESTREL_TEST_CMDB_TOKEN", token)
	cfg := companyTestConfig(t)
	p1 := companyTestProject(t, cfg, "Connector CLI Project")
	out, err := companyTestRun(t, cfg, companyCommandOptions{Action: "create", Name: "Connector CLI Co", JSON: true})
	if err != nil {
		t.Fatal(err)
	}
	var company database.Company
	if err := json.Unmarshal([]byte(out), &company); err != nil {
		t.Fatal(err)
	}

	cfg.Companies.InventorySyncEnabled = true
	cfg.Companies.MaxSyncBytes = 4096
	cfg.Companies.MaxSyncAssets = 2
	cfg.Companies.MaxSyncProjects = 2

	// Both payload flags together and missing both are usage errors.
	payloadFile := filepath.Join(t.TempDir(), "inventory.json")
	if err := os.WriteFile(payloadFile, []byte(`{"project_ids":["`+p1.ID+`"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := companyTestRun(t, cfg, companyCommandOptions{Action: "sync", Args: []string{company.ID}, File: payloadFile, Connector: "cmdb"}); err == nil || clierr.CodeOf(err) != clierr.CodeUsage {
		t.Fatalf("both file and connector: want usage, got %v", err)
	}
	if _, err := companyTestRun(t, cfg, companyCommandOptions{Action: "sync", Args: []string{company.ID}}); err == nil || clierr.CodeOf(err) != clierr.CodeUsage {
		t.Fatalf("neither file nor connector: want usage, got %v", err)
	}
	if _, err := companyTestRun(t, cfg, companyCommandOptions{Action: "sync", Args: []string{company.ID}, Connector: "cmdb"}); err == nil || clierr.CodeOf(err) != clierr.CodeConfig {
		t.Fatalf("connectors disabled: want config, got %v", err)
	}

	rawPayload := `{"project_ids":["` + p1.ID + `"],"assets":[{"project_id":"` + p1.ID + `","host":"cli-connector.example.test","port":443}]}`
	var mode string
	var auth string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		switch mode {
		case "500":
			http.Error(w, "upstream down", http.StatusInternalServerError)
		case "badjson":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{`))
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(rawPayload))
		}
	}))
	defer server.Close()
	cfg.Companies.SyncConnectors = inventoryconnector.SyncConnectorsConfig{
		Enabled:           true,
		AllowPrivate:      true,
		AllowInsecureHTTP: true,
		Connectors: map[string]inventoryconnector.ConnectorConfig{
			"cmdb": {URL: server.URL + "/inventory", TokenEnv: "KESTREL_TEST_CMDB_TOKEN"},
		},
	}

	if _, err := companyTestRun(t, cfg, companyCommandOptions{Action: "sync", Args: []string{company.ID}, Connector: "unknown"}); err == nil || clierr.CodeOf(err) != clierr.CodeUsage {
		t.Fatalf("unknown connector: want usage, got %v", err)
	}
	mode = "500"
	if _, err := companyTestRun(t, cfg, companyCommandOptions{Action: "sync", Args: []string{company.ID}, Connector: "cmdb"}); err == nil || clierr.CodeOf(err) != clierr.CodeRuntime {
		t.Fatalf("upstream 500: want runtime, got %v", err)
	}
	mode = "badjson"
	if _, err := companyTestRun(t, cfg, companyCommandOptions{Action: "sync", Args: []string{company.ID}, Connector: "cmdb"}); err == nil || clierr.CodeOf(err) != clierr.CodeUsage {
		t.Fatalf("bad upstream json: want usage, got %v", err)
	}
	if ids, _ := readCompanyProjectIDs(t, cfg, company.ID); len(ids) != 0 {
		t.Fatalf("failed connector sync attached projects: %v", ids)
	}

	mode = ""
	out, err = companyTestRun(t, cfg, companyCommandOptions{Action: "sync", Args: []string{company.ID}, Connector: "cmdb", JSON: true})
	if err != nil {
		t.Fatalf("connector sync: %v", err)
	}
	if auth != "Bearer "+token {
		t.Fatalf("connector auth header = %q", auth)
	}
	var summary map[string]interface{}
	if err := json.Unmarshal([]byte(out), &summary); err != nil {
		t.Fatalf("decode connector sync: %v (%s)", err, out)
	}
	sum := sha256.Sum256([]byte(rawPayload))
	if summary["source"] != "connector:cmdb" || summary["digest"] != hex.EncodeToString(sum[:]) || summary["connector_id"] != "cmdb" {
		t.Fatalf("connector summary = %+v", summary)
	}
	if summary["attached_projects"].(float64) != 1 || summary["asset_count"].(float64) != 1 {
		t.Fatalf("connector summary counts = %+v", summary)
	}
	if ids, _ := readCompanyProjectIDs(t, cfg, company.ID); len(ids) != 1 || ids[0] != p1.ID {
		t.Fatalf("connector attached ids = %v", ids)
	}

	out, err = companyTestRun(t, cfg, companyCommandOptions{Action: "sync", Args: []string{company.ID}, Connector: "cmdb", JSON: true})
	if err != nil {
		t.Fatalf("repeat connector sync: %v", err)
	}
	if err := json.Unmarshal([]byte(out), &summary); err != nil {
		t.Fatal(err)
	}
	if summary["attached_projects"].(float64) != 0 || summary["asset_count"].(float64) != 1 {
		t.Fatalf("repeat connector summary = %+v", summary)
	}

	// Missing token env is a configuration error before any request.
	cfgMissing := *cfg
	cfgMissing.Companies.SyncConnectors = inventoryconnector.SyncConnectorsConfig{
		Enabled:           true,
		AllowPrivate:      true,
		AllowInsecureHTTP: true,
		Connectors: map[string]inventoryconnector.ConnectorConfig{
			"cmdb": {URL: server.URL, TokenEnv: "KESTREL_MISSING_CLI_CONNECTOR_TOKEN"},
		},
	}
	if err := os.Unsetenv("KESTREL_MISSING_CLI_CONNECTOR_TOKEN"); err != nil {
		t.Fatal(err)
	}
	if _, err := companyTestRun(t, &cfgMissing, companyCommandOptions{Action: "sync", Args: []string{company.ID}, Connector: "cmdb"}); err == nil || clierr.CodeOf(err) != clierr.CodeConfig {
		t.Fatalf("missing token env: want config, got %v", err)
	}
}
