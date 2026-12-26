package companysync

import "testing"

func TestParseDefaultSourceForConnector(t *testing.T) {
	raw := []byte(`{"project_ids":["p1"]}`)
	opts := Options{DefaultSource: "connector:cmdb"}
	inventory, err := Parse(raw, opts)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if inventory.Source != "connector:cmdb" {
		t.Fatalf("default source = %q", inventory.Source)
	}
	explicit, err := Parse([]byte(`{"source":"cmdb-prod","project_ids":["p1"]}`), opts)
	if err != nil {
		t.Fatalf("Parse explicit: %v", err)
	}
	if explicit.Source != "cmdb-prod" {
		t.Fatalf("explicit source = %q", explicit.Source)
	}
	offline, err := Parse(raw, Options{})
	if err != nil {
		t.Fatalf("Parse offline: %v", err)
	}
	if offline.Source != "offline-inventory" {
		t.Fatalf("offline source = %q", offline.Source)
	}
}
