package companysync

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

func TestParseValidInventoryNormalizesAndDigests(t *testing.T) {
	raw := []byte(`{
		"source": "cmdb-export",
		"project_ids": ["p1", " p1 ", "p2"],
		"assets": [{
			"project_id": "p1",
			"host": "  Web.Example.TEST ",
			"ip": "192.0.2.10",
			"port": 443,
			"domain": "Example.TEST",
			"protocol": "HTTPS",
			"title": "Portal",
			"server": "nginx",
			"country": "US",
			"province": "CA",
			"city": "SF",
			"responsible_person": "Alice",
			"department": "Platform",
			"business_system": "Billing",
			"environment": "production",
			"criticality": "high",
			"source_query": "select * from hosts",
			"tags": ["edge", "prod"]
		}]
	}`)
	inv, err := Parse(raw, Options{MaxBytes: 4096, MaxAssets: 10, MaxProjects: 10})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	sum := sha256.Sum256(raw)
	if inv.Digest != hex.EncodeToString(sum[:]) {
		t.Fatalf("digest = %s, want %s", inv.Digest, hex.EncodeToString(sum[:]))
	}
	if inv.Source != "cmdb-export" {
		t.Fatalf("source = %q", inv.Source)
	}
	if len(inv.ProjectIDs) != 2 || inv.ProjectIDs[0] != "p1" || inv.ProjectIDs[1] != "p2" {
		t.Fatalf("project ids = %v", inv.ProjectIDs)
	}
	if len(inv.Assets) != 1 {
		t.Fatalf("assets = %d", len(inv.Assets))
	}
	asset := inv.Assets[0]
	if asset.ProjectID != "p1" || asset.Host != "Web.Example.TEST" || asset.Domain != "example.test" || asset.Protocol != "https" {
		t.Fatalf("normalized asset = %+v", asset)
	}
	if asset.Source != "cmdb-export" || asset.Status != "active" {
		t.Fatalf("defaulted asset fields = %+v", asset)
	}
	if asset.Department != "Platform" || asset.BusinessSystem != "Billing" || len(asset.Tags) != 2 {
		t.Fatalf("whitelisted asset fields = %+v", asset)
	}

	// Digest covers the exact raw bytes, so semantically equal payloads with
	// different formatting remain distinguishable in audit records.
	var compact bytes.Buffer
	if err := jsonCompact(&compact, raw); err != nil {
		t.Fatal(err)
	}
	second, err := Parse(compact.Bytes(), Options{MaxBytes: 4096, MaxAssets: 10, MaxProjects: 10})
	if err != nil {
		t.Fatal(err)
	}
	if second.Digest == inv.Digest {
		t.Fatal("digest did not change for different raw bytes")
	}
}

func jsonCompact(dst *bytes.Buffer, raw []byte) error {
	// Local helper avoids importing encoding/json only for Compact in test.
	var out bytes.Buffer
	inString := false
	escaped := false
	for _, b := range raw {
		if inString {
			out.WriteByte(b)
			if escaped {
				escaped = false
			} else if b == '\\' {
				escaped = true
			} else if b == '"' {
				inString = false
			}
			continue
		}
		if b == '"' {
			inString = true
			out.WriteByte(b)
			continue
		}
		switch b {
		case ' ', '\n', '\t', '\r':
			continue
		default:
			out.WriteByte(b)
		}
	}
	dst.Write(out.Bytes())
	return nil
}

func TestParseDefaultsSourceForAssets(t *testing.T) {
	inv, err := Parse([]byte(`{"assets":[{"project_id":"p1","host":"host.example.test"}]}`), Options{})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if inv.Source != defaultSource {
		t.Fatalf("source = %q, want %q", inv.Source, defaultSource)
	}
	if inv.Assets[0].Source != defaultSource {
		t.Fatalf("asset source = %q, want %q", inv.Assets[0].Source, defaultSource)
	}
}

func TestParseRejectsStrictAndBoundedInputs(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		opts Options
		want string
	}{
		{name: "empty", raw: "   ", want: "empty"},
		{name: "invalid json", raw: "{", want: "invalid inventory JSON"},
		{name: "trailing value", raw: `{"project_ids":["p1"]}{"project_ids":["p2"]}`, want: "invalid inventory JSON"},
		{name: "unknown top field", raw: `{"project_ids":["p1"],"extra":1}`, want: "unknown field"},
		{name: "unknown asset field", raw: `{"assets":[{"project_id":"p1","host":"a.test","exploit":true}]}`, want: "unknown field"},
		{name: "no entries", raw: `{"source":"x"}`, want: "at least one"},
		{name: "payload too large", raw: `{"project_ids":["p1"],"source":"` + strings.Repeat("a", 128) + `"}`, opts: Options{MaxBytes: 32}, want: "exceeds 32 bytes"},
		{name: "too many projects", raw: `{"project_ids":["p1","p2","p3"]}`, opts: Options{MaxProjects: 2}, want: "project_ids exceeds 2"},
		{name: "too many assets", raw: `{"assets":[{"project_id":"p1","host":"a.test"},{"project_id":"p1","host":"b.test"}]}`, opts: Options{MaxAssets: 1}, want: "assets exceeds 1"},
		{name: "blank project id", raw: `{"project_ids":[" "] }`, want: "project_ids[0]"},
		{name: "control project id", raw: "{\"project_ids\":[\"p\\u00001\"]}", want: "control characters"},
		{name: "long project id", raw: `{"project_ids":["` + strings.Repeat("p", 129) + `"]}`, want: "exceeds 128"},
		{name: "long source", raw: `{"project_ids":["p1"],"source":"` + strings.Repeat("s", 101) + `"}`, want: "source cannot exceed"},
		{name: "control source", raw: "{\"project_ids\":[\"p1\"],\"source\":\"bad\\u0001source\"}", want: "control characters"},
		{name: "missing asset project", raw: `{"assets":[{"host":"a.test"}]}`, want: "project_id is required"},
		{name: "too many tags", raw: `{"assets":[{"project_id":"p1","host":"a.test","tags":["1","2","3","4","5","6","7","8","9","10","11","12","13","14","15","16","17","18","19","20","21","22","23","24","25","26","27","28","29","30","31"]}]}`, want: "tags cannot exceed 30"},
		{name: "empty target", raw: `{"assets":[{"project_id":"p1"}]}`, want: "target cannot be empty"},
		{name: "bad port", raw: `{"assets":[{"project_id":"p1","host":"a.test","port":70000}]}`, want: "port must be"},
		{name: "bad ip", raw: `{"assets":[{"project_id":"p1","ip":"999.1.1.1"}]}`, want: "IP address format invalid"},
		{name: "bad environment", raw: `{"assets":[{"project_id":"p1","host":"a.test","environment":"moon"}]}`, want: "environment must be"},
		{name: "bad criticality", raw: `{"assets":[{"project_id":"p1","host":"a.test","criticality":"extreme"}]}`, want: "criticality must be"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.raw), tc.opts)
			if err == nil {
				t.Fatalf("Parse(%s) succeeded, want error containing %q", tc.raw, tc.want)
			}
			if !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.want)) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tc.want)
			}
		})
	}
}

func TestReadBoundedEnforcesCap(t *testing.T) {
	got, err := ReadBounded(strings.NewReader("12345"), 5)
	if err != nil || string(got) != "12345" {
		t.Fatalf("ReadBounded exact = %q, %v", got, err)
	}
	if _, err := ReadBounded(strings.NewReader("123456"), 5); err == nil || !strings.Contains(err.Error(), "exceeds 5 bytes") {
		t.Fatalf("ReadBounded over cap error = %v", err)
	}
	if got, err := ReadBounded(strings.NewReader("abc"), 0); err != nil || string(got) != "abc" {
		t.Fatalf("ReadBounded default cap = %q, %v", got, err)
	}
}
