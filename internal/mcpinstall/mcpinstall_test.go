package mcpinstall

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

func TestUpsertServer_CreatesThenIsIdempotent(t *testing.T) {
	entry := Entry{Command: "kestrel-mcp-stdio", Args: []string{"-config", "/etc/kestrel/config.yaml"}}

	out, changed, err := UpsertServer(nil, "kestrel", entry, false)
	if err != nil {
		t.Fatal(err)
	}
	if !changed {
		t.Fatal("first upsert should report a change")
	}
	got, ok, err := GetServer(out, "kestrel")
	if err != nil || !ok {
		t.Fatalf("GetServer after upsert: ok=%v err=%v", ok, err)
	}
	if got.Command != entry.Command || strings.Join(got.Args, " ") != strings.Join(entry.Args, " ") {
		t.Fatalf("entry round-trip mismatch: %+v", got)
	}

	// Re-running with the same entry is a no-op (critical for one-command wiring).
	again, changed, err := UpsertServer(out, "kestrel", entry, false)
	if err != nil {
		t.Fatal(err)
	}
	if changed {
		t.Fatal("re-upsert of an identical entry must not change the document")
	}
	if string(again) != string(out) {
		t.Fatal("no-op upsert should return the original document")
	}
}

func TestUpsertServer_PreservesOtherKeysAndServers(t *testing.T) {
	existing := []byte(`{
  "editor.fontSize": 14,
  "mcpServers": {
    "other": {"command": "other-server"}
  }
}`)
	entry := Entry{Command: "kestrel-mcp-stdio"}
	out, changed, err := UpsertServer(existing, "kestrel", entry, false)
	if err != nil || !changed {
		t.Fatalf("upsert: changed=%v err=%v", changed, err)
	}

	var root map[string]json.RawMessage
	if err := json.Unmarshal(out, &root); err != nil {
		t.Fatal(err)
	}
	if string(root["editor.fontSize"]) != "14" {
		t.Fatalf("unrelated key was altered: %s", root["editor.fontSize"])
	}
	if _, ok, _ := GetServer(out, "other"); !ok {
		t.Fatal("sibling server was dropped")
	}
	if _, ok, _ := GetServer(out, "kestrel"); !ok {
		t.Fatal("new server was not written")
	}
}

func TestUpsertServer_ConflictUnlessForced(t *testing.T) {
	existing := []byte(`{"mcpServers":{"kestrel":{"command":"old-binary"}}}`)
	entry := Entry{Command: "new-binary"}

	_, _, err := UpsertServer(existing, "kestrel", entry, false)
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict, got %v", err)
	}

	out, changed, err := UpsertServer(existing, "kestrel", entry, true)
	if err != nil || !changed {
		t.Fatalf("forced upsert: changed=%v err=%v", changed, err)
	}
	got, _, _ := GetServer(out, "kestrel")
	if got.Command != "new-binary" {
		t.Fatalf("forced upsert did not replace the entry: %+v", got)
	}
}

func TestRemoveServer(t *testing.T) {
	doc := []byte(`{"mcpServers":{"kestrel":{"command":"kestrel-mcp-stdio"},"other":{"command":"x"}}}`)

	out, changed, err := RemoveServer(doc, "kestrel")
	if err != nil || !changed {
		t.Fatalf("remove: changed=%v err=%v", changed, err)
	}
	if _, ok, _ := GetServer(out, "kestrel"); ok {
		t.Fatal("kestrel entry still present after remove")
	}
	if _, ok, _ := GetServer(out, "other"); !ok {
		t.Fatal("sibling server was removed")
	}

	// Removing again is a no-op.
	_, changed, err = RemoveServer(out, "kestrel")
	if err != nil || changed {
		t.Fatalf("second remove: changed=%v err=%v", changed, err)
	}
}

func TestEncodeObject_DeterministicKeyOrder(t *testing.T) {
	a, _, err := UpsertServer([]byte(`{"z":1,"a":2}`), "kestrel", Entry{Command: "c"}, false)
	if err != nil {
		t.Fatal(err)
	}
	b, _, err := UpsertServer([]byte(`{"a":2,"z":1}`), "kestrel", Entry{Command: "c"}, false)
	if err != nil {
		t.Fatal(err)
	}
	if string(a) != string(b) {
		t.Fatalf("encoding is not order-independent:\n%s\n---\n%s", a, b)
	}
}

func TestServersObject_MalformedIsError(t *testing.T) {
	_, _, err := UpsertServer([]byte(`{"mcpServers":"not-an-object"}`), "kestrel", Entry{Command: "c"}, false)
	if err == nil {
		t.Fatal("expected an error for a non-object mcpServers")
	}
	_, _, err = UpsertServer([]byte(`not json`), "kestrel", Entry{Command: "c"}, false)
	if err == nil {
		t.Fatal("expected an error for a non-JSON document")
	}
}

func TestUpsertServer_RequiresCommand(t *testing.T) {
	if _, _, err := UpsertServer(nil, "kestrel", Entry{}, false); err == nil {
		t.Fatal("expected an error when the command is empty")
	}
	if _, _, err := UpsertServer(nil, "", Entry{Command: "c"}, false); err == nil {
		t.Fatal("expected an error when the server name is empty")
	}
}

func TestClientPath(t *testing.T) {
	home := "/home/tester"
	project := "/srv/app"

	cc, ok := LookupClient("claude-code")
	if !ok {
		t.Fatal("claude-code should be a known client")
	}
	p, err := cc.Path(project, home)
	if err != nil {
		t.Fatal(err)
	}
	if p != filepath.Join(project, ".mcp.json") {
		t.Fatalf("claude-code path = %q", p)
	}

	cursor, _ := LookupClient("CURSOR")
	p, err = cursor.Path(project, home)
	if err != nil {
		t.Fatal(err)
	}
	if p != filepath.Join(home, ".cursor", "mcp.json") {
		t.Fatalf("cursor path = %q", p)
	}

	if _, ok := LookupClient("nope"); ok {
		t.Fatal("unknown client should not resolve")
	}
}
