// Package mcpinstall wires Kestrel's stdio MCP server into the config files of
// common MCP clients (Claude Code, Claude Desktop, Cursor) and can report or
// undo that wiring.
//
// Every supported client stores an MCP server the same way at rest: a JSON
// document with an object keyed by server name under a top-level "mcpServers"
// key. This package treats the document as opaque JSON, preserves anything it
// does not own, and only ever touches the single server entry it is asked to
// manage. That keeps the edit safe and idempotent: re-running an install is a
// no-op, and a divergent existing entry is refused rather than silently
// overwritten unless the caller opts in.
package mcpinstall

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// ErrConflict is returned when a server name already exists with a different
// entry and the caller did not allow overwriting it.
var ErrConflict = errors.New("an MCP server entry already exists with different settings")

// Entry is one MCP server definition as stored by a client.
type Entry struct {
	Command string            `json:"command"`
	Args    []string          `json:"args,omitempty"`
	Env     map[string]string `json:"env,omitempty"`
}

// normalized returns a copy with slices/maps in a stable, comparable shape.
func (e Entry) normalized() Entry {
	out := Entry{Command: strings.TrimSpace(e.Command)}
	if len(e.Args) > 0 {
		out.Args = append([]string(nil), e.Args...)
	}
	if len(e.Env) > 0 {
		out.Env = make(map[string]string, len(e.Env))
		for k, v := range e.Env {
			out.Env[k] = v
		}
	}
	return out
}

// canonicalJSON returns a deterministic encoding of the entry (map keys sorted
// by encoding/json), suitable for equality comparison.
func (e Entry) canonicalJSON() ([]byte, error) {
	return json.Marshal(e.normalized())
}

// Client identifies a supported MCP client and where its config lives.
type Client struct {
	ID    string
	Name  string
	Scope string // "project" resolves against the working directory, "user" against $HOME.
}

// Clients returns the supported clients in a stable order.
func Clients() []Client {
	return []Client{
		{ID: "claude-code", Name: "Claude Code (project .mcp.json)", Scope: "project"},
		{ID: "claude-desktop", Name: "Claude Desktop", Scope: "user"},
		{ID: "cursor", Name: "Cursor", Scope: "user"},
	}
}

// LookupClient finds a client by ID (case-insensitive).
func LookupClient(id string) (Client, bool) {
	id = strings.ToLower(strings.TrimSpace(id))
	for _, c := range Clients() {
		if c.ID == id {
			return c, true
		}
	}
	return Client{}, false
}

// Path resolves the config file path for a client. projectDir is used for
// project-scoped clients; homeDir for user-scoped clients. Both must be
// absolute (callers should pass them as such).
func (c Client) Path(projectDir, homeDir string) (string, error) {
	switch c.Scope {
	case "project":
		if strings.TrimSpace(projectDir) == "" {
			return "", fmt.Errorf("project directory is required for client %q", c.ID)
		}
		return filepath.Join(projectDir, ".mcp.json"), nil
	case "user":
		if strings.TrimSpace(homeDir) == "" {
			return "", fmt.Errorf("home directory is required for client %q", c.ID)
		}
		switch c.ID {
		case "claude-desktop":
			switch runtime.GOOS {
			case "darwin":
				return filepath.Join(homeDir, "Library", "Application Support", "Claude", "claude_desktop_config.json"), nil
			case "windows":
				appData := os.Getenv("APPDATA")
				if strings.TrimSpace(appData) == "" {
					appData = filepath.Join(homeDir, "AppData", "Roaming")
				}
				return filepath.Join(appData, "Claude", "claude_desktop_config.json"), nil
			default:
				return filepath.Join(homeDir, ".config", "Claude", "claude_desktop_config.json"), nil
			}
		case "cursor":
			return filepath.Join(homeDir, ".cursor", "mcp.json"), nil
		}
		return "", fmt.Errorf("client %q has no known user-scoped path", c.ID)
	default:
		return "", fmt.Errorf("client %q has an unknown scope %q", c.ID, c.Scope)
	}
}

// GetServer returns the entry stored under name, if the document has one.
func GetServer(doc []byte, name string) (Entry, bool, error) {
	root, err := objectRoot(doc)
	if err != nil {
		return Entry{}, false, err
	}
	servers, err := serversObject(root)
	if err != nil {
		return Entry{}, false, err
	}
	raw, ok := servers[name]
	if !ok {
		return Entry{}, false, nil
	}
	var e Entry
	if err := json.Unmarshal(raw, &e); err != nil {
		return Entry{}, false, fmt.Errorf("server %q is not a valid entry: %w", name, err)
	}
	return e, true, nil
}

// UpsertServer inserts or replaces the entry stored under name. It returns the
// resulting document and whether it changed. When a differing entry already
// exists and force is false, it returns ErrConflict and leaves the document
// untouched.
func UpsertServer(doc []byte, name string, entry Entry, force bool) ([]byte, bool, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, false, errors.New("server name is required")
	}
	if strings.TrimSpace(entry.Command) == "" {
		return nil, false, errors.New("server command is required")
	}
	root, err := objectRoot(doc)
	if err != nil {
		return nil, false, err
	}
	servers, err := serversObject(root)
	if err != nil {
		return nil, false, err
	}

	want, err := entry.canonicalJSON()
	if err != nil {
		return nil, false, err
	}
	if existing, ok := servers[name]; ok {
		have, cerr := canonicalRaw(existing)
		if cerr != nil {
			return nil, false, fmt.Errorf("existing server %q is not a valid entry: %w", name, cerr)
		}
		if bytes.Equal(have, want) {
			return doc, false, nil
		}
		if !force {
			return nil, false, fmt.Errorf("%w: %q", ErrConflict, name)
		}
	}
	servers[name] = json.RawMessage(want)
	if err := storeServers(root, servers); err != nil {
		return nil, false, err
	}
	out, err := encodeObject(root)
	if err != nil {
		return nil, false, err
	}
	return out, true, nil
}

// RemoveServer deletes the entry stored under name. It returns the resulting
// document and whether it changed.
func RemoveServer(doc []byte, name string) ([]byte, bool, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, false, errors.New("server name is required")
	}
	root, err := objectRoot(doc)
	if err != nil {
		return nil, false, err
	}
	servers, err := serversObject(root)
	if err != nil {
		return nil, false, err
	}
	if _, ok := servers[name]; !ok {
		return doc, false, nil
	}
	delete(servers, name)
	if err := storeServers(root, servers); err != nil {
		return nil, false, err
	}
	out, err := encodeObject(root)
	if err != nil {
		return nil, false, err
	}
	return out, true, nil
}

func objectRoot(doc []byte) (map[string]json.RawMessage, error) {
	trimmed := bytes.TrimSpace(doc)
	if len(trimmed) == 0 {
		return map[string]json.RawMessage{}, nil
	}
	var root map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &root); err != nil {
		return nil, fmt.Errorf("config is not a JSON object: %w", err)
	}
	if root == nil {
		root = map[string]json.RawMessage{}
	}
	return root, nil
}

func serversObject(root map[string]json.RawMessage) (map[string]json.RawMessage, error) {
	raw, ok := root["mcpServers"]
	if !ok || len(bytes.TrimSpace(raw)) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return map[string]json.RawMessage{}, nil
	}
	var servers map[string]json.RawMessage
	if err := json.Unmarshal(raw, &servers); err != nil {
		return nil, fmt.Errorf(`"mcpServers" is not a JSON object: %w`, err)
	}
	if servers == nil {
		servers = map[string]json.RawMessage{}
	}
	return servers, nil
}

func storeServers(root map[string]json.RawMessage, servers map[string]json.RawMessage) error {
	if len(servers) == 0 {
		delete(root, "mcpServers")
		return nil
	}
	raw, err := json.Marshal(servers)
	if err != nil {
		return err
	}
	root["mcpServers"] = json.RawMessage(raw)
	return nil
}

func encodeObject(root map[string]json.RawMessage) ([]byte, error) {
	// Marshalling a map sorts keys, and RawMessage keeps every value we do not
	// own byte-for-byte (after compaction), so the write is deterministic and
	// non-lossy for sibling keys.
	out, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return nil, err
	}
	out = append(out, '\n')
	return out, nil
}

func canonicalRaw(raw json.RawMessage) ([]byte, error) {
	var e Entry
	if err := json.Unmarshal(raw, &e); err != nil {
		return nil, err
	}
	return e.canonicalJSON()
}
