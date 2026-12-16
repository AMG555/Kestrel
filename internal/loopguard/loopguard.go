// Package loopguard stops a run from paying for a question it has already
// asked: when an agent repeats the same read-only call with the same arguments
// and receives the same answer, the next identical call is answered locally
// with an instruction to change approach instead of being executed again.
//
// The guard is about waste, not correctness. A repeated call cannot reveal
// anything new: the tool, its arguments and the response are all identical by
// construction. What it can do is burn the run's rounds and budget until the
// iteration cap ends the assessment with the work half done, which is exactly
// the failure this package prevents.
//
// Only read-shaped calls are tracked. A write that happens to return an
// identical body may legitimately be repeated (creating two resources that
// print the same confirmation), and a state change is never "already
// answered".
package loopguard

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
)

// Message is what the agent receives instead of the repeated call.
const Message = "This call was not executed: you have already called %s with these exact arguments %d times and received the same response each time. Repeating it will not produce new information. Change approach: try a different parameter, a different endpoint, or a different tool, or record what you have and move on."

// DefaultRepeat is the number of identical answers after which the next
// identical call is refused. Three repeats is one confirmation too many; two
// is often a legitimate retry after a transient failure.
const DefaultRepeat = 3

// readOnlyPrefixes are tool-name prefixes that only read state. The guard uses
// the prefix rather than the tool's own description because the description is
// model-facing prose and can change without warning.
var readOnlyPrefixes = []string{
	"get_", "list_", "search_", "query_", "read_", "check_", "show_", "describe_",
	"find_", "lookup_", "fetch_", "browse_", "browser_", "analyze_", "inspect_",
	"verify_", "test_", "scan_", "enumerate_", "resolve_", "whois_", "dns_",
}

// readOnlyTools are exact names that read state but do not carry a read prefix.
var readOnlyTools = map[string]bool{
	"replay_traffic":            true,
	"http_request":              true,
	"http_get":                  true,
	"web_search":                true,
	"search_project_facts":      true,
	"list_knowledge_risks":      true,
	"browser_snapshot":          true,
	"get_project_fact":          true,
	"list_project_facts":        true,
	"list_vulnerabilities":      true,
	"list_agent_messages":       true,
	"check_agent_messages":      true,
	"check_steering_directives": true,
	"get_tool_trace":            true,
	"search_tool_traces":        true,
}

// readOnlyRequest reports whether an HTTP-shaped call only reads. A call with
// no method is treated as a read only when the tool name says so; an explicit
// mutating method always makes the call a write.
func readOnlyRequest(toolName string, args map[string]interface{}) bool {
	if method, ok := args["method"].(string); ok {
		switch strings.ToUpper(strings.TrimSpace(method)) {
		case "GET", "HEAD", "OPTIONS", "TRACE":
			return true
		case "":
			// fall through to the name check
		default:
			return false
		}
	}
	name := strings.ToLower(strings.TrimSpace(toolName))
	if readOnlyTools[name] {
		return true
	}
	for _, prefix := range readOnlyPrefixes {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

// ReadOnly is the exported classification, used by callers that want to record
// or display why a call was tracked.
func ReadOnly(toolName string, args map[string]interface{}) bool {
	return readOnlyRequest(toolName, args)
}

type entry struct {
	hash    string
	repeats int
}

// Tracker keeps one short streak per (scope, signature). It is safe for
// concurrent use because several workers share a conversation.
type Tracker struct {
	mu     sync.Mutex
	repeat int
	scopes map[string]map[string]*entry
	order  []string
}

// New returns a tracker, or nil when repeat is below two (the guard is off).
func New(repeat int) *Tracker {
	if repeat < 2 {
		return nil
	}
	return &Tracker{repeat: repeat, scopes: make(map[string]map[string]*entry)}
}

// Repeat is the configured threshold.
func (t *Tracker) Repeat() int {
	if t == nil {
		return 0
	}
	return t.repeat
}

// Before reports whether this call should be answered locally, and how many
// identical answers the signature already has.
func (t *Tracker) Before(scope, toolName string, args map[string]interface{}) (blocked bool, repeats int) {
	if t == nil || !readOnlyRequest(toolName, args) {
		return false, 0
	}
	sig := Signature(toolName, args)
	t.mu.Lock()
	defer t.mu.Unlock()
	entries, ok := t.scopes[scope]
	if !ok {
		return false, 0
	}
	e, ok := entries[sig]
	if !ok {
		return false, 0
	}
	if e.repeats < t.repeat {
		return false, e.repeats
	}
	return true, e.repeats
}

// After records the response of a completed call and returns the number of
// consecutive identical answers for that signature.
func (t *Tracker) After(scope, toolName string, args map[string]interface{}, response string) int {
	if t == nil || !readOnlyRequest(toolName, args) {
		return 0
	}
	hash := Hash(response)
	sig := Signature(toolName, args)
	t.mu.Lock()
	defer t.mu.Unlock()
	entries, ok := t.scopes[scope]
	if !ok {
		entries = make(map[string]*entry)
		t.scopes[scope] = entries
		t.order = append(t.order, scope)
		if len(t.order) > 512 {
			oldest := t.order[0]
			t.order = t.order[1:]
			delete(t.scopes, oldest)
		}
	}
	e, ok := entries[sig]
	if !ok {
		if len(entries) > 256 {
			// One run cannot legitimately hold more than a few hundred distinct
			// read signatures; drop the map rather than grow without bound.
			entries = make(map[string]*entry)
			t.scopes[scope] = entries
		}
		entries[sig] = &entry{hash: hash, repeats: 1}
		return 1
	}
	if e.hash != hash {
		e.hash = hash
		e.repeats = 1
		return 1
	}
	e.repeats++
	return e.repeats
}

// MessageFor renders the refusal for a tool that repeated n times.
func MessageFor(toolName string, repeats int) string {
	return fmt.Sprintf(Message, toolName, repeats)
}

// Signature is a stable fingerprint of a tool name and its arguments: key order
// and whitespace cannot hide a repeat.
func Signature(toolName string, args map[string]interface{}) string {
	canonical := canonicalJSON(args)
	sum := sha256.Sum256([]byte(toolName + "\x00" + canonical))
	return hex.EncodeToString(sum[:16])
}

// Hash fingerprints a response body so two answers can be compared exactly.
func Hash(response string) string {
	sum := sha256.Sum256([]byte(response))
	return hex.EncodeToString(sum[:16])
}

// canonicalJSON marshals maps with sorted keys. Numbers keep the encoding the
// JSON decoder produced, so an integer argument and the same integer in a float
// form are treated as different calls rather than silently merged.
func canonicalJSON(v interface{}) string {
	switch value := v.(type) {
	case nil:
		return "null"
	case map[string]interface{}:
		keys := make([]string, 0, len(value))
		for key := range value {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		var sb strings.Builder
		sb.WriteByte('{')
		for i, key := range keys {
			if i > 0 {
				sb.WriteByte(',')
			}
			encodedKey, _ := json.Marshal(key)
			sb.Write(encodedKey)
			sb.WriteByte(':')
			sb.WriteString(canonicalJSON(value[key]))
		}
		sb.WriteByte('}')
		return sb.String()
	case []interface{}:
		var sb strings.Builder
		sb.WriteByte('[')
		for i, item := range value {
			if i > 0 {
				sb.WriteByte(',')
			}
			sb.WriteString(canonicalJSON(item))
		}
		sb.WriteByte(']')
		return sb.String()
	default:
		encoded, err := json.Marshal(value)
		if err != nil {
			return fmt.Sprintf("%v", value)
		}
		return string(encoded)
	}
}

var (
	globalMu sync.RWMutex
	global   *Tracker
)

// SetGlobal installs the process-wide tracker. Passing nil disables the guard.
func SetGlobal(t *Tracker) {
	globalMu.Lock()
	defer globalMu.Unlock()
	global = t
}

// Global returns the process-wide tracker, or nil when the guard is off.
func Global() *Tracker {
	globalMu.RLock()
	defer globalMu.RUnlock()
	return global
}
