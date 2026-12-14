package tui

import (
	"errors"
	"io"
	"os"
	"strings"
	"testing"
)

func testItems() []Item {
	return []Item{
		{Action: ActionStartServer, Title: "Start the server", Help: "listen and serve"},
		{Action: ActionPreflight, Title: "Run preflight", Help: "validate the host"},
		{Action: ActionQuit, Title: "Quit", Help: "exit"},
	}
}

func TestMoveWraps(t *testing.T) {
	m := NewModel("launcher", nil, testItems(), 0)
	if m.Cursor() != 0 {
		t.Fatalf("new model cursor = %d, want 0", m.Cursor())
	}
	m.Move(-1)
	if m.Cursor() != 2 {
		t.Fatalf("up from the first item should wrap to the last, got %d", m.Cursor())
	}
	m.Move(1)
	if m.Cursor() != 0 {
		t.Fatalf("down from the last item should wrap to the first, got %d", m.Cursor())
	}

	one := NewModel("t", nil, []Item{{Action: ActionQuit, Title: "Quit"}}, 0)
	one.Move(1)
	one.Move(-1)
	if one.Cursor() != 0 {
		t.Fatalf("a single-item menu should stay put, got %d", one.Cursor())
	}

	empty := NewModel("t", nil, nil, 0)
	empty.Move(1)
	if _, ok := empty.Selected(); ok {
		t.Fatal("an empty menu has no selection")
	}
}

func TestHandleKey(t *testing.T) {
	m := NewModel("launcher", nil, testItems(), 0)

	if _, committed := m.HandleKey(KeyNone); committed {
		t.Fatal("an ignored key must not commit")
	}
	m.HandleKey(KeyDown)
	if m.Cursor() != 1 {
		t.Fatalf("down moved cursor to %d, want 1", m.Cursor())
	}
	action, committed := m.HandleKey(KeyEnter)
	if !committed || action != ActionPreflight {
		t.Fatalf("enter on item 1 = (%q, %v), want (preflight, true)", action, committed)
	}
	action, committed = m.HandleKey(KeyQuit)
	if !committed || action != ActionQuit {
		t.Fatalf("quit = (%q, %v), want (quit, true)", action, committed)
	}
	if _, committed := m.HandleKey(KeyUp); committed {
		t.Fatal("up must not commit")
	}
}

func TestRenderMarksCursorAndShowsHeader(t *testing.T) {
	m := NewModel("launcher", []string{"config   config.yaml", "listen   0.0.0.0:8080"}, testItems(), 0)
	out := m.Render(0)

	for _, want := range []string{
		"Kestrel — launcher",
		"config   config.yaml",
		"listen   0.0.0.0:8080",
		"❯ Start the server",
		"  Run preflight",
		"listen and serve",
		"↑/↓ or j/k move",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("render is missing %q:\n%s", want, out)
		}
	}

	m.Move(1)
	if !strings.Contains(m.Render(0), "❯ Run preflight") {
		t.Fatal("moving the cursor must move the marker")
	}
}

func TestRenderEmptyMenu(t *testing.T) {
	m := NewModel("launcher", nil, nil, 0)
	if !strings.Contains(m.Render(0), "(no actions available)") {
		t.Fatal("an empty menu should say so")
	}
}

func TestRenderClipsToWidth(t *testing.T) {
	m := NewModel("launcher", nil, []Item{{Action: ActionQuit, Title: "a very long title indeed", Help: "and a long help line too"}}, 0)
	out := m.Render(10)
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "\x1b") {
			continue // the dim/help hint line is control-sequence wrapped
		}
		if r := []rune(line); len(r) > 10 {
			t.Fatalf("line %q is wider than 10 runes", line)
		}
	}
}

func TestClipKeepsMultibyteIntact(t *testing.T) {
	if got := clip("abcd", 0); got != "abcd" {
		t.Fatalf("width 0 must not clip, got %q", got)
	}
	if got := clip("abcdef", 4); got != "abc…" {
		t.Fatalf("clip to 4 = %q, want %q", got, "abc…")
	}
	if got := clip("é", 1); got != "é" {
		t.Fatalf("clip to 1 must keep the rune whole, got %q", got)
	}
}

func TestAppendLogTrimsToCapacity(t *testing.T) {
	m := NewModel("t", nil, testItems(), 3)
	m.AppendLog("a", "b", "c", "d", "e")
	got := m.Log()
	if len(got) != 3 || got[0] != "c" || got[2] != "e" {
		t.Fatalf("log = %v, want the last three lines [c d e]", got)
	}
}

func TestDecodeKey(t *testing.T) {
	cases := []struct {
		in   string
		want Key
		n    int
	}{
		{"", KeyNone, 0},
		{"q", KeyQuit, 1},
		{"Q", KeyQuit, 1},
		{"\x03", KeyQuit, 1},
		{"\r", KeyEnter, 1},
		{"\n", KeyEnter, 1},
		{"k", KeyUp, 1},
		{"j", KeyDown, 1},
		{"\x1b[A", KeyUp, 3},
		{"\x1b[B", KeyDown, 3},
		{"\x1bOA", KeyUp, 3},
		{"\x1b[Z", KeyNone, 3},
		{"\x1b", KeyQuit, 1},
		{"x", KeyNone, 1},
	}
	for _, c := range cases {
		got, n := DecodeKey([]byte(c.in))
		if got != c.want || n != c.n {
			t.Errorf("DecodeKey(%q) = (%v, %d), want (%v, %d)", c.in, got, n, c.want, c.n)
		}
	}
}

// fakeReader feeds a scripted key sequence to Run.
type fakeReader struct {
	keys []Key
	i    int
	err  error
}

func (f *fakeReader) ReadKey() (Key, error) {
	if f.i >= len(f.keys) {
		if f.err != nil {
			return KeyNone, f.err
		}
		return KeyNone, io.EOF
	}
	k := f.keys[f.i]
	f.i++
	return k, nil
}

func TestRunExecutesActionThenQuits(t *testing.T) {
	m := NewModel("launcher", nil, testItems(), 0)
	reader := &fakeReader{keys: []Key{KeyDown, KeyEnter, KeyQuit}}
	out := &strings.Builder{}
	calls := 0
	actions := map[Action]func() ([]string, error){
		ActionPreflight: func() ([]string, error) {
			calls++
			return []string{"preflight: 0 blocking issues"}, nil
		},
	}

	action, err := Run(Options{Model: m, Reader: reader, Out: out, Width: 80, Actions: actions})
	if err != nil {
		t.Fatalf("Run returned error: %v", err)
	}
	if action != ActionQuit {
		t.Fatalf("Run ended on %q, want quit", action)
	}
	if calls != 1 {
		t.Fatalf("preflight handler ran %d times, want 1", calls)
	}
	if !strings.Contains(strings.Join(m.Log(), "\n"), "preflight: 0 blocking issues") {
		t.Fatalf("action output was not logged: %v", m.Log())
	}
	if !strings.Contains(out.String(), "\x1b[2J") {
		t.Fatal("the driver should clear the screen before each render")
	}
}

func TestRunStartServerReturns(t *testing.T) {
	m := NewModel("launcher", nil, testItems(), 0)
	reader := &fakeReader{keys: []Key{KeyEnter}}
	action, err := Run(Options{Model: m, Reader: reader, Out: io.Discard, Width: 0})
	if err != nil {
		t.Fatalf("Run returned error: %v", err)
	}
	if action != ActionStartServer {
		t.Fatalf("enter on the first item ended on %q, want start-server", action)
	}
}

func TestRunLogsMissingHandlerAndActionError(t *testing.T) {
	items := []Item{
		{Action: ActionStartServer, Title: "Start the server"},
		{Action: Action("mystery"), Title: "Mystery"},
	}
	m := NewModel("launcher", nil, items, 0)
	reader := &fakeReader{keys: []Key{KeyDown, KeyEnter, KeyQuit}}
	if _, err := Run(Options{Model: m, Reader: reader, Out: io.Discard}); err != nil {
		t.Fatalf("Run returned error: %v", err)
	}
	if !strings.Contains(strings.Join(m.Log(), "\n"), "no handler is wired") {
		t.Fatalf("a missing handler must be reported: %v", m.Log())
	}
}

func TestRunReportsActionError(t *testing.T) {
	items := []Item{{Action: ActionPreflight, Title: "Run preflight"}}
	m := NewModel("launcher", nil, items, 0)
	reader := &fakeReader{keys: []Key{KeyEnter, KeyQuit}}
	actions := map[Action]func() ([]string, error){
		ActionPreflight: func() ([]string, error) { return []string{"partial output"}, errors.New("blocked") },
	}
	if _, err := Run(Options{Model: m, Reader: reader, Out: io.Discard, Actions: actions}); err != nil {
		t.Fatalf("Run returned error: %v", err)
	}
	log := strings.Join(m.Log(), "\n")
	if !strings.Contains(log, "partial output") || !strings.Contains(log, "error: blocked") {
		t.Fatalf("an action error must be logged, not swallowed: %v", m.Log())
	}
}

func TestRunReadErrorEndsSession(t *testing.T) {
	m := NewModel("launcher", nil, testItems(), 0)
	reader := &fakeReader{err: errors.New("tty gone")}
	_, err := Run(Options{Model: m, Reader: reader, Out: io.Discard})
	if err == nil || !strings.Contains(err.Error(), "tty gone") {
		t.Fatalf("a read error must surface, got %v", err)
	}
}

func TestRunRequiresDependencies(t *testing.T) {
	if _, err := Run(Options{}); err == nil {
		t.Fatal("Run must refuse to start without a model, reader and output")
	}
	if _, err := Run(Options{Model: NewModel("t", nil, nil, 0), Reader: &fakeReader{}}); err == nil {
		t.Fatal("Run must refuse to start without an output writer")
	}
}

func TestNewTerminalReaderRejectsNonTerminal(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "tui")
	if err != nil {
		t.Fatalf("temp file: %v", err)
	}
	defer f.Close()
	if _, err := NewTerminalReader(f); err == nil {
		t.Fatal("a regular file is not a terminal")
	}
	if _, err := NewTerminalReader(nil); err == nil {
		t.Fatal("NewTerminalReader must reject a nil file")
	}
}
