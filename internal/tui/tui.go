// Package tui implements a small, dependency-free terminal front door for a
// self-hosted or headless Kestrel operator.
//
// It is deliberately split in two: a pure Model (menu state, key handling,
// rendering) that a test can drive without a terminal, and a thin driver that
// puts a terminal in raw mode, renders the model and reads keys. The menu offers
// only actions the host supplies — the package itself knows nothing about
// preflight, configuration or scanning — so a "launcher" cannot quietly grow a
// second implementation of anything.
package tui

import (
	"fmt"
	"strings"
)

// Action names one thing the menu can ask the host to do. The set is a closed
// vocabulary so a host can switch on it exhaustively.
type Action string

const (
	// ActionPreflight runs the validate-only preflight.
	ActionPreflight Action = "preflight"
	// ActionConfigCheck validates the configuration against its schema.
	ActionConfigCheck Action = "config-check"
	// ActionScanModes lists the scan-depth tiers.
	ActionScanModes Action = "scan-modes"
	// ActionStartServer leaves the menu and starts the server.
	ActionStartServer Action = "start-server"
	// ActionQuit leaves the menu without starting anything.
	ActionQuit Action = "quit"
)

// Key is a decoded keypress the menu understands.
type Key int

const (
	// KeyNone is a key the menu ignores.
	KeyNone Key = iota
	// KeyUp moves the selection up.
	KeyUp
	// KeyDown moves the selection down.
	KeyDown
	// KeyEnter selects the current item.
	KeyEnter
	// KeyQuit leaves the menu.
	KeyQuit
)

// Item is one menu entry.
type Item struct {
	// Action is what selecting the item asks the host to do.
	Action Action `json:"action"`
	// Title is the short label.
	Title string `json:"title"`
	// Help is the one-line explanation.
	Help string `json:"help"`
}

// DefaultLogCapacity bounds the retained output lines so a long session cannot
// grow without limit.
const DefaultLogCapacity = 200

// Model is the pure menu state. It holds no terminal and performs no I/O, so it
// is fully testable by calling its methods and inspecting Render.
type Model struct {
	title  string
	header []string
	items  []Item
	cursor int
	log    []string
	logCap int
}

// NewModel builds a menu over items, with an optional banner under the title.
func NewModel(title string, header []string, items []Item, logCapacity int) *Model {
	if logCapacity <= 0 {
		logCapacity = DefaultLogCapacity
	}
	return &Model{
		title:  title,
		header: header,
		items:  items,
		logCap: logCapacity,
	}
}

// Items returns the menu entries.
func (m *Model) Items() []Item { return m.items }

// Cursor is the index of the selected item.
func (m *Model) Cursor() int { return m.cursor }

// Selected returns the current item, or false when the menu is empty.
func (m *Model) Selected() (Item, bool) {
	if len(m.items) == 0 {
		return Item{}, false
	}
	return m.items[m.cursor], true
}

// Move changes the selection by delta, wrapping at the ends. A single-item menu
// stays put.
func (m *Model) Move(delta int) {
	n := len(m.items)
	if n == 0 {
		return
	}
	m.cursor = ((m.cursor+delta)%n + n) % n
}

// HandleKey applies a keypress. It returns true with an action when the user
// committed a choice (Enter on an item, or the quit key); navigation returns an
// empty action and false.
func (m *Model) HandleKey(k Key) (Action, bool) {
	switch k {
	case KeyUp:
		m.Move(-1)
	case KeyDown:
		m.Move(1)
	case KeyQuit:
		return ActionQuit, true
	case KeyEnter:
		if item, ok := m.Selected(); ok {
			return item.Action, true
		}
	}
	return "", false
}

// AppendLog adds lines to the retained output, trimming the oldest beyond the
// capacity.
func (m *Model) AppendLog(lines ...string) {
	m.log = append(m.log, lines...)
	if len(m.log) > m.logCap {
		m.log = m.log[len(m.log)-m.logCap:]
	}
}

// Log returns the retained output lines.
func (m *Model) Log() []string { return m.log }

// cursorMark is the selected-item marker; a non-selected item is indented the
// same width so the columns line up.
const cursorMark = "❯ "
const noMark = "  "

// Render returns the whole screen as text, without any terminal control
// sequences (the driver clears the screen). width bounds each line; a
// non-positive width means no bound.
func (m *Model) Render(width int) string {
	var b strings.Builder
	b.WriteString(clip("Kestrel"+separator+m.title, width) + "\n")
	for _, line := range m.header {
		b.WriteString(clip("  "+line, width) + "\n")
	}
	b.WriteString("\n")
	if len(m.items) == 0 {
		b.WriteString("  (no actions available)\n")
	}
	for i, item := range m.items {
		mark := noMark
		if i == m.cursor {
			mark = cursorMark
		}
		line := fmt.Sprintf("%s%s", mark, item.Title)
		if item.Help != "" {
			line = fmt.Sprintf("%s%s%s%s%s", mark, pad(item.Title, 22), dim, item.Help, reset)
		}
		b.WriteString(clip(line, width) + "\n")
	}
	if len(m.log) > 0 {
		b.WriteString("\n")
		for _, line := range m.log {
			b.WriteString("  " + clip(line, width-2) + "\n")
		}
	}
	b.WriteString("\n" + clip(dim+"↑/↓ or j/k move · enter select · q quit"+reset, width) + "\n")
	return b.String()
}

const (
	separator = " — "
	dim       = "\x1b[2m"
	reset     = "\x1b[0m"
)

// pad right-pads a label to width, leaving longer labels intact.
func pad(s string, width int) string {
	if len(s) >= width {
		return s
	}
	return s + strings.Repeat(" ", width-len(s))
}

// clip truncates s to width display columns; a non-positive width means no
// bound. It trims by rune so a multi-byte character is not split.
func clip(s string, width int) string {
	if width <= 0 {
		return s
	}
	r := []rune(s)
	if len(r) <= width {
		return s
	}
	if width == 1 {
		return string(r[:1])
	}
	return string(r[:width-1]) + "…"
}
