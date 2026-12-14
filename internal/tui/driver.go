package tui

import (
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"golang.org/x/term"
)

// KeyReader decodes keypresses for the driver.
type KeyReader interface {
	// ReadKey blocks for the next keypress.
	ReadKey() (Key, error)
}

// escSequenceTimeout bounds how long the reader waits for the rest of an escape
// sequence before treating a lone ESC as the quit key.
const escSequenceTimeout = 40 * time.Millisecond

// DecodeKey decodes the leading keypress in b and reports how many bytes it
// consumed. It understands the ANSI arrow sequences (`ESC [ A/B`, also the
// `ESC O` form), vim `j`/`k`, enter (`\r` or `\n`), and quit (`q`, a lone `ESC`,
// or control-C). Any other byte consumes one byte as KeyNone.
func DecodeKey(b []byte) (key Key, consumed int) {
	if len(b) == 0 {
		return KeyNone, 0
	}
	switch b[0] {
	case 0x03, 'q', 'Q':
		return KeyQuit, 1
	case '\r', '\n':
		return KeyEnter, 1
	case 'k':
		return KeyUp, 1
	case 'j':
		return KeyDown, 1
	case 0x1b:
		if len(b) >= 3 && (b[1] == '[' || b[1] == 'O') {
			switch b[2] {
			case 'A':
				return KeyUp, 3
			case 'B':
				return KeyDown, 3
			}
			return KeyNone, 3
		}
		return KeyQuit, 1
	}
	return KeyNone, 1
}

// TerminalReader reads keys from a terminal, putting it into raw mode first.
//
// It reads through a background goroutine so an escape sequence that arrives in
// more than one chunk can be reassembled: a terminal cannot be read with a
// deadline, so the goroutine streams bytes into a channel and ReadKey waits on a
// timer for the tail of a sequence.
type TerminalReader struct {
	f       *os.File
	bytes   chan byte
	errs    chan error
	started bool
	restore func()
}

// NewTerminalReader puts f into raw mode. Close restores the terminal, so a
// caller must always call it.
func NewTerminalReader(f *os.File) (*TerminalReader, error) {
	if f == nil {
		return nil, errors.New("tui: no input file")
	}
	if !term.IsTerminal(int(f.Fd())) {
		return nil, errors.New("tui: input is not a terminal")
	}
	state, err := term.MakeRaw(int(f.Fd()))
	if err != nil {
		return nil, err
	}
	return &TerminalReader{
		f:       f,
		restore: func() { _ = term.Restore(int(f.Fd()), state) },
	}, nil
}

// Close restores the terminal. It is safe to call more than once.
func (t *TerminalReader) Close() error {
	if t.restore != nil {
		t.restore()
		t.restore = nil
	}
	return nil
}

// start launches the byte-reading goroutine once. The goroutine is left blocked
// on the terminal when the process is done with it; the process is short-lived,
// so it is not worth a goroutine leak in theory rather than a clean exit in
// practice.
func (t *TerminalReader) start() {
	if t.started {
		return
	}
	t.started = true
	t.bytes = make(chan byte, 64)
	t.errs = make(chan error, 1)
	go func() {
		buf := make([]byte, 16)
		for {
			n, err := t.f.Read(buf)
			for i := 0; i < n; i++ {
				t.bytes <- buf[i]
			}
			if err != nil {
				t.errs <- err
				return
			}
			if n == 0 {
				t.errs <- io.EOF
				return
			}
		}
	}()
}

// ReadKey blocks for the next keypress.
func (t *TerminalReader) ReadKey() (Key, error) {
	t.start()
	var pending []byte
	for {
		if len(pending) == 0 {
			b, err := t.next()
			if err != nil {
				return KeyNone, err
			}
			pending = append(pending, b)
			continue
		}
		key, n := DecodeKey(pending)
		// A bare ESC may be the start of an arrow sequence that has not
		// arrived yet; wait briefly for the rest rather than quitting.
		if pending[0] == 0x1b && len(pending) < 3 {
			if b, ok := t.nextTimeout(); ok {
				pending = append(pending, b)
				continue
			}
		}
		pending = pending[n:]
		if key != KeyNone {
			return key, nil
		}
	}
}

// next returns the next byte or the reader's terminal error.
func (t *TerminalReader) next() (byte, error) {
	select {
	case b := <-t.bytes:
		return b, nil
	case err := <-t.errs:
		return 0, err
	}
}

// nextTimeout waits briefly for one more byte, for the tail of an escape
// sequence.
func (t *TerminalReader) nextTimeout() (byte, bool) {
	timer := time.NewTimer(escSequenceTimeout)
	defer timer.Stop()
	select {
	case b := <-t.bytes:
		return b, true
	case <-t.errs:
		return 0, false
	case <-timer.C:
		return 0, false
	}
}

// Options configures Run.
type Options struct {
	// Model is the menu to drive.
	Model *Model
	// Reader yields keypresses.
	Reader KeyReader
	// Out receives the rendered screen.
	Out io.Writer
	// Width bounds each rendered line; a non-positive width means no bound.
	Width int
	// Actions maps an item's action to the host's implementation, returning the
	// lines to show. A missing handler is reported in the log, not fatal.
	Actions map[Action]func() ([]string, error)
}

// Run drives the menu until the user quits or chooses to start the server, and
// returns the action that ended the session. An action that fails is reported in
// the log and the menu stays open; a read error ends the session.
func Run(opts Options) (Action, error) {
	if opts.Model == nil || opts.Reader == nil || opts.Out == nil {
		return ActionQuit, errors.New("tui: model, reader and output are required")
	}
	for {
		fmt.Fprint(opts.Out, "\x1b[2J\x1b[H")
		fmt.Fprint(opts.Out, opts.Model.Render(opts.Width))

		key, err := opts.Reader.ReadKey()
		if err != nil {
			return ActionQuit, err
		}
		action, committed := opts.Model.HandleKey(key)
		if !committed {
			continue
		}
		switch action {
		case ActionQuit, ActionStartServer:
			return action, nil
		default:
			runAction(opts.Model, action, opts.Actions)
		}
	}
}

// runAction runs one menu action and appends its output (and any error) to the
// model's log. A missing handler is reported rather than ignored.
func runAction(m *Model, action Action, actions map[Action]func() ([]string, error)) {
	fn := actions[action]
	if fn == nil {
		m.AppendLog(fmt.Sprintf("no handler is wired for %q", action))
		return
	}
	m.AppendLog("")
	lines, err := fn()
	m.AppendLog(lines...)
	if err != nil {
		m.AppendLog("error: " + err.Error())
	}
}
