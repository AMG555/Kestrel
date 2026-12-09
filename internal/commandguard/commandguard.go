// Package commandguard hardens live tool execution.
//
// It provides a quote-aware parser for command lines and a validator that
// rejects shell control operators (command chaining, redirection, command
// substitution, variable expansion) unless explicitly permitted, plus an
// optional executable allowlist. The intent is that target-facing commands are
// executed directly (exec.Command(program, args...)) and never handed to a
// shell: a command that only makes sense through "sh -c" is rejected here rather
// than silently interpreted by one.
package commandguard

import (
	"fmt"
	"path/filepath"
	"strings"
)

// Result is a parsed, validated command line.
type Result struct {
	Raw     string
	Argv    []string
	Program string
}

// Options controls validation.
type Options struct {
	// AllowedPrograms, when non-empty, restricts the executable to these base
	// names (or path suffixes). Comparison is case-insensitive on the base name.
	AllowedPrograms []string
	// AllowShellOperators disables metacharacter rejection. It should stay false
	// whenever the command runs without a shell.
	AllowShellOperators bool
}

// ErrShellOperator indicates the command line contained a shell control operator.
type ErrShellOperator struct {
	Operator string
	Index    int
}

func (e *ErrShellOperator) Error() string {
	return fmt.Sprintf("command line contains shell operator %q at offset %d; commands must be executed without a shell", e.Operator, e.Index)
}

// ErrNotAllowed indicates the executable is not in the allowlist.
type ErrNotAllowed struct{ Program string }

func (e *ErrNotAllowed) Error() string {
	return fmt.Sprintf("executable %q is not in the allowlist", e.Program)
}

// ErrEmptyCommand indicates a blank command line.
type ErrEmptyCommand struct{}

func (e *ErrEmptyCommand) Error() string { return "empty command line" }

// Parse tokenizes a command line using shell-like quoting rules (single quotes
// are literal, double quotes group with backslash escapes), without invoking a
// shell. It does not reject metacharacters; use Validate for that.
func Parse(cmdline string) ([]string, error) {
	var (
		tokens             []string
		cur                strings.Builder
		haveCur            bool
		inSingle, inDouble bool
		escaped            bool
	)
	flush := func() {
		if haveCur {
			tokens = append(tokens, cur.String())
			cur.Reset()
			haveCur = false
		}
	}

	for i := 0; i < len(cmdline); i++ {
		c := cmdline[i]
		switch {
		case escaped:
			cur.WriteByte(c)
			escaped = false
			haveCur = true
		case inSingle:
			if c == '\'' {
				inSingle = false
			} else {
				cur.WriteByte(c)
			}
			haveCur = true
		case inDouble:
			switch c {
			case '"':
				inDouble = false
			case '\\':
				escaped = true
			default:
				cur.WriteByte(c)
			}
			haveCur = true
		case c == '\'':
			inSingle = true
			haveCur = true
		case c == '"':
			inDouble = true
			haveCur = true
		case c == '\\':
			escaped = true
			haveCur = true
		case c == ' ' || c == '\t':
			flush()
		default:
			cur.WriteByte(c)
			haveCur = true
		}
	}
	if inSingle {
		return nil, fmt.Errorf("unterminated single quote")
	}
	if inDouble {
		return nil, fmt.Errorf("unterminated double quote")
	}
	if escaped {
		return nil, fmt.Errorf("trailing escape character")
	}
	flush()
	return tokens, nil
}

// Validate parses cmdline, rejects shell control operators (unless permitted),
// and enforces the executable allowlist. It returns the parsed command on
// success.
func Validate(cmdline string, opts Options) (*Result, error) {
	if strings.TrimSpace(cmdline) == "" {
		return nil, &ErrEmptyCommand{}
	}
	if !opts.AllowShellOperators {
		if op, idx, found := findShellOperator(cmdline); found {
			return nil, &ErrShellOperator{Operator: op, Index: idx}
		}
	}
	argv, err := Parse(cmdline)
	if err != nil {
		return nil, err
	}
	if len(argv) == 0 {
		return nil, &ErrEmptyCommand{}
	}
	prog := argv[0]
	if len(opts.AllowedPrograms) > 0 && !programAllowed(prog, opts.AllowedPrograms) {
		return nil, &ErrNotAllowed{Program: prog}
	}
	return &Result{Raw: cmdline, Argv: argv, Program: prog}, nil
}

// programAllowed reports whether prog's base name matches any allowed entry.
func programAllowed(prog string, allowed []string) bool {
	base := strings.ToLower(filepath.Base(prog))
	for _, a := range allowed {
		a = strings.TrimSpace(a)
		if a == "" {
			continue
		}
		la := strings.ToLower(a)
		if base == la || strings.ToLower(prog) == la || strings.HasSuffix(strings.ToLower(prog), "/"+la) {
			return true
		}
	}
	return false
}

// findShellOperator scans the raw command line for control operators that only
// have meaning when interpreted by a shell: command separators, pipes,
// backgrounding, redirection, command substitution and variable expansion.
// Operators inside single quotes are literal and ignored. Returns the offending
// operator and its byte offset.
func findShellOperator(cmdline string) (string, int, bool) {
	var inSingle, inDouble bool
	for i := 0; i < len(cmdline); i++ {
		c := cmdline[i]
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		if c == '\'' {
			inSingle = true
			continue
		}
		if inDouble {
			// Inside double quotes a bare backslash escapes the next byte.
			if c == '\\' {
				i++
				continue
			}
			if c == '"' {
				inDouble = false
				continue
			}
			// $ and ` still expand inside double quotes; $(...)/${...} too.
			if c == '$' || c == '`' {
				return string(c), i, true
			}
			continue
		}
		switch c {
		case ';', '|', '&', '<', '>', '`', '\n', '\r':
			return string(c), i, true
		case '$':
			return "$", i, true
		case '"':
			inDouble = true
		case '(', ')':
			// Only control operators in command position in real shells; be
			// conservative and reject bare parentheses too, since a command
			// that needs them needs a shell. Quoted parentheses are fine.
			return string(c), i, true
		}
	}
	return "", 0, false
}
