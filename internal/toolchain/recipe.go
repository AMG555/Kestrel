// Package toolchain inspects the external scanner toolchain described by the
// tool recipes in tools/*.yaml and plans curated, opt-in installations.
//
// The package is deliberately read-only unless Apply is called. Inspection
// resolves each enabled recipe's command on PATH and, for Python helper
// recipes, checks the direct third-party modules their embedded source imports.
// Disabled and internal recipes require nothing and are reported as skipped.
package toolchain

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"kestrel/internal/config"
)

const maxRecipeFileBytes = 8 << 20

// Recipe is one tool recipe as needed for dependency inspection.
type Recipe struct {
	Name        string   `json:"name"`
	Source      string   `json:"source,omitempty"`
	Command     string   `json:"command"`
	Args        []string `json:"-"`
	Description string   `json:"description,omitempty"`
	Enabled     bool     `json:"enabled"`
	Internal    bool     `json:"internal,omitempty"`
}

type recipeFile struct {
	Name             string   `yaml:"name"`
	Command          string   `yaml:"command"`
	Args             []string `yaml:"args"`
	ShortDescription string   `yaml:"short_description"`
	Description      string   `yaml:"description"`
	Enabled          bool     `yaml:"enabled"`
}

// LoadDir reads every *.yaml / *.yml recipe from dir in deterministic filename
// order. A malformed or oversized file fails the load rather than being
// silently omitted. The directory itself must exist.
func LoadDir(dir string) ([]Recipe, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return nil, fmt.Errorf("tools directory is empty")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read tools directory %s: %w", dir, err)
	}
	recipes := make([]Recipe, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !strings.HasSuffix(name, ".yaml") && !strings.HasSuffix(name, ".yml") {
			continue
		}
		path := filepath.Join(dir, name)
		info, err := entry.Info()
		if err != nil {
			return nil, fmt.Errorf("stat recipe %s: %w", path, err)
		}
		if info.Size() > maxRecipeFileBytes {
			return nil, fmt.Errorf("recipe %s is too large (%d bytes, max %d)", path, info.Size(), maxRecipeFileBytes)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read recipe %s: %w", path, err)
		}
		data = bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})
		var rf recipeFile
		if err := yaml.Unmarshal(data, &rf); err != nil {
			return nil, fmt.Errorf("parse recipe %s: %w", path, err)
		}
		recipe := Recipe{
			Name:        strings.TrimSpace(rf.Name),
			Source:      path,
			Command:     strings.TrimSpace(rf.Command),
			Args:        append([]string(nil), rf.Args...),
			Description: firstNonEmpty(strings.TrimSpace(rf.ShortDescription), strings.TrimSpace(rf.Description)),
			Enabled:     rf.Enabled,
			Internal:    strings.HasPrefix(strings.TrimSpace(rf.Command), "internal:"),
		}
		if recipe.Name == "" {
			recipe.Name = strings.TrimSuffix(name, filepath.Ext(name))
		}
		recipes = append(recipes, recipe)
	}
	return recipes, nil
}

// FromConfigTools converts config-loaded tool definitions into recipes. Used by
// doctor and preflight, where config.Load has already merged tools_dir with any
// inline tools.
func FromConfigTools(tools []config.ToolConfig) []Recipe {
	out := make([]Recipe, 0, len(tools))
	for _, tool := range tools {
		cmd := strings.TrimSpace(tool.Command)
		desc := strings.TrimSpace(tool.ShortDescription)
		if desc == "" {
			desc = strings.TrimSpace(tool.Description)
		}
		if len(desc) > 160 {
			desc = desc[:157] + "..."
		}
		out = append(out, Recipe{
			Name:        strings.TrimSpace(tool.Name),
			Command:     cmd,
			Args:        append([]string(nil), tool.Args...),
			Description: desc,
			Enabled:     tool.Enabled,
			Internal:    strings.HasPrefix(cmd, "internal:"),
		})
	}
	return out
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// PythonImports extracts direct top-level imports from embedded Python source
// arguments. Only lines that begin an import statement are parsed; standard
// library modules and relative imports are dropped, and the result is mapped
// to sorted, unique top-level import names.
func PythonImports(args []string) []string {
	var source strings.Builder
	for _, arg := range args {
		if source.Len() > 0 {
			source.WriteByte('\n')
		}
		source.WriteString(arg)
		if source.Len() > 2<<20 {
			break
		}
	}
	return extractImports(source.String())
}

func extractImports(source string) []string {
	seen := make(map[string]bool)
	var modules []string
	add := func(raw string) {
		name := strings.TrimSpace(raw)
		if name == "" || strings.HasPrefix(name, ".") {
			return
		}
		if i := strings.IndexByte(name, '.'); i >= 0 {
			name = name[:i]
		}
		if name == "" || stdlibModules[name] {
			return
		}
		if !seen[name] {
			seen[name] = true
			modules = append(modules, name)
		}
	}
	lines := strings.Split(source, "\n")
	if len(lines) > 20000 {
		lines = lines[:20000]
	}
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		for _, stmt := range strings.Split(line, ";") {
			stmt = strings.TrimSpace(stmt)
			switch {
			case strings.HasPrefix(stmt, "from "):
				rest := strings.TrimSpace(strings.TrimPrefix(stmt, "from "))
				if rest == "" || strings.HasPrefix(rest, ".") {
					continue
				}
				name := rest
				if i := strings.IndexAny(name, " \t"); i >= 0 {
					name = name[:i]
				}
				if strings.Contains(name, ".") {
					name = name[:strings.IndexByte(name, '.')]
				}
				add(name)
			case strings.HasPrefix(stmt, "import "):
				rest := strings.TrimSpace(strings.TrimPrefix(stmt, "import "))
				for _, part := range strings.Split(rest, ",") {
					fields := strings.Fields(part)
					if len(fields) == 0 {
						break
					}
					add(fields[0])
				}
			}
		}
	}
	sort.Strings(modules)
	return modules
}

// stdlibModules is a conservative Python 3 standard-library name set. Modules
// outside it are treated as third-party requirements.
var stdlibModules = func() map[string]bool {
	names := []string{
		"__future__", "abc", "aifc", "argparse", "array", "ast", "asynchat", "asyncio", "asyncore",
		"atexit", "audioop", "base64", "bdb", "binascii", "binhex", "bisect", "builtins", "bz2",
		"calendar", "cgi", "cgitb", "chunk", "cmath", "cmd", "code", "codecs", "codeop", "collections",
		"colorsys", "compileall", "concurrent", "configparser", "contextlib", "contextvars", "copy",
		"copyreg", "cProfile", "crypt", "csv", "ctypes", "curses", "dataclasses", "datetime", "dbm",
		"decimal", "difflib", "dis", "distutils", "doctest", "email", "encodings", "ensurepip", "enum",
		"errno", "faulthandler", "fcntl", "filecmp", "fileinput", "fnmatch", "fractions", "ftplib",
		"functools", "gc", "getopt", "getpass", "gettext", "glob", "graphlib", "grp", "gzip", "hashlib",
		"heapq", "hmac", "html", "http", "idlelib", "imaplib", "imghdr", "imp", "importlib", "inspect",
		"io", "ipaddress", "itertools", "json", "keyword", "lib2to3", "linecache", "locale", "logging",
		"lzma", "mailbox", "mailcap", "marshal", "math", "mimetypes", "mmap", "modulefinder", "msilib",
		"msvcrt", "multiprocessing", "netrc", "nis", "nntplib", "numbers", "operator", "optparse",
		"os", "ossaudiodev", "pathlib", "pdb", "pickle", "pickletools", "pipes", "pkgutil", "platform",
		"plistlib", "poplib", "posix", "posixpath", "pprint", "profile", "pstats", "pty", "pwd",
		"py_compile", "pyclbr", "pydoc", "queue", "quopri", "random", "re", "readline", "reprlib",
		"resource", "rlcompleter", "runpy", "sched", "secrets", "select", "selectors", "shelve",
		"shlex", "shutil", "signal", "site", "smtpd", "smtplib", "sndhdr", "socket", "socketserver",
		"sqlite3", "ssl", "stat", "statistics", "string", "stringprep", "struct", "subprocess",
		"sunau", "symtable", "sys", "sysconfig", "syslog", "tabnanny", "tarfile", "telnetlib", "tempfile",
		"termios", "test", "textwrap", "threading", "time", "timeit", "tkinter", "token", "tokenize",
		"tomllib", "trace", "traceback", "tracemalloc", "tty", "turtle", "turtledemo", "types",
		"typing", "unicodedata", "unittest", "urllib", "uu", "uuid", "venv", "warnings", "wave",
		"weakref", "webbrowser", "winreg", "winsound", "wsgiref", "xdrlib", "xml", "xmlrpc", "zipapp",
		"zipfile", "zipimport", "zlib", "zoneinfo",
	}
	out := make(map[string]bool, len(names))
	for _, n := range names {
		out[n] = true
	}
	return out
}()
