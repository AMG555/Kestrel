package main

import (
	"fmt"
	"io"
	"strings"

	"kestrel/internal/wordlist"
)

// wordlistsCommandOptions carries a parsed `kestrel wordlists` invocation.
type wordlistsCommandOptions struct {
	Action string
	Name   string
	Query  string
	Limit  int
	Out    string
	JSON   bool
}

// runWordlistsCommand implements `kestrel wordlists <list|show|export>`. It
// reads only the lists embedded in the binary, so it works on a machine where
// the server has never run and writes nothing unless export asks it to.
func runWordlistsCommand(w io.Writer, opts wordlistsCommandOptions) error {
	action := strings.ToLower(strings.TrimSpace(opts.Action))
	if action == "" {
		action = "list"
	}
	switch action {
	case "list", "ls":
		return runWordlistsList(w, opts)
	case "show", "print":
		return runWordlistsShow(w, opts)
	case "export", "install":
		return runWordlistsExport(w, opts)
	default:
		return fmt.Errorf("unknown wordlists action %q (want: list, show, export)", opts.Action)
	}
}

func runWordlistsList(w io.Writer, opts wordlistsCommandOptions) error {
	lists, err := wordlist.Lists()
	if err != nil {
		return err
	}
	if opts.JSON {
		rows := make([]map[string]interface{}, 0, len(lists))
		for _, list := range lists {
			rows = append(rows, map[string]interface{}{
				"name":        list.Name,
				"title":       list.Title,
				"category":    list.Category,
				"description": list.Description,
				"entries":     len(list.Entries),
				"sha256":      list.SHA256,
			})
		}
		return writeJSONLine(w, map[string]interface{}{"count": len(rows), "lists": rows})
	}
	fmt.Fprintln(w, "Bundled wordlists (a quick first pass, not a SecLists replacement):")
	for _, list := range lists {
		fmt.Fprintf(w, "  %-20s %-12s %5d  %s\n", list.Name, list.Category, len(list.Entries), list.Title)
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Show entries with `kestrel wordlists show <name>`; write files for a scanner with")
	fmt.Fprintln(w, "`kestrel wordlists export -wordlists-out <dir>` or enable wordlists.enabled on the server.")
	return nil
}

func runWordlistsShow(w io.Writer, opts wordlistsCommandOptions) error {
	name := strings.TrimSpace(opts.Name)
	if name == "" {
		return fmt.Errorf("wordlists show needs a list name (see `kestrel wordlists list`)")
	}
	entries, err := wordlist.Select(name, opts.Query, opts.Limit)
	if err != nil {
		return err
	}
	list, err := wordlist.Get(name)
	if err != nil {
		return err
	}
	if opts.JSON {
		return writeJSONLine(w, map[string]interface{}{
			"name":      list.Name,
			"title":     list.Title,
			"query":     strings.TrimSpace(opts.Query),
			"entries":   entries,
			"returned":  len(entries),
			"total":     len(list.Entries),
			"sha256":    list.SHA256,
			"truncated": len(entries) < len(list.Entries) && strings.TrimSpace(opts.Query) == "",
		})
	}
	for _, entry := range entries {
		fmt.Fprintln(w, entry)
	}
	return nil
}

func runWordlistsExport(w io.Writer, opts wordlistsCommandOptions) error {
	dir := strings.TrimSpace(opts.Out)
	library := wordlist.NewLibrary(true, dir)
	installed, err := library.Install()
	if err != nil {
		return err
	}
	if opts.JSON {
		return writeJSONLine(w, map[string]interface{}{
			"dir":     library.Dir(),
			"count":   len(installed),
			"lists":   installed,
			"enabled": true,
		})
	}
	fmt.Fprintf(w, "Wrote %d wordlists to %s\n", len(installed), library.Dir())
	for _, item := range installed {
		fmt.Fprintf(w, "  %-20s %5d entries  %s\n", item.Name, item.Entries, item.Path)
	}
	return nil
}
