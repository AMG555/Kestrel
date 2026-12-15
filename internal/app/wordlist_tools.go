package app

import (
	"context"
	"errors"

	"kestrel/internal/mcp"
	"kestrel/internal/mcp/builtin"
	"kestrel/internal/wordlist"

	"go.uber.org/zap"
)

// registerWordlistTools exposes the bundled wordlists to the agent. Scanners
// such as gobuster and feroxbuster take a file path, so the tools do two
// different jobs: wordlist_list names the lists and the path each was installed
// at, and wordlist_get samples the entries so an agent can choose a list — or a
// narrower query — before spending a run on it.
//
// The tools stay registered when the feature is off; they answer that it is
// unavailable, and why, rather than failing silently.
func registerWordlistTools(mcpServer *mcp.Server, library *wordlist.Library, logger *zap.Logger) {
	if mcpServer == nil || library == nil {
		return
	}

	unavailable := func(err error) *mcp.ToolResult {
		return textResult("bundled wordlists are unavailable: "+err.Error()+
			" (the operator must enable wordlists.enabled)", true)
	}

	mcpServer.RegisterTool(mcp.Tool{
		Name:             builtin.ToolWordlistList,
		ShortDescription: "List the bundled wordlists and their file paths",
		Description: "Return the wordlists bundled with Kestrel — common web paths, API paths, subdomains, parameter " +
			"names, usernames and passwords — with their entry counts, a description, and the absolute path each was " +
			"installed at when wordlists.enabled is set. Hand that path to a scanner's wordlist parameter. When the " +
			"feature is disabled the lists are described but no path is installed.",
		InputSchema: map[string]interface{}{
			"type":       "object",
			"properties": map[string]interface{}{},
		},
	}, func(_ context.Context, _ map[string]interface{}) (*mcp.ToolResult, error) {
		lists, err := wordlist.Lists()
		if err != nil {
			logger.Error("read bundled wordlists failed", zap.Error(err))
			return textResult("error: "+err.Error(), true), nil
		}
		paths := map[string]string{}
		payload := map[string]interface{}{
			"enabled": library.Enabled(),
			"dir":     library.Dir(),
		}
		if library.Enabled() {
			installed, err := library.Install()
			if err != nil {
				payload["reason"] = err.Error()
				logger.Warn("install bundled wordlists failed", zap.Error(err))
			} else {
				for _, item := range installed {
					paths[item.Name] = item.Path
				}
			}
		} else {
			payload["reason"] = wordlist.ErrDisabled.Error()
		}
		rows := make([]map[string]interface{}, 0, len(lists))
		for _, list := range lists {
			row := map[string]interface{}{
				"name":        list.Name,
				"title":       list.Title,
				"category":    list.Category,
				"description": list.Description,
				"entries":     len(list.Entries),
				"sha256":      list.SHA256,
			}
			if path := paths[list.Name]; path != "" {
				row["path"] = path
			}
			rows = append(rows, row)
		}
		payload["count"] = len(rows)
		payload["lists"] = rows
		return jsonResult(payload, false), nil
	})

	mcpServer.RegisterTool(mcp.Tool{
		Name:             builtin.ToolWordlistGet,
		ShortDescription: "Sample entries from a bundled wordlist",
		Description: "Return entries from a bundled wordlist, optionally filtered to those containing query (case-insensitive) " +
			"and capped at limit (default 100, maximum 1000). Use it to see what a list contains before running a scanner with " +
			"its path. Name must be one of the names wordlist_list reports.",
		InputSchema: map[string]interface{}{
			"type":     "object",
			"required": []string{"name"},
			"properties": map[string]interface{}{
				"name":  map[string]interface{}{"type": "string", "description": "List name from wordlist_list, for example paths-common."},
				"query": map[string]interface{}{"type": "string", "description": "Only return entries containing this text. Optional."},
				"limit": map[string]interface{}{"type": "integer", "description": "Maximum entries to return (default 100, maximum 1000)."},
			},
		},
	}, func(_ context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		if !library.Enabled() {
			return unavailable(wordlist.ErrDisabled), nil
		}
		name := browserStringArg(args, "name")
		if name == "" {
			return textResult("error: name is required; call wordlist_list for the available names", true), nil
		}
		limit := browserIntArg(args, "limit")
		query := browserStringArg(args, "query")
		entries, err := wordlist.Select(name, query, limit)
		if err != nil {
			if errors.Is(err, wordlist.ErrUnknown) {
				return textResult("error: "+err.Error()+"; call wordlist_list for the available names", true), nil
			}
			logger.Error("select bundled wordlist entries failed", zap.Error(err))
			return textResult("error: "+err.Error(), true), nil
		}
		list, err := wordlist.Get(name)
		if err != nil {
			return textResult("error: "+err.Error(), true), nil
		}
		effective := limit
		if effective <= 0 {
			effective = wordlist.DefaultLimit
		}
		if effective > wordlist.MaxLimit {
			effective = wordlist.MaxLimit
		}
		return jsonResult(map[string]interface{}{
			"name":          list.Name,
			"title":         list.Title,
			"description":   list.Description,
			"query":         query,
			"entries":       entries,
			"returned":      len(entries),
			"total":         len(list.Entries),
			"limit_reached": len(entries) >= effective,
		}, false), nil
	})
}
