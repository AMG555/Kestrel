package main

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"kestrel/internal/clierr"
	"kestrel/internal/configschema"
)

// configCommandOptions carries the parsed `kestrel config` invocation.
type configCommandOptions struct {
	Action     string
	ConfigPath string
	JSON       bool
}

// runConfigCommand dispatches the `config` sub-actions without loading the
// server. `schema` prints the single JSON Schema description of Kestrel's
// configuration; `validate` checks a config file against it and reports every
// value the runtime would refuse or misread. A file with violations still
// exits non-zero so a CI step can gate on it.
func runConfigCommand(out io.Writer, opts configCommandOptions) error {
	switch strings.ToLower(strings.TrimSpace(opts.Action)) {
	case "schema":
		data, err := configschema.SchemaJSON(true)
		if err != nil {
			return clierr.Wrap(clierr.CodeConfig, err)
		}
		_, err = fmt.Fprintln(out, string(data))
		return err
	case "validate":
		path := strings.TrimSpace(opts.ConfigPath)
		if path == "" {
			return clierr.New(clierr.CodeUsage, "config validate requires -config <path>")
		}
		violations, err := configschema.ValidateFile(path)
		if err != nil {
			return clierr.Wrap(clierr.CodeConfig, err)
		}
		if opts.JSON {
			if violations == nil {
				violations = []configschema.Violation{}
			}
			enc := json.NewEncoder(out)
			enc.SetIndent("", "  ")
			return enc.Encode(map[string]any{
				"config":     path,
				"valid":      len(violations) == 0,
				"violations": violations,
			})
		}
		if len(violations) == 0 {
			fmt.Fprintf(out, "Config %s is schema-valid.\n", path)
			return nil
		}
		fmt.Fprintf(out, "%d value(s) in %s violate the config schema:\n", len(violations), path)
		for _, v := range violations {
			fmt.Fprintf(out, "  - %s\n", v.String())
		}
		return clierr.New(clierr.CodeConfig, fmt.Sprintf("%d value(s) in %s violate the config schema", len(violations), path))
	default:
		return clierr.New(clierr.CodeUsage, fmt.Sprintf("unknown config action %q (want: schema, validate)", opts.Action))
	}
}
