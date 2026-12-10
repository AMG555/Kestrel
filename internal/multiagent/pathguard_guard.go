package multiagent

import (
	"fmt"
	"strings"

	"kestrel/internal/pathguard"
)

// pathguardDenyMessage returns a model-facing refusal when a file-tool argument
// names a path on the operator's credential deny list. The second result is
// false (and the message empty) when nothing is denied, so a caller can use it
// as a simple gate.
func pathguardDenyMessage(args map[string]interface{}) (string, bool) {
	pol := pathguard.Global()
	if !pol.Enabled() || len(args) == 0 {
		return "", false
	}
	path, rule, denied := pol.CheckArgs(args)
	if !denied {
		return "", false
	}
	return fmt.Sprintf("blocked by the credential path guard: %q matches the operator's deny rule %q. "+
		"Reading operator credentials is never part of an engagement; use files staged inside the workspace. "+
		"(configured by security.path_guard / security.denied_paths)", path, rule), true
}

// pathguardCommandDenyMessage returns a model-facing refusal when a shell
// command references a path on the operator's credential deny list.
func pathguardCommandDenyMessage(command string) (string, bool) {
	if strings.TrimSpace(command) == "" {
		return "", false
	}
	pol := pathguard.Global()
	if !pol.Enabled() {
		return "", false
	}
	rule, denied := pol.CheckCommand(command)
	if !denied {
		return "", false
	}
	return fmt.Sprintf("blocked by the credential path guard: the command references a path matching the operator's deny rule %q. "+
		"Collecting operator credentials is never part of an engagement; use files staged inside the workspace. "+
		"(configured by security.path_guard / security.denied_paths)", rule), true
}
