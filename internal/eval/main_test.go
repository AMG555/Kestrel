package eval

import (
	"os"
	"testing"

	"kestrel/internal/toolsandbox"
)

// TestMain mirrors the entry point of the real server binary: when the tool
// sandbox re-executes this binary to confine one tool subprocess, the helper
// must run before the test framework. Without this the sandbox's self re-exec
// would land in the test runner instead of the helper — which is harmless in
// production (the server binary dispatches it in main) but would re-run the
// whole suite under `go test`.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == toolsandbox.HelperCommand {
		os.Exit(toolsandbox.RunHelper(os.Args[2:]))
	}
	os.Exit(m.Run())
}
