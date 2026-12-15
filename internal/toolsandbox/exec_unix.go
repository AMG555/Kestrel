//go:build unix

package toolsandbox

import (
	"os"
	"syscall"
)

// execTarget replaces the helper process image with the target program,
// inheriting the Landlock restriction applied to this thread and preserving the
// process id (and therefore the containment the process guard established).
func execTarget(target string, argv []string) error {
	return syscall.Exec(target, argv, os.Environ())
}
