//go:build !unix

package autofix

import "os/exec"

// configureProcessGroup is a no-op off Unix.
func configureProcessGroup(_ *exec.Cmd) {}

// killProcessGroup kills the direct child off Unix; process-group control is
// only provided by the Unix implementation.
func killProcessGroup(cmd *exec.Cmd) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	return cmd.Process.Kill()
}
