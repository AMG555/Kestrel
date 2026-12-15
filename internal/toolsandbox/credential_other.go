//go:build !linux

package toolsandbox

import "os/exec"

// credentialPermitted is false off Linux: this package does not change a
// child's identity there, so a configured remap is reported as unenforced.
func credentialPermitted() bool { return false }

// applyCredential is a no-op off Linux.
func applyCredential(_ *exec.Cmd, _, _ int) {}
