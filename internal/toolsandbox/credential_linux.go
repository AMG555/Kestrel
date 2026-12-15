//go:build linux

package toolsandbox

import (
	"os"
	"os/exec"
	"syscall"
)

// credentialPermitted reports whether this process may change a child's
// identity, which needs the privilege to setuid.
func credentialPermitted() bool {
	return os.Geteuid() == 0
}

// applyCredential drops the command to the given unprivileged identity.
func applyCredential(cmd *exec.Cmd, uid, gid int) {
	if cmd == nil {
		return
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Credential = &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}
}
