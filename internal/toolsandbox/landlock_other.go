//go:build !linux

package toolsandbox

// landlockSupported is false off Linux: the confinement is a Linux LSM and has
// no equivalent this package applies elsewhere.
func landlockSupported() bool { return false }

// applySandbox is unreachable off Linux, because a command is only wrapped when
// landlockSupported reported true.
func applySandbox(_ spec) error { return errUnsupported }
