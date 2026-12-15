//go:build !unix

package toolsandbox

// execTarget is unreachable off Unix, because a command is only ever wrapped
// through the helper when Landlock confinement is available, which is Linux
// only.
func execTarget(_ string, _ []string) error { return errUnsupported }
