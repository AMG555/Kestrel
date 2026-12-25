//go:build !linux || (!amd64 && !arm64)

package toolsandbox

// networkDenySupported is false on platforms without the Linux amd64/arm64
// seccomp implementation. Required mode fails closed when network denial is
// requested there.
func networkDenySupported() bool { return false }

// applyNetworkDenial is unreachable where networkDenySupported is false.
func applyNetworkDenial() error { return errUnsupported }
