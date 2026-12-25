//go:build linux && (amd64 || arm64)

package toolsandbox

import (
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// seccompDataArchOffset and seccompDataNrOffset are the offsets of `arch` and
// `nr` in struct seccomp_data (the classic-BPF input for seccomp).
const (
	seccompDataNrOffset   = 0
	seccompDataArchOffset = 4
	// x32 syscall numbers set bit 30 on the shared x86_64 ABI. Rejecting them
	// prevents an x32 binary from using an ABI our syscall-number table does not
	// cover while still presenting the x86_64 audit arch.
	x32SyscallBit = 0x40000000
)

// networkDenySupported reports whether this host can install a seccomp network
// filter. The architecture is pinned by the build tag; PR_GET_SECCOMP confirms
// the kernel knows seccomp.
func networkDenySupported() bool {
	switch runtime.GOARCH {
	case "amd64", "arm64":
	default:
		return false
	}
	r, _, e := unix.Syscall6(unix.SYS_PRCTL, unix.PR_GET_SECCOMP, 0, 0, 0, 0, 0)
	return e == 0 && int(r) >= 0
}

// deniedNetworkSyscalls is the complete set of syscalls a sandboxed tool is
// refused. socket(2) blocks every protocol family (TCP, UDP, raw, Unix and
// packet), socketpair(2) blocks local socket pairs, the connection and
// send/receive calls block use of any inherited socket, and io_uring is blocked
// because its SQEs can issue socket operations without those syscall numbers
// appearing at the seccomp boundary.
func deniedNetworkSyscalls() []uint32 {
	return []uint32{
		unix.SYS_SOCKET,
		unix.SYS_CONNECT,
		unix.SYS_ACCEPT,
		unix.SYS_SENDTO,
		unix.SYS_RECVFROM,
		unix.SYS_SENDMSG,
		unix.SYS_RECVMSG,
		unix.SYS_SHUTDOWN,
		unix.SYS_BIND,
		unix.SYS_LISTEN,
		unix.SYS_GETSOCKNAME,
		unix.SYS_GETPEERNAME,
		unix.SYS_SOCKETPAIR,
		unix.SYS_SETSOCKOPT,
		unix.SYS_GETSOCKOPT,
		unix.SYS_ACCEPT4,
		unix.SYS_RECVMMSG,
		unix.SYS_SENDMMSG,
		unix.SYS_IO_URING_SETUP,
		unix.SYS_IO_URING_ENTER,
		unix.SYS_IO_URING_REGISTER,
	}
}

// expectedAuditArch is the audit architecture value seccomp reports for the
// native ABI this binary was built for.
func expectedAuditArch() uint32 {
	if runtime.GOARCH == "arm64" {
		return unix.AUDIT_ARCH_AARCH64
	}
	return unix.AUDIT_ARCH_X86_64
}

// networkDenyFilter builds the classic BPF program installed for a
// network-denied tool. It fails closed on an unexpected architecture or an x32
// syscall number (killing the process rather than allowing an unchecked ABI),
// returns EPERM for every denied syscall, and allows everything else so a tool
// can still read/write files, spawn children and do ordinary computation.
func networkDenyFilter() []unix.SockFilter {
	insn := func(code uint16, jt, jf uint8, k uint32) unix.SockFilter {
		return unix.SockFilter{Code: code, Jt: jt, Jf: jf, K: k}
	}
	const (
		load  = unix.BPF_LD | unix.BPF_W | unix.BPF_ABS
		jeq   = unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K
		jge   = unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K
		ret   = unix.BPF_RET | unix.BPF_K
		allow = unix.SECCOMP_RET_ALLOW
		deny  = unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)
		kill  = unix.SECCOMP_RET_KILL_PROCESS
	)
	program := make([]unix.SockFilter, 0, 8+2*len(deniedNetworkSyscalls()))
	// Load seccomp_data.arch; an unexpected ABI cannot be filtered consistently.
	program = append(program, insn(load, 0, 0, seccompDataArchOffset))
	program = append(program, insn(jeq, 1, 0, expectedAuditArch()))
	program = append(program, insn(ret, 0, 0, kill))
	// Load seccomp_data.nr and reject x32 call numbers (>= 1<<30).
	program = append(program, insn(load, 0, 0, seccompDataNrOffset))
	program = append(program, insn(jge, 0, 1, x32SyscallBit))
	program = append(program, insn(ret, 0, 0, kill))
	for _, nr := range deniedNetworkSyscalls() {
		program = append(program, insn(jeq, 0, 1, nr))
		program = append(program, insn(ret, 0, 0, deny))
	}
	program = append(program, insn(ret, 0, 0, allow))
	return program
}

// applyNetworkDenial installs the seccomp filter on the calling thread. The
// caller has pinned its OS thread and execs the target immediately afterwards,
// so the target and every descendant inherit the filter across fork and exec.
func applyNetworkDenial() error {
	if !networkDenySupported() {
		return errUnsupported
	}
	filter := networkDenyFilter()
	if len(filter) == 0 || len(filter) > 4096 {
		return fmt.Errorf("tool sandbox: invalid seccomp filter length %d", len(filter))
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("tool sandbox: set no_new_privs: %w", err)
	}
	prog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	_, _, e := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, 0, uintptr(unsafe.Pointer(&prog)))
	if e != 0 {
		return fmt.Errorf("tool sandbox: install seccomp network filter: %w", e)
	}
	return nil
}
