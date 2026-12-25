//go:build linux

package toolsandbox

import (
	"encoding/binary"
	"fmt"
	"unsafe"

	"golang.org/x/sys/unix"
)

// landlockRulePathBeneath is LANDLOCK_RULE_PATH_BENEATH, which x/sys does not
// export as a named constant.
const landlockRulePathBeneath = 1

// Filesystem access rights, named from the x/sys constants so the values cannot
// drift from the kernel's ABI.
const (
	accExecute    = uint64(unix.LANDLOCK_ACCESS_FS_EXECUTE)
	accWriteFile  = uint64(unix.LANDLOCK_ACCESS_FS_WRITE_FILE)
	accReadFile   = uint64(unix.LANDLOCK_ACCESS_FS_READ_FILE)
	accReadDir    = uint64(unix.LANDLOCK_ACCESS_FS_READ_DIR)
	accRemoveDir  = uint64(unix.LANDLOCK_ACCESS_FS_REMOVE_DIR)
	accRemoveFile = uint64(unix.LANDLOCK_ACCESS_FS_REMOVE_FILE)
	accMakeChar   = uint64(unix.LANDLOCK_ACCESS_FS_MAKE_CHAR)
	accMakeDir    = uint64(unix.LANDLOCK_ACCESS_FS_MAKE_DIR)
	accMakeReg    = uint64(unix.LANDLOCK_ACCESS_FS_MAKE_REG)
	accMakeSock   = uint64(unix.LANDLOCK_ACCESS_FS_MAKE_SOCK)
	accMakeFifo   = uint64(unix.LANDLOCK_ACCESS_FS_MAKE_FIFO)
	accMakeBlock  = uint64(unix.LANDLOCK_ACCESS_FS_MAKE_BLOCK)
	accMakeSym    = uint64(unix.LANDLOCK_ACCESS_FS_MAKE_SYM)
	accRefer      = uint64(unix.LANDLOCK_ACCESS_FS_REFER)
	accTruncate   = uint64(unix.LANDLOCK_ACCESS_FS_TRUNCATE)
)

// landlockABI returns the running kernel's Landlock ABI version, or an error
// when Landlock is not available. The version gates which access rights exist:
// REFER arrived in ABI 2, TRUNCATE in ABI 3.
func landlockABI() (int, error) {
	r, _, e := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
	if e != 0 {
		return 0, e
	}
	return int(r), nil
}

// landlockSupported reports whether this host can confine a process with
// Landlock.
func landlockSupported() bool {
	abi, err := landlockABI()
	return err == nil && abi >= 1
}

// readOnlyAccess is the set of rights a read-only rule grants: traverse and
// execute, read files and list directories. Nothing that writes.
func readOnlyAccess() uint64 {
	return accExecute | accReadFile | accReadDir
}

// writableAccess is the set of rights a writable rule grants, masked to the
// rights the running kernel understands so the ruleset is accepted on every
// supported ABI.
func writableAccess(abi int) uint64 {
	a := readOnlyAccess() | accWriteFile | accRemoveDir | accRemoveFile |
		accMakeChar | accMakeDir | accMakeReg | accMakeSock | accMakeFifo |
		accMakeBlock | accMakeSym
	if abi >= 2 {
		a |= accRefer
	}
	if abi >= 3 {
		a |= accTruncate
	}
	return a
}

// bytePtr returns a syscall argument pointer to the first byte of b. The caller
// must keep b alive for the duration of the call.
func bytePtr(b []byte) uintptr {
	return uintptr(unsafe.Pointer(&b[0]))
}

// landlockCreateRuleset creates a ruleset that handles access. Only the
// filesystem rights field is passed (the minimal struct), which every ABI
// accepts, so no network or scoping handling is requested.
func landlockCreateRuleset(handled uint64) (int, error) {
	attr := make([]byte, 8)
	binary.LittleEndian.PutUint64(attr, handled)
	r, _, e := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, bytePtr(attr), uintptr(len(attr)), 0)
	if e != 0 {
		return -1, e
	}
	return int(r), nil
}

// landlockAddPathRule grants access beneath path. The path-beneath attribute is
// a packed (uint64 access, int32 fd) pair, encoded by hand because Go cannot
// express the kernel's packed layout.
func landlockAddPathRule(rulesetFD int, path string, access uint64) error {
	fd, err := unix.Open(path, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("tool sandbox: open %s: %w", path, err)
	}
	defer unix.Close(fd)
	attr := make([]byte, 12)
	binary.LittleEndian.PutUint64(attr[0:8], access)
	binary.LittleEndian.PutUint32(attr[8:12], uint32(fd))
	_, _, e := unix.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, uintptr(rulesetFD), landlockRulePathBeneath, bytePtr(attr), 0, 0, 0)
	if e != 0 {
		return fmt.Errorf("tool sandbox: add rule for %s: %w", path, e)
	}
	return nil
}

// applyLandlock confines the calling thread (and every process it subsequently
// spawns) to read-only access everywhere except the declared writable paths.
func applyLandlock(sp spec) error {
	abi, err := landlockABI()
	if err != nil {
		return fmt.Errorf("tool sandbox: probe landlock: %w", err)
	}
	if abi < 1 {
		return errUnsupported
	}
	fd, err := landlockCreateRuleset(writableAccess(abi))
	if err != nil {
		return fmt.Errorf("tool sandbox: create ruleset: %w", err)
	}
	defer unix.Close(fd)
	for _, p := range sp.ReadOnly {
		if err := landlockAddPathRule(fd, p, readOnlyAccess()); err != nil {
			return err
		}
	}
	write := writableAccess(abi)
	for _, p := range sp.Writable {
		if err := landlockAddPathRule(fd, p, write); err != nil {
			return err
		}
	}
	for _, p := range sp.Devices {
		if err := landlockAddPathRule(fd, p, accWriteFile|accReadFile); err != nil {
			return err
		}
	}
	// Landlock cannot be applied without no_new_privs: otherwise a setuid
	// binary could escape the domain.
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("tool sandbox: set no_new_privs: %w", err)
	}
	_, _, e := unix.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, uintptr(fd), 0, 0)
	if e != 0 {
		return fmt.Errorf("tool sandbox: restrict self: %w", e)
	}
	return nil
}

// applySandbox confines the calling thread (and every process it subsequently
// spawns) according to sp. The filesystem and network restrictions are
// independent: a network-only sandbox applies just the seccomp filter, and a
// filesystem-only sandbox applies just Landlock. It must be called immediately
// before exec so the tool and its children inherit the restrictions and nothing
// Kestrel itself needs is constrained.
func applySandbox(sp spec) error {
	if !sp.EnforceFS && !sp.DenyNetwork {
		return fmt.Errorf("%w: empty sandbox ruleset", errUnsupported)
	}
	if sp.EnforceFS {
		if err := applyLandlock(sp); err != nil {
			return err
		}
	}
	if sp.DenyNetwork {
		if err := applyNetworkDenial(); err != nil {
			return err
		}
	}
	return nil
}
