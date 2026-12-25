//go:build linux && (amd64 || arm64)

package toolsandbox

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

// TestNetworkDenialConfinesToolSubprocess proves, against the real kernel, that
// a network-denied sandbox denies every network primitive even when read-only
// filesystem confinement is off, that the helper is still installed, and that
// the restriction is inherited by children and background descendants.
func TestNetworkDenialConfinesToolSubprocess(t *testing.T) {
	if !NetworkDenySupported() {
		t.Skip("seccomp network denial is unavailable on this host")
	}
	tmp := t.TempDir()
	readOnly := false
	sb, err := newWithPolicy(Policy{
		Mode:        "auto",
		Root:        tmp,
		ReadOnly:    &readOnly,
		DenyNetwork: true,
	}, "net-denied")
	if err != nil {
		t.Fatal(err)
	}
	defer sb.Close()
	if sb.Level() != LevelDir {
		t.Fatalf("level = %q, want dir (level semantics are unchanged by network denial)", sb.Level())
	}
	if !sb.NetworkDenied() || !sb.NetworkDenyRequested() {
		t.Fatalf("network denial not reported: denied=%v requested=%v", sb.NetworkDenied(), sb.NetworkDenyRequested())
	}
	if !strings.Contains(sb.Describe(), "network denied") {
		t.Fatalf("Describe() does not report network denial: %q", sb.Describe())
	}
	if sb.spec().EnforceFS {
		t.Fatal("read_only=false must not request filesystem confinement")
	}
	if !sb.spec().DenyNetwork {
		t.Fatal("ruleset did not request network denial")
	}

	// Wrap must be applied for network denial even when read_only is off.
	probe := exec.Command("/bin/true")
	if err := sb.Prepare(probe); err != nil {
		t.Fatal(err)
	}
	if !containsArg(probe.Args, HelperCommand) {
		t.Fatalf("network denial without read_only did not wrap the command: %v", probe.Args)
	}

	// Encode just the network rule and run the test binary as the confined
	// child: a fresh process applies the filter to its locked thread and then
	// exercises every network primitive directly, in a spawned child and in a
	// background shell descendant.
	enc, err := encodeSpec(spec{DenyNetwork: true})
	if err != nil {
		t.Fatal(err)
	}

	// An inherited socket pair proves the send/receive/bind/listen/shutdown
	// calls themselves are refused even when a socket somehow exists.
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	parent, child := fds[0], fds[1]
	defer unix.Close(parent)
	childFile := os.NewFile(uintptr(child), "inherited-socket")
	defer childFile.Close()

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	outFile := filepath.Join(tmp, "background.out")
	writePath := filepath.Join(tmp, "net-write-ok")
	cmd := exec.Command(exe, "-test.run=^TestToolSandboxNetworkHelper$")
	cmd.Env = append(os.Environ(),
		"TOOLSANDBOX_NET_MODE=parent",
		"TOOLSANDBOX_SPEC="+enc,
		"TOOLSANDBOX_NET_FD=3",
		"TOOLSANDBOX_BG_OUT="+outFile,
		"TOOLSANDBOX_NET_WRITE="+writePath,
		"TOOLSANDBOX_TEST_EXE="+exe,
	)
	cmd.ExtraFiles = []*os.File{childFile}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("confined helper failed: %v\n%s", err, out)
	}
	got := string(out)
	for _, want := range []string{
		"TCP=denied", "UDP=denied", "RAW=denied", "UNIX=denied",
		"SOCKETPAIR=denied", "IOURING=denied",
		"INHERITED_SENDTO=denied", "INHERITED_RECVFROM=denied",
		"INHERITED_SENDMSG=denied", "INHERITED_RECVMSG=denied",
		"INHERITED_SHUTDOWN=denied", "INHERITED_BIND=denied",
		"INHERITED_LISTEN=denied", "INHERITED_SETSOCKOPT=denied",
		"FS_WRITE=ok", "CHILD=done", "BG=done",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("expected %q in confined helper output:\n%s", want, got)
		}
	}
	if strings.Contains(got, "=allowed") || strings.Contains(got, "=bad") {
		t.Fatalf("a network operation was allowed:\n%s", got)
	}
	if _, err := os.Stat(writePath); err != nil {
		t.Fatalf("ordinary filesystem write failed inside a network-only sandbox: %v", err)
	}
}

func TestValidateRequiredNetworkDenialMatchesHostSupport(t *testing.T) {
	readOnly := false
	policy := Policy{Mode: "required", Root: t.TempDir(), ReadOnly: &readOnly, DenyNetwork: true}
	err := Validate(policy)
	if NetworkDenySupported() {
		if err != nil {
			t.Fatalf("network denial reported unsupported despite support: %v", err)
		}
	} else if err == nil {
		t.Fatal("required mode accepted network denial without host support")
	}
}

func TestToolSandboxNetworkHelper(t *testing.T) {
	mode := os.Getenv("TOOLSANDBOX_NET_MODE")
	if mode == "" {
		return
	}
	// The restriction is per-thread, so pin this goroutine before installing it
	// and keep every subsequent fork/exec on the restricted thread.
	runtime.LockOSThread()
	sp, err := decodeSpec(os.Getenv("TOOLSANDBOX_SPEC"))
	if err != nil {
		fmt.Println("APPLY_ERR decode:", err)
		os.Exit(3)
	}
	if err := applySandbox(sp); err != nil {
		fmt.Println("APPLY_ERR:", err)
		os.Exit(3)
	}
	if mode == "child" {
		fmt.Printf("NET=%s\n", netVerdict(trySocket(unix.AF_INET, unix.SOCK_STREAM)))
		fmt.Println("CHILD=done")
		os.Exit(0)
	}

	fmt.Printf("TCP=%s\n", netVerdict(trySocket(unix.AF_INET, unix.SOCK_STREAM)))
	fmt.Printf("UDP=%s\n", netVerdict(trySocket(unix.AF_INET, unix.SOCK_DGRAM)))
	fmt.Printf("RAW=%s\n", netVerdict(trySocket(unix.AF_INET, unix.SOCK_RAW)))
	fmt.Printf("UNIX=%s\n", netVerdict(trySocket(unix.AF_UNIX, unix.SOCK_STREAM)))
	fds, pairErr := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if pairErr == nil {
		unix.Close(fds[0])
		unix.Close(fds[1])
	}
	fmt.Printf("SOCKETPAIR=%s\n", netVerdict(pairErr))
	var uringParams [120]byte
	_, _, uringErr := unix.Syscall(unix.SYS_IO_URING_SETUP, 1, uintptr(unsafe.Pointer(&uringParams[0])), 0)
	fmt.Printf("IOURING=%s\n", netVerdict(uringErr))

	fd := 3
	if raw := os.Getenv("TOOLSANDBOX_NET_FD"); raw != "" {
		fmt.Sscanf(raw, "%d", &fd)
	}
	fmt.Printf("INHERITED_SENDTO=%s\n", netVerdict(unix.Sendto(fd, []byte("x"), 0, nil)))
	_, _, recvErr := unix.Recvfrom(fd, make([]byte, 1), unix.MSG_DONTWAIT)
	fmt.Printf("INHERITED_RECVFROM=%s\n", netVerdict(recvErr))
	fmt.Printf("INHERITED_SENDMSG=%s\n", netVerdict(unix.Sendmsg(fd, []byte("x"), nil, nil, 0)))
	_, _, _, _, recvmsgErr := unix.Recvmsg(fd, make([]byte, 1), nil, unix.MSG_DONTWAIT)
	fmt.Printf("INHERITED_RECVMSG=%s\n", netVerdict(recvmsgErr))
	fmt.Printf("INHERITED_SHUTDOWN=%s\n", netVerdict(unix.Shutdown(fd, unix.SHUT_RDWR)))
	fmt.Printf("INHERITED_BIND=%s\n", netVerdict(unix.Bind(fd, &unix.SockaddrUnix{Name: ""})))
	fmt.Printf("INHERITED_LISTEN=%s\n", netVerdict(unix.Listen(fd, 1)))
	fmt.Printf("INHERITED_SETSOCKOPT=%s\n", netVerdict(unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)))

	if err := os.WriteFile(os.Getenv("TOOLSANDBOX_NET_WRITE"), []byte("ok"), 0o600); err != nil {
		fmt.Printf("FS_WRITE=err:%v\n", err)
	} else {
		fmt.Println("FS_WRITE=ok")
	}

	// A directly spawned child inherits the filter.
	exe := os.Getenv("TOOLSANDBOX_TEST_EXE")
	if exe != "" {
		child := exec.Command(exe, "-test.run=^TestToolSandboxNetworkHelper$")
		child.Env = append(os.Environ(), "TOOLSANDBOX_NET_MODE=child")
		if out, err := child.CombinedOutput(); err != nil {
			fmt.Printf("CHILD=err:%v:%s\n", err, out)
		} else if strings.Contains(string(out), "NET=denied") && strings.Contains(string(out), "CHILD=done") {
			fmt.Println("CHILD=done")
		} else {
			fmt.Printf("CHILD=bad:%s\n", out)
		}

		// A background descendant launched through a shell inherits it too.
		bgOut := os.Getenv("TOOLSANDBOX_BG_OUT")
		if bgOut != "" {
			script := fmt.Sprintf("(%s -test.run=^TestToolSandboxNetworkHelper$ > %s 2>&1) & wait",
				shellQuote(exe), shellQuote(bgOut))
			bg := exec.Command("/bin/sh", "-c", script)
			bg.Env = append(os.Environ(), "TOOLSANDBOX_NET_MODE=child")
			if err := bg.Run(); err != nil {
				fmt.Printf("BG=err:%v\n", err)
			} else if data, err := os.ReadFile(bgOut); err == nil && strings.Contains(string(data), "NET=denied") {
				fmt.Println("BG=done")
			} else {
				fmt.Printf("BG=bad:%s:%v\n", data, err)
			}
		}
	}
	os.Exit(0)
}

func trySocket(domain, typ int) error {
	fd, err := unix.Socket(domain, typ, 0)
	if err == nil {
		unix.Close(fd)
	}
	return err
}

func netVerdict(err error) string {
	if err == nil {
		return "allowed"
	}
	if errors.Is(err, unix.EPERM) {
		return "denied"
	}
	return "err:" + err.Error()
}
