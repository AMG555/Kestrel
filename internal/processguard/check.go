package processguard

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"os/exec"
)

// Check exercises the real creation path with the configured options,
// including clone3/Job inheritance, watchdog readiness, admission and cleanup.
// It does not start the HTTP server.
func Check(ctx context.Context) (backend string, err error) {
	return CheckWithOptions(ctx, configuredOptions())
}

// CheckWithOptions exercises the real creation path for an explicit option set
// without changing the process-wide configuration. Preflight and doctor use it
// to verify that a hardened deployment's requested cgroup root works before the
// server locks and configures it.
func CheckWithOptions(ctx context.Context, opts Options) (backend string, err error) {
	opts, err = normalize(opts)
	if err != nil {
		return "", err
	}
	var id [16]byte
	if _, err = rand.Read(id[:]); err != nil {
		return "", err
	}
	name := fmt.Sprintf("%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:])
	g, err := NewWithOptions(name, opts)
	if err != nil {
		return "", err
	}
	defer func() { err = errors.Join(err, g.Close(ctx)) }()
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	cmd := exec.CommandContext(ctx, exe, "-h")
	configureGuardian(cmd)
	launch, err := g.Prepare(cmd)
	if err != nil {
		return "", err
	}
	defer launch.Dispose()
	if err = cmd.Start(); err != nil {
		return "", err
	}
	if err = launch.Commit(); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return "", err
	}
	err = cmd.Wait()
	if err != nil {
		return "", err
	}
	if err = g.Release(cmd.Process.Pid); err != nil {
		return "", err
	}
	return g.Name(), nil
}

func configuredOptions() Options {
	configured.RLock()
	defer configured.RUnlock()
	return configured.opts
}
