package traffic

import (
	"net/http"
	"sync/atomic"
)

// globalState binds the process-wide recorder to the transport it wrapped, so a
// replay can reach the guarded base transport without recording itself twice.
type globalState struct {
	rec  *Recorder
	base http.RoundTripper
}

var global atomic.Pointer[globalState]

// SetGlobal publishes the process-wide recorder. A nil recorder clears it. It
// does not install anything on http.DefaultTransport; call InstallGlobal for
// that.
func SetGlobal(r *Recorder) {
	if r == nil {
		global.Store(nil)
		return
	}
	global.Store(&globalState{rec: r, base: http.DefaultTransport})
}

// Global returns the process-wide recorder (possibly nil/disabled).
func Global() *Recorder {
	if s := global.Load(); s != nil {
		return s.rec
	}
	return nil
}

// BaseTransport returns the guarded transport beneath the process-wide
// recorder, or http.DefaultTransport when no recorder is installed. A replay
// uses it so re-issuing a request is not itself captured as a new live exchange.
func BaseTransport() http.RoundTripper {
	if s := global.Load(); s != nil && s.base != nil {
		return s.base
	}
	return http.DefaultTransport
}

// WrapTransport wraps base with the process-wide recorder. With no recorder
// configured it returns base unchanged, so a caller can wire it unconditionally
// and get a strict passthrough until an operator opts in.
func WrapTransport(base http.RoundTripper) http.RoundTripper {
	r := Global()
	if !r.Enabled() {
		return base
	}
	return r.Wrap(base)
}

// InstallGlobal wraps http.DefaultTransport with r, so every client that uses
// the process-default transport (the platform's shared clients) is recorded. It
// returns whether it installed; a disabled recorder or a second call is a no-op.
// It is called once, after the egress guard has hooked the default transport, so
// the guard's dial-time checks still run beneath the recorder.
func InstallGlobal(r *Recorder) bool {
	if !r.Enabled() {
		return false
	}
	if s := global.Load(); s != nil && s.rec != nil {
		return false
	}
	base := http.DefaultTransport
	global.Store(&globalState{rec: r, base: base})
	http.DefaultTransport = r.Wrap(base)
	return true
}
