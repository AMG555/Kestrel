package livebrowser

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"kestrel/internal/toolguard"
)

// interceptedRequestTimeout bounds the scope/DNS/egress check and the
// continue/fail command for one paused page request.
const interceptedRequestTimeout = 10 * time.Second

// checkTargetURL validates raw as a browser destination against the optional
// project scope, the base navigation safety checks, and the process-wide
// network egress guard.
func checkTargetURL(ctx context.Context, scope *Scope, allowPrivate bool, raw string) (*url.URL, error) {
	var (
		u   *url.URL
		err error
	)
	if scope != nil {
		u, err = scope.CheckURL(ctx, raw, allowPrivate)
	} else {
		u, err = CheckNavigation(ctx, raw, allowPrivate)
	}
	if err != nil {
		if errors.Is(err, ErrUnsafeTarget) || errors.Is(err, ErrOutOfScope) || errors.Is(err, ErrEgressBlocked) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %w", ErrUnsafeTarget, err)
	}
	if err := checkGlobalEgress(ctx, u); err != nil {
		return nil, err
	}
	return u, nil
}

func checkGlobalEgress(ctx context.Context, u *url.URL) error {
	guard := toolguard.GetGlobalEgressGuard()
	if guard == nil || u == nil {
		return nil
	}
	if err := guard.CheckDestination(ctx, u.Host); err != nil {
		return fmt.Errorf("%w: %v", ErrEgressBlocked, err)
	}
	return nil
}

// startRequestInterception enables DevTools Fetch interception at the request
// stage for page-target requests. Explicit navigation, redirects and
// Fetch-visible HTTP(S) subresources are then paused and checked against the
// session's scope and global egress guard before they can be sent. A browser
// that cannot enable Fetch fails the session closed rather than silently
// bypassing the check. Fetch is page-target scoped: Chromium does not reliably
// surface WebSocket handshakes, worker/service-worker traffic, WebRTC/UDP or
// DNS rebinding through this domain, so this is preflight enforcement rather
// than a network sandbox. New page targets (window.open / target=_blank) are
// separately paused and closed before load by the browser-level target guard
// in targets.go.
func (s *Session) startRequestInterception(ctx context.Context) error {
	if s == nil || s.cdp == nil {
		return fmt.Errorf("enable request interception: no devtools connection")
	}
	err := s.cdp.Call(ctx, "Fetch.enable", map[string]interface{}{
		"patterns": []map[string]interface{}{
			{"urlPattern": "*", "requestStage": "Request"},
		},
	}, nil)
	if err != nil {
		return fmt.Errorf("enable request interception: %w", err)
	}
	return nil
}

type cdpFetchRequestPaused struct {
	RequestID string `json:"requestId"`
	Request   struct {
		URL string `json:"url"`
	} `json:"request"`
	ResourceType string `json:"resourceType"`
}

// onFetchRequestPaused receives Fetch.requestPaused on the CDP read loop and
// hands the check off to a goroutine: evaluating scope/DNS and issuing the
// continue/fail command both need the read loop to keep processing responses.
func (s *Session) onFetchRequestPaused(params json.RawMessage) {
	if s == nil || s.cdp == nil {
		return
	}
	var ev cdpFetchRequestPaused
	if err := json.Unmarshal(params, &ev); err != nil || strings.TrimSpace(ev.RequestID) == "" {
		return
	}
	requestID := ev.RequestID
	rawURL := strings.TrimSpace(ev.Request.URL)
	lifeCtx := s.lifeCtx
	if lifeCtx == nil {
		lifeCtx = context.Background()
	}
	go s.resolvePausedRequest(requestID, rawURL, lifeCtx)
}

func (s *Session) resolvePausedRequest(requestID, rawURL string, lifeCtx context.Context) {
	if err := s.checkInterceptedURL(lifeCtx, rawURL); err != nil {
		callCtx, cancel := context.WithTimeout(lifeCtx, interceptedRequestTimeout)
		defer cancel()
		_ = s.cdp.Call(callCtx, "Fetch.failRequest", map[string]interface{}{
			"requestId":   requestID,
			"errorReason": "BlockedByClient",
		}, nil)
		return
	}
	callCtx, cancel := context.WithTimeout(lifeCtx, interceptedRequestTimeout)
	defer cancel()
	_ = s.cdp.Call(callCtx, "Fetch.continueRequest", map[string]interface{}{
		"requestId": requestID,
	}, nil)
}

// checkInterceptedURL validates one Fetch-paused request URL. Network-capable
// http(s) URLs go through the same scope and egress checks as explicit
// navigation. Chromium does not reliably emit Fetch pauses for WebSocket
// handshakes, but if a browser/version reports ws/wss evaluate it as its
// http/https equivalent. Harmless local schemes never reach the network and
// are continued; everything else (notably file: and ftp:) is refused.
func (s *Session) checkInterceptedURL(lifeCtx context.Context, raw string) error {
	if raw == "" {
		return fmt.Errorf("%w: intercepted request has no url", ErrUnsafeTarget)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%w: parse url: %v", ErrUnsafeTarget, err)
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "http", "https":
		ctx, cancel := context.WithTimeout(lifeCtx, interceptedRequestTimeout)
		defer cancel()
		_, err := checkTargetURL(ctx, s.scope, s.allowPrivate, raw)
		return err
	case "ws", "wss":
		probe := *u
		if scheme == "ws" {
			probe.Scheme = "http"
		} else {
			probe.Scheme = "https"
		}
		ctx, cancel := context.WithTimeout(lifeCtx, interceptedRequestTimeout)
		defer cancel()
		_, err := checkTargetURL(ctx, s.scope, s.allowPrivate, probe.String())
		return err
	case "data", "blob", "about":
		return nil
	default:
		return fmt.Errorf("%w: url scheme %q is not http or https", ErrUnsafeTarget, scheme)
	}
}
