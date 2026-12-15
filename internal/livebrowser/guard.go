// Package livebrowser runs an operator-visible browser session for a run: a
// Chromium instance driven over the DevTools protocol, streamed to the console
// as frames, with the operator able to take control from the agent and hand it
// back.
//
// It is the missing "watch it happen" surface: an agent can navigate and read a
// page, and a human can see the same page and drive it, without either side
// needing a browser extension or a shared desktop. The session is a real
// browser process with a throwaway profile; it is not a remote-desktop tunnel
// and it records nothing beyond what the operator sees. The feature is off by
// default (browser.enabled), and a deployment without a browser binary (or a
// configured remote DevTools endpoint) reports that it is unavailable rather
// than pretending otherwise.
package livebrowser

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strings"

	"kestrel/internal/toolguard"
)

// CheckNavigation validates a URL a session is asked to open and returns the
// parsed form. Only http and https are allowed, cloud metadata endpoints are
// always refused, and unless allowPrivate is set a host that resolves to a
// loopback, private, link-local, unspecified or multicast address is refused —
// so a browser session cannot be steered at the host's own network or at the
// cloud control plane. A resolution failure is an error, never an allow.
func CheckNavigation(ctx context.Context, raw string, allowPrivate bool) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, fmt.Errorf("url is empty")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("parse url: %w", err)
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
	default:
		return nil, fmt.Errorf("url scheme %q is not http or https", u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("url has no host")
	}
	if toolguard.IsCloudMetadataEndpoint(host) {
		return nil, fmt.Errorf("refusing cloud metadata endpoint %q", host)
	}
	ips, err := resolveHost(ctx, host)
	if err != nil {
		return nil, err
	}
	for _, ip := range ips {
		if toolguard.IsCloudMetadataEndpoint(ip.String()) {
			return nil, fmt.Errorf("host %q resolves to cloud metadata endpoint %s", host, ip)
		}
		if !allowPrivate && isPrivateAddress(ip) {
			return nil, fmt.Errorf("host %q resolves to private address %s (set browser.allow_private to allow a local lab)", host, ip)
		}
	}
	return u, nil
}

// resolveHost returns the addresses host denotes, without trusting a name to be
// public just because it is not an IP literal.
func resolveHost(ctx context.Context, host string) ([]net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("resolve host %q: %w", host, err)
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("host %q did not resolve to any address", host)
	}
	out := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		out = append(out, a.IP)
	}
	return out, nil
}

// isPrivateAddress reports whether an address is not a public unicast address.
func isPrivateAddress(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsUnspecified() || ip.IsMulticast()
}
