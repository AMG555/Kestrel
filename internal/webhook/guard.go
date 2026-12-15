package webhook

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strings"
)

// CheckTarget validates an operator-configured webhook URL for outbound use
// before a single byte is sent.
//
// The endpoint is chosen by the deployment's operator, but that is not a reason
// to trust it blindly: an endpoint that resolves to the deployment's own
// loopback, its private network, or a cloud instance-metadata service turns a
// notification into a request-forgery primitive, and a DNS name can move under
// it after the config was written. So the check is applied per delivery, on the
// addresses the host actually resolves to, and it refuses:
//
//   - a scheme other than http or https;
//   - a URL that embeds credentials (a secret belongs in the signing secret,
//     never in an endpoint that will appear in logs);
//   - a host that resolves to a loopback, private, link-local, multicast,
//     unspecified or otherwise non-global address.
//
// allowPrivate is the operator's explicit opt-in for a local lab; it bypasses
// only the address check, never the scheme or the credentials rule.
func CheckTarget(ctx context.Context, rawURL string, allowPrivate bool) (*url.URL, error) {
	raw := strings.TrimSpace(rawURL)
	if raw == "" {
		return nil, fmt.Errorf("webhook url is empty")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("parse webhook url: %w", err)
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
	default:
		return nil, fmt.Errorf("webhook url scheme %q is not http or https", u.Scheme)
	}
	if u.User != nil {
		return nil, fmt.Errorf("webhook url must not embed credentials; sign deliveries with webhook_secret instead")
	}
	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("webhook url has no host")
	}
	if allowPrivate {
		return u, nil
	}

	ips, err := resolveHost(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("webhook host %q did not resolve to any address", host)
	}
	for _, ip := range ips {
		if !isPublicAddress(ip) {
			return nil, fmt.Errorf("webhook host %q resolves to a non-public address (%s); set webhook_allow_private only for a local lab", host, ip)
		}
	}
	return u, nil
}

// MaskURL redacts the parts of a webhook URL that must not reach a log: any
// userinfo becomes *** and every query value is replaced, so an endpoint named
// in an error line, a log or the `notify test` output cannot leak a token that
// was carried in the URL.
func MaskURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "***"
	}
	if u.User != nil {
		u.User = url.User("***")
	}
	if u.RawQuery != "" {
		q := u.Query()
		for key := range q {
			q.Set(key, "***")
		}
		u.RawQuery = q.Encode()
	}
	return u.String()
}

func resolveHost(ctx context.Context, host string) ([]net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("resolve webhook host %q: %w", host, err)
	}
	ips := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		ips = append(ips, a.IP)
	}
	return ips, nil
}

// isPublicAddress reports whether ip is a global unicast address, i.e. one that
// is not on the deployment's own machine, its private network or a link-local
// (cloud metadata) segment.
func isPublicAddress(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified() || ip.IsMulticast() || ip.IsInterfaceLocalMulticast() {
		return false
	}
	return ip.IsGlobalUnicast()
}
