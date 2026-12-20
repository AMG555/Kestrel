package interception

import (
	"net"
	"strconv"
	"strings"
)

func netParseIP(s string) string {
	s = strings.TrimSpace(strings.Trim(s, "[]"))
	if s == "" {
		return ""
	}
	ip := net.ParseIP(s)
	if ip == nil {
		return ""
	}
	return ip.String()
}

func splitHostPort(raw string) (host, port string, err error) {
	host, port, err = net.SplitHostPort(raw)
	if err != nil {
		return "", "", err
	}
	if _, parseErr := strconv.Atoi(port); parseErr != nil {
		return "", "", parseErr
	}
	return strings.Trim(host, "[]"), port, nil
}

func parseCIDR(raw string) (net.IP, *net.IPNet, error) {
	return net.ParseCIDR(raw)
}
