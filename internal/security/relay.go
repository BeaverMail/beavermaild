package security

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

// CheckRelay reports why an outbound relay cannot work as set: every message would wait in the queue until
// it expires. credentials tells whether the relay has a user and a password.
func CheckRelay(addr string, starttls, credentials bool) error {
	host, port, err := net.SplitHostPort(addr)
	if err == nil && !validRelayHost(host) {
		err = errors.New("bad host")
	}
	if n, perr := net.LookupPort("tcp", port); err != nil || perr != nil || n == 0 {
		return fmt.Errorf("relay %q must be host:port, such as smtp.example.com:587", addr)
	}
	if credentials && !starttls && !ImplicitTLSRelay(addr) && !IsLoopbackAddr(addr) {
		return fmt.Errorf("relay %s: a user and password are never sent without TLS: turn on STARTTLS or use port 465", addr)
	}
	return nil
}

// relayLabel is a part of a host name. Underscores are not for host names, but some private ones have them.
var relayLabel = regexp.MustCompile(`^[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?$`)

// validRelayHost accepts an IP address, a name in its ASCII form, or nothing, which is this machine.
func validRelayHost(host string) bool {
	if _, err := netip.ParseAddr(host); err == nil || host == "" {
		return true
	}
	labels := strings.Split(strings.TrimSuffix(host, "."), ".")
	if len(host) > 254 || slices.ContainsFunc(labels, func(l string) bool { return !relayLabel.MatchString(l) }) {
		return false
	}
	return strings.Trim(labels[len(labels)-1], "0123456789") != "" // a mistyped address: no top domain is a number
}

// ImplicitTLSRelay reports whether a relay speaks TLS from the first octet: port 465, submissions (RFC 8314 3.3).
func ImplicitTLSRelay(addr string) bool {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	n, err := net.LookupPort("tcp", port)
	return err == nil && n == 465
}
