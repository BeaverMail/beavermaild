// Outbound connection guard: never let a remote party (DNS of a recipient domain, an MTA-STS host)
// make us connect to our own network.
package security

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"syscall"
)

// ErrPrivateAddr is returned when a connection target is internal (IsInternalIP).
var ErrPrivateAddr = errors.New("refusing to connect to a loopback, private or link-local address")

// internalNets are the special-purpose ranges (IANA registries) net.IP has no method for. The
// documentation ranges are left out: nothing answers there, and the tests use them as public.
var internalNets = parseNets(
	"0.0.0.0/8",     // "this network"
	"100.64.0.0/10", // carrier-grade NAT (RFC 6598)
	"192.0.0.0/24",  // IETF protocol assignments; a cloud metadata service sits at 192.0.0.192
	"198.18.0.0/15", // benchmarking
	"240.0.0.0/4",   // reserved, broadcast
	"::/96",         // IPv4-compatible (deprecated)
	"fec0::/10",     // site-local (deprecated)
)

// Prefixes whose addresses carry an IPv4 destination: NAT64, well-known (RFC 6052) and local-use
// (RFC 8215), and 6to4 (RFC 3056).
// shortcut: the local-use prefix is read as a /96, the usual NAT64 length, with the IPv4 address in
// the last 32 bits; a longer or shorter one on such a network needs its own setting.
var (
	nat64      = parseNets("64:ff9b::/96")[0]
	nat64Local = parseNets("64:ff9b:1::/48")[0]
	sixToFour  = parseNets("2002::/16")[0]
)

func parseNets(cidrs ...string) []*net.IPNet {
	out := make([]*net.IPNet, len(cidrs))
	for i, c := range cidrs {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			panic(err)
		}
		out[i] = n
	}
	return out
}

// IsInternalIP reports whether ip belongs to a network outbound mail must not reach. NAT64 and 6to4
// addresses are judged by the IPv4 address inside: an IPv6-only host reaches every IPv4 MX by NAT64.
func IsInternalIP(ip net.IP) bool {
	if ip == nil || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	for _, n := range internalNets {
		if n.Contains(ip) {
			return true
		}
	}
	switch {
	case nat64.Contains(ip), nat64Local.Contains(ip):
		return IsInternalIP(ip[12:16])
	case sixToFour.Contains(ip):
		return IsInternalIP(ip[2:6])
	}
	return false
}

// RejectInternalDial is a net.Dialer.Control hook. It runs at connect time, after DNS, so a name that
// resolves (or rebinds) to an internal address is refused too.
func RejectInternalDial(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	if IsInternalIP(net.ParseIP(host)) {
		return fmt.Errorf("%w: %s", ErrPrivateAddr, host)
	}
	return nil
}

// RejectInternalOrOwnDial is RejectInternalDial that also refuses the addresses of this machine, public ones
// included: a connection to them does not cross the firewall, so it reaches services closed to the outside.
// shortcut: an address the machine does not hold itself (a router's, 1:1 NAT) is not known here, and needs
// a setting that lists it.
func RejectInternalOrOwnDial(network, address string, c syscall.RawConn) error {
	if err := RejectInternalDial(network, address, c); err != nil {
		return err
	}
	host, _, _ := net.SplitHostPort(address) // checked above
	own, err := isOwnIP(net.ParseIP(host))
	if err != nil {
		return err
	}
	if own {
		return fmt.Errorf("%w: %s is this machine", ErrPrivateAddr, host)
	}
	return nil
}

// isOwnIP reports whether ip is on one of this machine's interfaces.
func isOwnIP(ip net.IP) (bool, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(addrs, func(a net.Addr) bool {
		n, ok := a.(*net.IPNet)
		return ok && n.IP.Equal(ip)
	}), nil
}

// IsInternalAddr reports whether host:port (or host) is written as an internal address: localhost, a
// literal IsInternalIP, or no host at all, which dials this machine. A name that resolves to one is
// caught at connect time by RejectInternalDial.
func IsInternalAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	host = strings.Trim(host, "[]")
	ip, err := netip.ParseAddr(host) // with its zone, which net.ParseIP refuses
	return host == "" || IsLoopbackAddr(addr) || err == nil && IsInternalIP(net.IP(ip.AsSlice()))
}

// IsLoopbackAddr reports whether host:port (or host) names the loopback interface.
func IsLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
