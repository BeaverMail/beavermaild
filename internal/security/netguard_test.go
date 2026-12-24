package security

import (
	"errors"
	"net"
	"testing"
)

func TestRejectInternalDial(t *testing.T) {
	t.Parallel()
	for _, a := range []string{"127.0.0.1:25", "10.1.2.3:25", "172.16.0.1:25", "192.168.1.1:443", "169.254.1.1:25",
		"100.64.0.1:25", "100.127.255.254:443", "[::1]:25", "[fd00::1]:25", "[fe80::1]:25", "0.0.0.0:25", "[::ffff:127.0.0.1]:25", "224.0.0.1:25",
		// Special-purpose ranges, and IPv4 addresses carried by IPv6 ones (before: all allowed).
		"0.1.2.3:25", "192.0.0.192:443", "198.18.0.1:25", "240.0.0.1:25", "255.255.255.255:25", "[fec0::1]:25", "[::127.0.0.1]:25",
		"[64:ff9b::7f00:1]:25", "[64:ff9b::a9fe:a9fe]:443", "[64:ff9b:1::a00:1]:25", "[2002:a00:1::1]:25"} {
		if err := RejectInternalDial("tcp", a, nil); !errors.Is(err, ErrPrivateAddr) {
			t.Errorf("%s allowed", a)
		}
	}
	for _, a := range []string{"192.0.2.10:25", "100.128.0.1:25", "[2001:db8::1]:25",
		"[64:ff9b::c000:20a]:25", "[64:ff9b:1::c000:20a]:25", "[2002:c000:20a::1]:25", "198.20.0.1:25", "192.0.1.1:25"} { // NAT64 and 6to4 of 192.0.2.10
		if err := RejectInternalDial("tcp", a, nil); err != nil {
			t.Errorf("%s refused: %v", a, err)
		}
	}
}

// A relay on the loopback interface may get credentials without verified TLS: nothing sits on that path.
func TestIsLoopbackAddr(t *testing.T) {
	t.Parallel()
	for addr, want := range map[string]bool{"127.0.0.1:25": true, "[::1]:587": true, "localhost:25": true, "LOCALHOST": true,
		"192.0.2.10:587": false, "relay.example.net:587": false, "10.0.0.5:25": false} {
		if IsLoopbackAddr(addr) != want {
			t.Errorf("IsLoopbackAddr(%q) = %v", addr, !want)
		}
	}
}

func TestIsOwnIP(t *testing.T) {
	t.Parallel()
	for ip, want := range map[string]bool{"127.0.0.1": true, "::ffff:127.0.0.1": true, "192.0.2.10": false} {
		if got, err := isOwnIP(net.ParseIP(ip)); err != nil || got != want {
			t.Errorf("%s: %v, %v, want %v", ip, got, err, want)
		}
	}
	if err := RejectInternalOrOwnDial("tcp", "10.0.0.1:25", nil); !errors.Is(err, ErrPrivateAddr) {
		t.Errorf("internal address: %v", err)
	}
	if err := RejectInternalOrOwnDial("tcp", "192.0.2.10:25", nil); err != nil {
		t.Errorf("another machine: %v", err)
	}
}

func TestIsInternalAddr(t *testing.T) {
	for addr, want := range map[string]bool{
		"127.0.0.1:25": true, "localhost:25": true, "LOCALHOST": true, "10.1.2.3:587": true, "[::1]:25": true,
		"[fd00::1]:25": true, "[fd00::1]": true, "169.254.169.254:80": true, ":25": true, "": true,
		"[::ffff:10.0.0.1]:25": true, "[fe80::1%eth0]:25": true, "192.0.2.1:25": false, "[2001:db8::1]:587": false, "smtp.example.com:587": false,
	} {
		if got := IsInternalAddr(addr); got != want {
			t.Errorf("%q: %v, want %v", addr, got, want)
		}
	}
}
