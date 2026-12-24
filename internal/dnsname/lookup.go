package dnsname

import (
	"context"
	"net"
	"strings"
)

// Absolute returns name with its final dot. The system resolver tries any other name with the
// "search" suffixes of /etc/resolv.conf too, when it gets no answer: where such a domain has a
// wildcard, mail for a domain without MX, or that does not exist, went to a host of that domain.
// An empty name and an IP address are returned as they are.
func Absolute(name string) string {
	if name == "" || strings.HasSuffix(name, ".") || net.ParseIP(name) != nil {
		return name
	}
	return name + "."
}

// Resolver is the one for absolute names: Go's own. The C library's, which net.DefaultResolver may pick
// on a cgo build, does not find "mx.example.org." in /etc/hosts, where an operator may pin a host.
var Resolver = &net.Resolver{PreferGo: true}

// LookupTXT is net.Resolver.LookupTXT of exactly name.
func LookupTXT(ctx context.Context, name string) ([]string, error) {
	return Resolver.LookupTXT(ctx, Absolute(name))
}

// LookupMX is net.Resolver.LookupMX of exactly name.
func LookupMX(ctx context.Context, name string) ([]*net.MX, error) {
	return Resolver.LookupMX(ctx, Absolute(name))
}

// LookupHost is net.Resolver.LookupHost of exactly name.
func LookupHost(ctx context.Context, name string) ([]string, error) {
	return Resolver.LookupHost(ctx, Absolute(name))
}
