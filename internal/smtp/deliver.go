// Outbound delivery via configured relay or recipient MX hosts.
package smtp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/BeaverMail/beavermaild/internal/dnsname"
	"github.com/BeaverMail/beavermaild/internal/mail"
	"github.com/BeaverMail/beavermaild/internal/mtasts"
	"github.com/BeaverMail/beavermaild/internal/security"
)

// RemoteConfig holds relay address and optional TLS/AUTH for outbound submission.
type RemoteConfig struct {
	Relay        string
	RelayOptions ClientOptions
	MXOptions    ClientOptions // direct MX delivery (EHLO name, private-address guard)
	MTASTS       *mtasts.Resolver
	// TLSPolicy maps a recipient domain (A-labels, lowercase) to TLSEncrypt, TLSVerify or TLSSecure: the static
	// per-destination TLS requirement of RFC 3207 6 (smtp.tls_policy).
	TLSPolicy map[string]string
}

// Static TLS levels for a recipient domain (smtp.tls_policy, as Postfix smtp_tls_policy_maps).
const (
	TLSEncrypt = "encrypt" // STARTTLS mandatory, certificate not checked
	TLSVerify  = "verify"  // STARTTLS mandatory, certificate valid for the MX host name
	// TLSSecure: STARTTLS mandatory, certificate valid for the recipient domain or one of its
	// subdomains (Postfix "secure", match nexthop:dot-nexthop). Unlike verify it does not trust the MX
	// name, which comes from unauthenticated DNS (RFC 9325 7.1).
	TLSSecure = "secure"
)

// tlsLevel returns the static TLS level for domain, "" when none is configured.
func (cfg RemoteConfig) tlsLevel(domain string) string {
	return cfg.TLSPolicy[dnsname.ToASCII(strings.TrimSuffix(strings.ToLower(domain), "."))]
}

// DeliverRemote submits mail using relay when set, otherwise MX lookup on rcptTo domain.
// On success it returns the server that took the message and its final reply.
func DeliverRemote(ctx context.Context, cfg RemoteConfig, mailFrom, rcptTo string, msg *mail.Outbound) (mail.RemoteReply, error) {
	if cfg.Relay != "" {
		opts, err := relayOptionsForPolicy(ctx, cfg)
		if err != nil {
			return mail.RemoteReply{}, err
		}
		reply, err := SendMessage(ctx, cfg.Relay, mailFrom, rcptTo, msg, opts)
		if err != nil {
			return mail.RemoteReply{}, err
		}
		return mail.RemoteReply{Host: hostOf(cfg.Relay), Reply: reply}, nil
	}
	domain, err := DomainFromAddress(rcptTo)
	if err != nil {
		return mail.RemoteReply{}, err
	}
	var policy *mtasts.Policy
	if cfg.MTASTS != nil {
		policy, err = cfg.MTASTS.Policy(ctx, domain)
		if err != nil {
			return mail.RemoteReply{}, err
		}
	}
	hosts, err := LookupHosts(ctx, domain)
	if err != nil {
		return mail.RemoteReply{}, err
	}
	hosts, err = filterMXForMTASTS(hosts, policy)
	if err != nil {
		return mail.RemoteReply{}, err
	}
	return deliverMX(ctx, hosts, mailFrom, rcptTo, msg, mxOptionsForPolicy(cfg.MXOptions, policy, cfg.tlsLevel(domain), domain))
}

// relayOptionsForPolicy applies MTA-STS to a smart host: its domain is the Policy Domain (RFC 8461
// 3.4). Under enforce it must match an mx pattern, offer STARTTLS and present a valid certificate,
// whatever the relay settings say. Address literals have no policy; a loopback relay is local.
func relayOptionsForPolicy(ctx context.Context, cfg RemoteConfig) (ClientOptions, error) {
	opts := cfg.RelayOptions
	opts.ImplicitTLS = security.ImplicitTLSRelay(cfg.Relay)
	host, _, err := net.SplitHostPort(cfg.Relay)
	if err != nil {
		host = cfg.Relay
	}
	if cfg.MTASTS == nil || net.ParseIP(host) != nil || security.IsLoopbackAddr(cfg.Relay) {
		return opts, nil
	}
	policy, err := cfg.MTASTS.Policy(ctx, host)
	if err != nil || !policy.Enforce() {
		return opts, err
	}
	if !policy.AllowsMX(host) {
		return opts, tlsFailure{errors.New("mta-sts: smart host does not match the policy of its domain")}
	}
	opts.STARTTLS, opts.RequireTLS, opts.TLSInsecureSkipVerify = true, true, false
	return opts, nil
}

func filterMXForMTASTS(hosts []string, policy *mtasts.Policy) ([]string, error) {
	if policy == nil || !policy.Enforce() {
		return hosts, nil
	}
	out := make([]string, 0, len(hosts))
	for _, addr := range hosts {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			host = addr
		}
		if policy.AllowsMX(host) {
			out = append(out, addr)
		}
	}
	if len(out) == 0 {
		return nil, tlsFailure{errors.New("mta-sts: no MX host matches policy")}
	}
	return out, nil
}

// mxOptionsForPolicy: without an explicit policy TLS to the MX is opportunistic and unauthenticated
// (RFC 7435 3: default authentication checks "must be disabled or configured to soft-fail"; MX
// indirection precludes authentication anyway, RFC 7672 1.3). Explicit policies preempt it and the
// strongest wins: the static level (RFC 3207 6) requires TLS, with a certificate valid for the MX name
// ("verify") or for the recipient domain ("secure"); MTA-STS enforce requires a certificate valid for
// the MX name (RFC 8461 4.2, 5), checked as well when "secure" also applies.
func mxOptionsForPolicy(base ClientOptions, policy *mtasts.Policy, level, domain string) ClientOptions {
	opts := ClientOptions{
		OpportunisticSTARTTLS: true,
		TLSInsecureSkipVerify: true,
		HeloName:              base.HeloName,
		RejectPrivate:         base.RejectPrivate,
		Network:               base.Network,
		ExactHost:             true,
		DSN:                   base.DSN, // per-message envelope parameters (RFC 3461 5.2.1, RFC 6531 3.4)
	}
	if level != "" {
		opts.RequireTLS = true
		opts.TLSInsecureSkipVerify = level != TLSVerify
	}
	if level == TLSSecure {
		opts.VerifyDomain = domain
	}
	if policy.Enforce() {
		opts.RequireTLS = true
		opts.TLSInsecureSkipVerify = false
	}
	return opts
}

// hostOf is addr without its port, an IP as an address literal (RFC 5321 4.1.3): "[192.0.2.1]".
func hostOf(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	switch ip := net.ParseIP(host); {
	case ip == nil:
		return host
	case ip.To4() != nil:
		return "[" + ip.String() + "]"
	default:
		return "[IPv6:" + ip.String() + "]"
	}
}

// Bounds on one delivery attempt. A domain chooses its MX list and how slowly its hosts answer: with
// 2500 of them, each answering 421 just before the timeout, a few domains held every outbound slot
// for days.
// maxMXTries as Postfix's smtp_mx_address_limit; hosts of equal preference are shuffled, so the
// next attempt tries others. maxMXTime starts no new host, it never cuts a running session.
const (
	maxMXTries = 5
	maxMXTime  = 10 * time.Minute
)

func deliverMX(ctx context.Context, hosts []string, mailFrom, rcptTo string, msg *mail.Outbound, opts ClientOptions) (mail.RemoteReply, error) {
	mxOpts := opts
	if !mxOpts.OpportunisticSTARTTLS && !mxOpts.RequireTLS {
		mxOpts.OpportunisticSTARTTLS = true
	}
	var last error
	allPrivate := true
	start := time.Now()
	for i, host := range hosts {
		if i > 0 && (i >= maxMXTries || time.Since(start) >= maxMXTime) {
			allPrivate = false // the hosts not tried may be public
			break
		}
		reply, err := SendMessage(ctx, host, mailFrom, rcptTo, msg, mxOpts)
		if err == nil {
			return mail.RemoteReply{Host: hostOf(host), Reply: reply}, nil
		}
		allPrivate = allPrivate && errors.Is(err, errPrivateAddr)
		if deliveryPermanent(err) {
			return mail.RemoteReply{}, err
		}
		if shouldTryNextMX(err) {
			last = err
			continue
		}
		return mail.RemoteReply{}, err
	}
	if last != nil && allPrivate {
		// Every MX is on our own network: retrying will not change the DNS answer we refuse.
		return mail.RemoteReply{}, &DeliveryError{Err: last, Permanent: true}
	}
	if last != nil {
		return mail.RemoteReply{}, last
	}
	return mail.RemoteReply{}, fmt.Errorf("smtp: no MX hosts")
}
