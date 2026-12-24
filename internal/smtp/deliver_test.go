package smtp

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BeaverMail/beavermaild/internal/dnsname"
	"github.com/BeaverMail/beavermaild/internal/mail"
	"github.com/BeaverMail/beavermaild/internal/mtasts"
	"github.com/BeaverMail/beavermaild/internal/revocation"
	"github.com/BeaverMail/beavermaild/internal/tlsload/tlstest"
)

func TestDeliverMXPermanentStops(t *testing.T) {
	t.Parallel()
	first := startMockMX(t, mxScript{
		onRCPT: "550 5.1.1 unknown\r\n",
	})
	second := startMockMX(t, mxScript{
		onRCPT: "250 OK\r\n",
	})
	t.Cleanup(func() { first.close(); second.close() })

	_, err := deliverMX(context.Background(), []string{first.addr, second.addr}, "a@b.c", "x@y.z", mail.OutboundBytes([]byte("hi\r\n")), ClientOptions{})
	if err == nil {
		t.Fatal("expected error")
	}
	var re *ResponseError
	if !errors.As(err, &re) || re.Code != 550 {
		t.Fatalf("got %v", err)
	}
	// The code once, with the MX and the command it answered.
	if got := err.Error(); got != "smtp: [127.0.0.1]: RCPT: 550 5.1.1 unknown" {
		t.Fatalf("error text %q", got)
	}
	if second.accepted() {
		t.Fatal("second mx should not be tried on 550")
	}
}

// With PIPELINING the replies are read after all the commands are sent: each still names its command.
func TestDeliverMXPipelinedRefusalNamesCommand(t *testing.T) {
	t.Parallel()
	mx := startMockMX(t, mxScript{onRCPT: "550 Unrouteable address\r\n", pipelining: true})
	t.Cleanup(mx.close)
	_, err := deliverMX(context.Background(), []string{mx.addr}, "a@b.c", "x@y.z", mail.OutboundBytes([]byte("hi\r\n")), ClientOptions{})
	if err == nil || err.Error() != "smtp: [127.0.0.1]: RCPT: 550 Unrouteable address" {
		t.Fatalf("got %v", err)
	}
}

func TestDeliverMX421TriesNext(t *testing.T) {
	t.Parallel()
	first := startMockMX(t, mxScript{
		onRCPT: "421 closing\r\n",
	})
	second := startMockMX(t, mxScript{})
	t.Cleanup(func() { first.close(); second.close() })

	_, err := deliverMX(context.Background(), []string{first.addr, second.addr}, "a@b.c", "x@y.z", mail.OutboundBytes([]byte("hi\r\n")), ClientOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !second.accepted() {
		t.Fatal("second mx should deliver")
	}
}

func TestDeliverMXDialFailTriesNext(t *testing.T) {
	t.Parallel()
	second := startMockMX(t, mxScript{})
	t.Cleanup(second.close)

	_, err := deliverMX(context.Background(), []string{"127.0.0.1:1", second.addr}, "a@b.c", "x@y.z", mail.OutboundBytes([]byte("hi\r\n")), ClientOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !second.accepted() {
		t.Fatal("second mx should deliver after dial fail")
	}
}

// smtp.outbound_ip_family "ipv4": an IPv6 MX is never dialed; it fails as transient and the next
// MX is tried.
func TestDeliverMXIPv4OnlySkipsIPv6(t *testing.T) {
	t.Parallel()
	v6, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skip("no IPv6 loopback:", err)
	}
	dialed := make(chan struct{}, 1)
	go func() { // close at once: a wrong dial must fail the test, not wait for the greeting timeout
		for {
			c, err := v6.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
			select {
			case dialed <- struct{}{}:
			default:
			}
		}
	}()
	t.Cleanup(func() { _ = v6.Close() })
	v4 := startMockMX(t, mxScript{})
	t.Cleanup(v4.close)
	opts := ClientOptions{Network: "tcp4"}
	msg := mail.OutboundBytes([]byte("hi\r\n"))

	_, err = deliverMX(context.Background(), []string{v6.Addr().String()}, "a@b.c", "x@y.z", msg, opts)
	if err == nil || deliveryPermanent(err) {
		t.Fatalf("got %v; want a transient error for an IPv6-only MX", err)
	}
	if _, err := deliverMX(context.Background(), []string{v6.Addr().String(), v4.addr}, "a@b.c", "x@y.z", msg, opts); err != nil {
		t.Fatal(err)
	}
	if !v4.accepted() {
		t.Fatal("the IPv4 mx should deliver")
	}
	select {
	case <-dialed:
		t.Fatal("dialed the IPv6 mx with outbound_ip_family ipv4")
	default:
	}
}

func TestFilterMXForMTASTS(t *testing.T) {
	t.Parallel()
	policy := &mtasts.Policy{
		Mode: mtasts.ModeEnforce,
		MX:   []string{"mx.ok.test"},
	}
	hosts, err := filterMXForMTASTS([]string{"mx.ok.test:25", "mx.bad.test:25"}, policy)
	if err != nil || len(hosts) != 1 || hosts[0] != "mx.ok.test:25" {
		t.Fatalf("hosts %v err %v", hosts, err)
	}
	_, err = filterMXForMTASTS([]string{"mx.bad.test:25"}, policy)
	if err == nil || deliveryPermanent(err) {
		t.Fatalf("got %v; want a transient no matching mx error (RFC 8461 5)", err)
	}
}

func TestDeliverMXMTASTSEnforceRequiresSTARTTLS(t *testing.T) {
	t.Parallel()
	mx := startMockMX(t, mxScript{})
	t.Cleanup(mx.close)

	host, _, _ := net.SplitHostPort(mx.addr)
	policy := &mtasts.Policy{
		Mode: mtasts.ModeEnforce,
		MX:   []string{strings.ToLower(host)},
	}
	_, err := deliverMX(context.Background(), []string{mx.addr}, "a@b.c", "x@example.com", mail.OutboundBytes([]byte("hi\r\n")), mxOptionsForPolicy(ClientOptions{}, policy, "", "example.com"))
	if err == nil {
		t.Fatal("expected error")
	}
	if deliveryPermanent(err) {
		t.Fatalf("got permanent %v; RFC 8461 5: retry, rechecking the policy", err)
	}
}

// wrongNameTLS is a self-signed certificate for another host, as the MX of a hosting provider
// presents (*.provider.example for mx.customer.example).
func wrongNameTLS(t *testing.T, minV, maxV uint16) *tls.Config {
	t.Helper()
	certFile, keyFile := tlstest.WritePEM(t, t.TempDir(), []string{"mx.provider.example"})
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: minV, MaxVersion: maxV}
}

// RFC 7435 3: without a policy the MX certificate is not checked, so a certificate for another name
// still gets the message delivered, encrypted. Before: x509 error, retried until the queue gave up.
func TestDeliverMXOpportunisticTLSIgnoresCertificate(t *testing.T) {
	t.Parallel()
	for _, mode := range []mtasts.Mode{"", mtasts.ModeTesting, mtasts.ModeNone} {
		mx := startMockMX(t, mxScript{advertiseSTARTTLS: true, tls: wrongNameTLS(t, tls.VersionTLS12, 0)})
		var policy *mtasts.Policy
		if mode != "" {
			policy = &mtasts.Policy{Mode: mode, MX: []string{"other.example"}}
		}
		_, err := deliverMX(context.Background(), []string{mx.addr}, "a@b.c", "x@example.com", mail.OutboundBytes([]byte("hi\r\n")), mxOptionsForPolicy(ClientOptions{}, policy, "", "example.com"))
		mx.close()
		if err != nil {
			t.Fatalf("mode %q: %v", mode, err)
		}
	}
}

// RFC 3207 6, STARTTLS response injection ("NO STARTTLS", USENIX Security 2021): replies an attacker
// sends in clear with the 220 must never be read as replies inside TLS. Here an injected EHLO reply
// with "SIZE 1" would make the client refuse the message as too large.
func TestClientSTARTTLSResponseInjection(t *testing.T) {
	t.Parallel()
	mx := startMockMX(t, mxScript{advertiseSTARTTLS: true, tls: wrongNameTLS(t, tls.VersionTLS12, 0), startTLSInject: "250-mx.test\r\n250 SIZE 1\r\n"})
	_, err := deliverMX(context.Background(), []string{mx.addr}, "a@b.c", "x@example.com", mail.OutboundBytes([]byte("hi\r\n")), mxOptionsForPolicy(ClientOptions{}, nil, "", "example.com"))
	mx.close()
	if err != nil {
		t.Fatalf("plaintext injected after the 220 was read inside TLS: %v", err)
	}
}

// RFC 8996 2-3: TLS 1.0 and 1.1 MUST NOT be negotiated, opportunistic TLS included. An MX that offers
// nothing newer is unusable: the next MX is tried and the failure stays transient (never in clear).
func TestDeliverMXRefusesTLS10(t *testing.T) {
	t.Parallel()
	for _, v := range []uint16{tls.VersionTLS10, tls.VersionTLS11} {
		first := startMockMX(t, mxScript{advertiseSTARTTLS: true, tls: wrongNameTLS(t, v, v)})
		second := startMockMX(t, mxScript{})
		_, err := deliverMX(context.Background(), []string{first.addr, second.addr}, "a@b.c", "x@example.com", mail.OutboundBytes([]byte("hi\r\n")), mxOptionsForPolicy(ClientOptions{}, nil, "", "example.com"))
		first.close()
		second.close()
		if err != nil {
			t.Fatalf("TLS %x: %v; want delivery through the next MX", v, err)
		}
		if !second.accepted() {
			t.Fatalf("TLS %x: next MX not tried", v)
		}
	}
}

// RFC 8461 4.2, 5, 5.1: under enforce a certificate that does not validate makes the MX unusable: the
// next MX is tried and the failure stays transient.
func TestDeliverMXEnforceBadCertificateTriesNext(t *testing.T) {
	t.Parallel()
	first := startMockMX(t, mxScript{advertiseSTARTTLS: true, tls: wrongNameTLS(t, tls.VersionTLS12, 0)})
	second := startMockMX(t, mxScript{})
	t.Cleanup(func() { first.close(); second.close() })
	policy := &mtasts.Policy{Mode: mtasts.ModeEnforce, MX: []string{"127.0.0.1"}}
	_, err := deliverMX(context.Background(), []string{first.addr, second.addr}, "a@b.c", "x@example.com", mail.OutboundBytes([]byte("hi\r\n")), mxOptionsForPolicy(ClientOptions{}, policy, "", "example.com"))
	if err == nil || deliveryPermanent(err) {
		t.Fatalf("got %v; want a transient failure", err)
	}
	if !second.accepted() {
		t.Fatal("second MX not tried")
	}
}

type mxScript struct {
	onRCPT            string
	advertiseSTARTTLS bool
	pipelining        bool        // advertise PIPELINING: the client sends MAIL, RCPT and DATA in one go
	tls               *tls.Config // STARTTLS really upgrades with this config (nil: 220 and stay plain)
	startTLSReply     string      // reply refusing STARTTLS (the session stays in clear)
	startTLSInject    string      // sent in clear in the same write as the 220 (response injection)
}

type mockMX struct {
	addr string
	ln   net.Listener
	done chan struct{}
	hit  bool
}

func startMockMX(t *testing.T, script mxScript) *mockMX {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	m := &mockMX{addr: ln.Addr().String(), ln: ln, done: make(chan struct{})}
	if script.onRCPT == "" {
		script.onRCPT = "250 OK\r\n"
	}
	go func() {
		defer close(m.done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		m.hit = true
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		r := bufio.NewReader(conn)
		writeSMTP(conn, "220 mx.test ESMTP\r\n")
		inData := false
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			line = strings.TrimSpace(line)
			switch {
			case strings.HasPrefix(line, "EHLO"):
				switch {
				case script.advertiseSTARTTLS:
					writeSMTP(conn, "250-mx.test\r\n250-STARTTLS\r\n250 OK\r\n")
				case script.pipelining:
					writeSMTP(conn, "250-mx.test\r\n250-PIPELINING\r\n250 OK\r\n")
				default:
					writeSMTP(conn, "250-mx.test\r\n250 OK\r\n")
				}
			case strings.HasPrefix(line, "STARTTLS") && script.startTLSReply != "":
				writeSMTP(conn, script.startTLSReply)
				if strings.HasPrefix(script.startTLSReply, "421") {
					return
				}
			case strings.HasPrefix(line, "STARTTLS"):
				writeSMTP(conn, "220 ready\r\n"+script.startTLSInject)
				if script.tls != nil {
					tc := tls.Server(conn, script.tls)
					defer tc.Close()
					conn, r, script.advertiseSTARTTLS = tc, bufio.NewReader(tc), false
				}
			case strings.HasPrefix(line, "MAIL"):
				writeSMTP(conn, "250 OK\r\n")
			case strings.HasPrefix(line, "RCPT"):
				writeSMTP(conn, script.onRCPT)
				if strings.HasPrefix(script.onRCPT, "550") || strings.HasPrefix(script.onRCPT, "421") {
					return
				}
			case line == "DATA":
				inData = true
				writeSMTP(conn, "354 go\r\n")
			default:
				if inData {
					if line == "." {
						inData = false
						writeSMTP(conn, "250 queued\r\n")
					}
					continue
				}
				if strings.HasPrefix(line, "QUIT") {
					writeSMTP(conn, "221 bye\r\n")
					return
				}
			}
		}
	}()
	return m
}

func (m *mockMX) close() { _ = m.ln.Close(); <-m.done }
func (m *mockMX) accepted() bool {
	select {
	case <-m.done:
		return m.hit
	default:
		return m.hit
	}
}

func writeSMTP(conn net.Conn, s string) { _, _ = fmt.Fprint(conn, s) }

// RFC 8461 3.4: through a smart host, the smart host's domain is the Policy Domain.
func TestRelayOptionsForPolicy(t *testing.T) {
	t.Parallel()
	resolver := func(mode string) *mtasts.Resolver {
		return mtasts.NewResolver().
			WithTXTLookup(func(context.Context, string) ([]string, error) { return []string{"v=STSv1; id=one"}, nil }).
			WithPolicyFetcher(func(_ context.Context, domain string) ([]byte, error) {
				if domain != "relay.example.net" {
					return nil, fmt.Errorf("policy fetched for %q", domain)
				}
				return []byte("version: STSv1\nmode: " + mode + "\nmx: relay.example.net\nmax_age: 3600\n"), nil
			})
	}
	base := ClientOptions{TLSInsecureSkipVerify: true, User: "u", Password: "p"}
	opts, err := relayOptionsForPolicy(context.Background(), RemoteConfig{Relay: "relay.example.net:587", RelayOptions: base, MTASTS: resolver("enforce")})
	if err != nil || !opts.STARTTLS || !opts.RequireTLS || opts.TLSInsecureSkipVerify || opts.User != "u" {
		t.Fatalf("enforce: %+v %v; want STARTTLS required and verified", opts, err)
	}
	opts, err = relayOptionsForPolicy(context.Background(), RemoteConfig{Relay: "relay.example.net:587", RelayOptions: base, MTASTS: resolver("testing")})
	if err != nil || opts != base {
		t.Fatalf("testing: %+v %v; want the relay settings unchanged", opts, err)
	}
	for _, relay := range []string{"192.0.2.1:25", "localhost:25", "127.0.0.1:2525"} {
		opts, err = relayOptionsForPolicy(context.Background(), RemoteConfig{Relay: relay, RelayOptions: base, MTASTS: resolver("enforce")})
		if err != nil || opts != base {
			t.Fatalf("%s: %+v %v; address literals and loopback have no policy", relay, opts, err)
		}
	}
	other := mtasts.NewResolver().
		WithTXTLookup(func(context.Context, string) ([]string, error) { return []string{"v=STSv1; id=one"}, nil }).
		WithPolicyFetcher(func(context.Context, string) ([]byte, error) {
			return []byte("version: STSv1\nmode: enforce\nmx: mx.example.net\nmax_age: 3600\n"), nil
		})
	_, err = relayOptionsForPolicy(context.Background(), RemoteConfig{Relay: "relay.example.net:587", RelayOptions: base, MTASTS: other})
	if err == nil || deliveryPermanent(err) {
		t.Fatalf("non-matching smart host: %v; want a transient failure", err)
	}
}

// RFC 7435 3, 4: an MX that advertises STARTTLS and then refuses it keeps the session in clear; without
// a policy the message goes on in clear. 421 closes the session (next MX); under enforce it never goes
// in clear. Before: 4xx retried and 5xx bounced until the queue gave up.
func TestDeliverMXSTARTTLSRefusedContinuesInClear(t *testing.T) {
	t.Parallel()
	for _, reply := range []string{"454 4.7.0 TLS not available\r\n", "502 5.5.1 not implemented\r\n"} {
		mx := startMockMX(t, mxScript{advertiseSTARTTLS: true, startTLSReply: reply})
		_, err := deliverMX(context.Background(), []string{mx.addr}, "a@b.c", "x@example.com", mail.OutboundBytes([]byte("hi\r\n")), mxOptionsForPolicy(ClientOptions{}, nil, "", "example.com"))
		mx.close()
		if err != nil {
			t.Fatalf("%q: %v", reply, err)
		}
	}

	first := startMockMX(t, mxScript{advertiseSTARTTLS: true, startTLSReply: "421 4.3.2 closing\r\n"})
	second := startMockMX(t, mxScript{})
	_, err := deliverMX(context.Background(), []string{first.addr, second.addr}, "a@b.c", "x@example.com", mail.OutboundBytes([]byte("hi\r\n")), mxOptionsForPolicy(ClientOptions{}, nil, "", "example.com"))
	first.close()
	second.close()
	if err != nil {
		t.Fatalf("421: %v; want delivery through the next MX", err)
	}

	mx := startMockMX(t, mxScript{advertiseSTARTTLS: true, startTLSReply: "454 4.7.0 TLS not available\r\n"})
	t.Cleanup(mx.close)
	policy := &mtasts.Policy{Mode: mtasts.ModeEnforce, MX: []string{"127.0.0.1"}}
	_, err = deliverMX(context.Background(), []string{mx.addr}, "a@b.c", "x@example.com", mail.OutboundBytes([]byte("hi\r\n")), mxOptionsForPolicy(ClientOptions{}, policy, "", "example.com"))
	if err == nil || deliveryPermanent(err) {
		t.Fatalf("enforce: %v; want a transient failure, never clear", err)
	}
}

// RFC 3207 6: TLS required for a selected destination (smtp.tls_policy). "encrypt" needs STARTTLS but
// not a valid certificate; "verify" needs both; neither ever goes in clear, not even after a refused
// STARTTLS.
func TestDeliverMXStaticTLSPolicy(t *testing.T) {
	t.Parallel()
	deliver := func(script mxScript, level string) error {
		mx := startMockMX(t, script)
		defer mx.close()
		_, err := deliverMX(context.Background(), []string{mx.addr}, "a@b.c", "x@example.com", mail.OutboundBytes([]byte("hi\r\n")), mxOptionsForPolicy(ClientOptions{}, nil, level, "example.com"))
		return err
	}
	badCert := mxScript{advertiseSTARTTLS: true, tls: wrongNameTLS(t, tls.VersionTLS12, 0)}
	if err := deliver(badCert, TLSEncrypt); err != nil {
		t.Fatalf("encrypt, unverifiable certificate: %v", err)
	}
	for name, tc := range map[string]struct {
		script mxScript
		level  string
	}{
		"encrypt, no STARTTLS":      {mxScript{}, TLSEncrypt},
		"encrypt, STARTTLS refused": {mxScript{advertiseSTARTTLS: true, startTLSReply: "454 4.7.0 no\r\n"}, TLSEncrypt},
		"encrypt, TLS 1.0 only":     {mxScript{advertiseSTARTTLS: true, tls: wrongNameTLS(t, tls.VersionTLS10, tls.VersionTLS10)}, TLSEncrypt},
		"verify, bad certificate":   {badCert, TLSVerify},
	} {
		if err := deliver(tc.script, tc.level); err == nil || deliveryPermanent(err) {
			t.Errorf("%s: %v; want a transient failure", name, err)
		}
	}
	cfg := RemoteConfig{TLSPolicy: map[string]string{"xn--mnchen-3ya.example": TLSVerify}}
	if got := cfg.tlsLevel("MÜNCHEN.example."); got != TLSVerify {
		t.Fatalf("tlsLevel of a U-label domain: %q", got)
	}
}

// RFC 9325 4.2 and 5.2: an MX offering only a CBC suite still gets opportunistic mail, but not mail
// sent under a TLS policy, which uses AEAD suites only.
func TestDeliverMXCBCOnlyOpportunistic(t *testing.T) {
	t.Parallel()
	cbcOnly := func() *tls.Config {
		c := wrongNameTLS(t, tls.VersionTLS12, tls.VersionTLS12)
		c.CipherSuites = []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA}
		return c
	}
	mx := startMockMX(t, mxScript{advertiseSTARTTLS: true, tls: cbcOnly()})
	_, err := deliverMX(context.Background(), []string{mx.addr}, "a@b.c", "x@example.com", mail.OutboundBytes([]byte("hi\r\n")), mxOptionsForPolicy(ClientOptions{}, nil, "", "example.com"))
	mx.close()
	if err != nil {
		t.Fatalf("opportunistic: %v", err)
	}
	mx = startMockMX(t, mxScript{advertiseSTARTTLS: true, tls: cbcOnly()})
	t.Cleanup(mx.close)
	_, err = deliverMX(context.Background(), []string{mx.addr}, "a@b.c", "x@example.com", mail.OutboundBytes([]byte("hi\r\n")), mxOptionsForPolicy(ClientOptions{}, nil, TLSEncrypt, "example.com"))
	if err == nil || deliveryPermanent(err) {
		t.Fatalf("encrypt: %v; want a transient failure", err)
	}
}

// RFC 9325 7.1: "secure" checks the certificate against the recipient domain and its subdomains,
// with a trusted chain, never against the MX name from DNS.
func TestVerifyForDomain(t *testing.T) {
	t.Parallel()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	leaf := func(names ...string) tls.ConnectionState {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		c, _ := x509.ParseCertificate(der)
		return tls.ConnectionState{PeerCertificates: []*x509.Certificate{c}}
	}
	for _, tc := range []struct {
		names []string
		roots *x509.CertPool
		ok    bool
	}{
		{[]string{"example.com"}, roots, true},
		{[]string{"mx1.example.com"}, roots, true},
		{[]string{"*.example.com"}, roots, true},
		{[]string{"mx.hosting.example.net"}, roots, false}, // valid for the MX name only
		{[]string{"notexample.com"}, roots, false},
		{[]string{"mx1.example.com"}, x509.NewCertPool(), false}, // untrusted chain
	} {
		_, err := verifyForDomain(leaf(tc.names...), "example.com", tc.roots)
		if (err == nil) != tc.ok {
			t.Errorf("%v: %v, want ok=%v", tc.names, err, tc.ok)
		}
	}
	if opts := mxOptionsForPolicy(ClientOptions{}, nil, TLSSecure, "example.com"); !opts.RequireTLS || opts.VerifyDomain != "example.com" {
		t.Fatalf("secure options %+v", opts)
	}
}

// RFC 9325 7.5: a verified MX whose certificate its CA has revoked is refused (next MX, transient).
func TestDeliverMXRevokedCertificate(t *testing.T) {
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	ca, _ := x509.ParseCertificate(caDER)
	crlDER, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(1),
		ThisUpdate: time.Now().Add(-time.Hour), NextUpdate: time.Now().Add(time.Hour),
		RevokedCertificateEntries: []x509.RevocationListEntry{{SerialNumber: big.NewInt(66), RevocationTime: time.Now()}}}, ca, caKey)
	if err != nil {
		t.Fatal(err)
	}
	crlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(crlDER) }))
	t.Cleanup(crlSrv.Close)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafDER, _ := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(66),
		Subject: pkix.Name{CommonName: "mx1.example.com"}, DNSNames: []string{"mx1.example.com"},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, CRLDistributionPoints: []string{crlSrv.URL + "/ca.crl"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}, ca, &leafKey.PublicKey, caKey)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	revocationChecker = revocation.New(true) // the CRL server is on loopback
	t.Cleanup(func() { revocationChecker = revocation.Default })

	mx := startMockMX(t, mxScript{advertiseSTARTTLS: true, tls: &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}}}})
	t.Cleanup(mx.close)
	opts := mxOptionsForPolicy(ClientOptions{}, nil, TLSSecure, "example.com")
	opts.RootCAs = roots
	_, err = deliverMX(context.Background(), []string{mx.addr}, "a@b.c", "x@example.com", mail.OutboundBytes([]byte("hi\r\n")), opts)
	if !errors.Is(err, revocation.ErrRevoked) || deliveryPermanent(err) {
		t.Fatalf("got %v; want a transient revoked-certificate failure", err)
	}
}

// The per-message envelope (DSN parameters, SMTPUTF8 request) reaches MX hosts, not only the relay.
func TestMXOptionsKeepDSN(t *testing.T) {
	d := &mail.RelayDSN{Envid: "e1", SMTPUTF8: true}
	for _, level := range []string{"", TLSVerify, TLSSecure} {
		if got := mxOptionsForPolicy(ClientOptions{DSN: d}, nil, level, "example.com").DSN; got != d {
			t.Errorf("level %q: DSN dropped", level)
		}
	}
}

// One attempt tries at most maxMXTries hosts, however many MX records the domain publishes. Hosts left
// untried may be public, so an all-private start is then no permanent failure.
func TestDeliverMXBoundsHosts(t *testing.T) {
	t.Parallel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var tried atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			tried.Add(1)
			_, _ = c.Write([]byte("421 busy\r\n")) // what sends the client to the next MX
			_ = c.Close()
		}
	}()
	hosts := slices.Repeat([]string{ln.Addr().String()}, 50)
	msg := mail.OutboundBytes([]byte("hi\r\n"))
	if _, err := deliverMX(context.Background(), hosts, "a@b.c", "x@y.z", msg, ClientOptions{}); err == nil || deliveryPermanent(err) {
		t.Fatalf("err %v, want a temporary failure", err)
	}
	if n := tried.Load(); n != maxMXTries {
		t.Fatalf("%d hosts tried, want %d", n, maxMXTries)
	}
	if _, err := deliverMX(context.Background(), hosts, "a@b.c", "x@y.z", msg, ClientOptions{RejectPrivate: true}); err == nil || deliveryPermanent(err) {
		t.Fatalf("private hosts first, others untried: %v, want a temporary failure", err)
	}
}

// An MX host is dialled as a full name, a relay as the operator wrote it.
func TestDialAddr(t *testing.T) {
	t.Parallel()
	mx := mxOptionsForPolicy(ClientOptions{}, nil, "", "example.org")
	for _, c := range []struct {
		opts     ClientOptions
		in, want string
	}{
		{mx, "mx.example.org:25", "mx.example.org.:25"},
		{mx, "192.0.2.1:25", "192.0.2.1:25"},
		{mx, "[2001:db8::1]:25", "[2001:db8::1]:25"},
		{ClientOptions{}, "mailhub:25", "mailhub:25"},
	} {
		if got := c.opts.dialAddr(c.in); got != c.want {
			t.Errorf("dialAddr(%q) = %q, want %q", c.in, got, c.want)
		}
		if exact := c.opts.resolver() == dnsname.Resolver; exact != c.opts.ExactHost {
			t.Errorf("%q: Go resolver %v", c.in, exact) // the C one misses absolute names in /etc/hosts
		}
	}
}

// A primary MX that drops the connection before the message is sent is unreachable: the next one
// delivers. Before: the backup was never tried. Once the message is sent the primary may have taken it,
// so no other MX gets a second copy.
func TestDeliverMXLostConnection(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, ehlo, dropAt string
		next               bool
	}{
		{"before the greeting", "", "", true},
		{"at EHLO", "", "EHLO", true},
		{"at MAIL", "250 ok", "MAIL", true},
		{"at RCPT", "250 ok", "RCPT", true},
		{"at DATA", "250 ok", "DATA", true},
		{"pipelined, at MAIL", "250-primary\r\n250 PIPELINING", "MAIL", true},
		{"after the message", "250 ok", ".", false},
		{"pipelined, after the message", "250-primary\r\n250 PIPELINING", ".", false},
		{"at BDAT", "250-primary\r\n250 CHUNKING", "BDAT", false},
		// The chunk goes out with MAIL: the server may have taken it before the connection broke.
		{"pipelined BDAT, at MAIL", "250-primary\r\n250-PIPELINING\r\n250 CHUNKING", "MAIL", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = ln.Close() })
			go func() {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				if tc.dropAt == "" {
					return
				}
				r := bufio.NewReader(c)
				say := func(s string) { _, _ = c.Write([]byte(s + "\r\n")) }
				say("220 primary")
				for inBody := false; ; {
					line, err := r.ReadString('\n')
					if err != nil || strings.HasPrefix(line, tc.dropAt) {
						return
					}
					switch {
					case inBody:
					case strings.HasPrefix(line, "EHLO"):
						say(tc.ehlo)
					case strings.HasPrefix(line, "DATA"):
						inBody = true
						say("354 go")
					default:
						say("250 ok")
					}
				}
			}()
			backup := startMockMX(t, mxScript{})
			t.Cleanup(backup.close)
			_, err = deliverMX(context.Background(), []string{ln.Addr().String(), backup.addr}, "a@b.c", "x@y.z", mail.OutboundBytes([]byte("hi\r\n")), ClientOptions{})
			if err != nil && !strings.HasPrefix(err.Error(), "smtp: [127.0.0.1]: connection lost while sending the message: ") {
				t.Errorf("error text %q", err)
			}
			if (err == nil) != tc.next || backup.accepted() != tc.next || deliveryPermanent(err) {
				t.Fatalf("err %v, backup used %v, want %v", err, backup.accepted(), tc.next)
			}
		})
	}
}

// A server that refuses the session in its greeting is skipped, 5xx included, and when all do the
// message stays queued. Before: a 4xx waited for the next attempt, a 5xx bounced the message at once.
func TestDeliverMXRefusingGreeting(t *testing.T) {
	t.Parallel()
	for _, greeting := range []string{"450 4.3.2 busy", "554 5.7.1 go away"} {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				_, _ = c.Write([]byte(greeting + "\r\n"))
				_ = c.Close()
			}
		}()
		backup := startMockMX(t, mxScript{})
		t.Cleanup(backup.close)
		msg := mail.OutboundBytes([]byte("hi\r\n"))
		if _, err := deliverMX(context.Background(), []string{ln.Addr().String(), backup.addr}, "a@b.c", "x@y.z", msg, ClientOptions{}); err != nil || !backup.accepted() {
			t.Errorf("%s: %v, want delivery by the backup", greeting, err)
		}
		_, err = deliverMX(context.Background(), []string{ln.Addr().String()}, "a@b.c", "x@y.z", msg, ClientOptions{})
		if err == nil || deliveryPermanent(err) || err.Error() != "smtp: [127.0.0.1]: "+greeting {
			t.Errorf("%s from the only MX: %v, want a temporary failure naming it", greeting, err)
		}
	}
}
