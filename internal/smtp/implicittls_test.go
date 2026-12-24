package smtp

import (
	"bufio"
	"context"
	"crypto/x509"
	"io"
	"net"
	"os"
	"strings"
	"testing"

	"github.com/BeaverMail/beavermaild/internal/mail"
	"github.com/BeaverMail/beavermaild/internal/tlsload"
	"github.com/BeaverMail/beavermaild/internal/tlsload/tlstest"
)

// implicitTLSRelay speaks TLS from the first octet, as a relay on port 465, and offers no STARTTLS.
// It returns its address, the roots that verify it and the commands it got.
func implicitTLSRelay(t *testing.T) (string, *x509.CertPool, <-chan string) {
	t.Helper()
	certFile, keyFile := tlstest.WritePEM(t, t.TempDir(), []string{"127.0.0.1"})
	certs, err := tlsload.Load(certFile, keyFile, "1.2")
	if err != nil {
		t.Fatal(err)
	}
	pem, err := os.ReadFile(certFile)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(pem)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	got := make(chan string, 1)
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			return
		}
		defer raw.Close()
		var seen strings.Builder
		defer func() { got <- seen.String() }()
		conn := certs.WrapServer(raw)
		if conn.Handshake() != nil {
			return
		}
		_, _ = io.WriteString(conn, "220 relay.example ESMTP\r\n")
		data := false
		for r := bufio.NewScanner(conn); r.Scan(); {
			line := r.Text()
			verb, _, _ := strings.Cut(line, " ")
			seen.WriteString(verb + " ")
			switch {
			case data && line != ".":
				continue
			case verb == "EHLO":
				line = "250-relay.example\r\n250 AUTH PLAIN"
			case verb == "AUTH":
				line = "235 ok"
			case verb == "DATA":
				data, line = true, "354 go"
			case verb == "QUIT":
				line = "221 bye"
			default:
				data, line = false, "250 ok"
			}
			_, _ = io.WriteString(conn, line+"\r\n")
		}
	}()
	return ln.Addr().String(), roots, got
}

// RFC 8314 3.3: on port 465 TLS starts before the greeting. Waiting for one in clear held a queue slot for
// five minutes. relay_starttls and an MTA-STS policy, which ask for TLS, are satisfied.
func TestImplicitTLSRelay(t *testing.T) {
	t.Parallel()
	msg := mail.OutboundBytes([]byte("Subject: x\r\n\r\nhi\r\n"))
	opts := ClientOptions{ImplicitTLS: true, User: "u", Password: "p"}
	for _, starttls := range []bool{false, true} {
		addr, roots, got := implicitTLSRelay(t)
		opts.RootCAs, opts.STARTTLS, opts.RequireTLS = roots, starttls, starttls
		if _, err := SendMessage(context.Background(), addr, "alice@example.org", "bob@example.com", msg, opts); err != nil {
			t.Fatalf("starttls %v: %v", starttls, err)
		}
		if seen := <-got; !strings.Contains(seen, "EHLO AUTH MAIL") || strings.Contains(seen, "STARTTLS") {
			t.Errorf("starttls %v: commands %s", starttls, seen)
		}

		addr, opts.RootCAs, got = implicitTLSRelay(t)
		res := ProbeResult{}
		steps, conn, _, _, ok := probeConnect(context.Background(), addr, opts)
		res.Steps = steps
		if !ok || !stepOK(res, "tls") || !stepOK(res, "banner") {
			t.Fatalf("starttls %v: probe %+v", starttls, steps)
		}
		_ = conn.Close()
		<-got
	}

	// A certificate that does not verify: no session, no password.
	addr, _, got := implicitTLSRelay(t)
	opts.RootCAs = x509.NewCertPool()
	if _, err := SendMessage(context.Background(), addr, "alice@example.org", "bob@example.com", msg, opts); err == nil {
		t.Error("sent to an unverified certificate")
	}
	if seen := <-got; seen != "" {
		t.Errorf("commands to an unverified certificate: %s", seen)
	}

	for relay, want := range map[string]bool{"relay.example:465": true, "192.0.2.1:465": true, "relay.example:587": false} {
		if o, err := relayOptionsForPolicy(context.Background(), RemoteConfig{Relay: relay}); err != nil || o.ImplicitTLS != want {
			t.Errorf("%s: implicit TLS %v, %v", relay, o.ImplicitTLS, err)
		}
	}
}
