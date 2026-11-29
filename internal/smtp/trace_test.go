package smtp

import (
	"crypto/tls"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/BeaverMail/beavermaild/internal/directory"
	"github.com/BeaverMail/beavermaild/internal/tlsload/tlstest"
)

func TestReceivedField(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	now := time.Date(2026, 10, 20, 12, 0, 2, 0, time.FixedZone("CEST", 2*3600))

	s := &session{conn: server, hostname: "mx.example.net", heloDomain: "web01.example.org", iprevPTR: "web01.example.org.",
		pipelining: true, rcpt: []rcptTarget{{address: "info@example.net"}}, filterTxnID: "abc123"}
	got := s.receivedField(now)
	want := "from web01.example.org (web01.example.org [pipe])\r\n\tby mx.example.net (BeaverMail) with ESMTP id abc123\r\n\tfor <info@example.net>; Tue, 20 Oct 2026 12:00:02 +0200"
	if got != want {
		t.Fatalf("got  %q\nwant %q", got, want)
	}

	// TLS + AUTH -> ESMTPSA (RFC 3848); HELO -> plain SMTP; several recipients -> no "for".
	s.secure, s.principal = true, directory.Principal{AccountID: 7}
	s.rcpt = append(s.rcpt, rcptTarget{address: "b@example.net"})
	if got := s.receivedField(now); !strings.Contains(got, "with ESMTPSA id") || strings.Contains(got, "for <") {
		t.Fatalf("submission hop %q", got)
	}
	// SMTPUTF8 transaction -> UTF8SMTPSA (RFC 6531 4.3).
	s.mailUTF8 = true
	if got := s.receivedField(now); !strings.Contains(got, "with UTF8SMTPSA id") {
		t.Fatalf("SMTPUTF8 hop %q", got)
	}
	s.mailUTF8 = false
	s.pipelining = false
	if got := s.receivedField(now); !strings.Contains(got, "with SMTP id") {
		t.Fatalf("HELO hop %q", got)
	}
}

// The HELO argument is chosen by the client: it must not inject header lines or comments.
func TestTraceTokenSanitizes(t *testing.T) {
	for in, want := range map[string]string{
		"evil\r\nX-Injected: 1": "evil",
		"host (fake) [1.2.3.4]": "host",
		"a(b);c":                "abc",
		"":                      "unknown",
		"\x01\x02":              "unknown",
		// RFC 6531 3.7.1, 3.7.3: ASCII only, a U-label as its A-label.
		"bücher.example": "xn--bcher-kva.example",
		"a\xffb":         "ab",
	} {
		if got := traceToken(in); got != want {
			t.Fatalf("traceToken(%q) = %q want %q", in, got, want)
		}
	}
}

func TestCountReceivedHeaderOnly(t *testing.T) {
	raw := []byte("Received: from a\r\n\tby b; date\r\nreceived: from c\r\nSubject: x\r\n\r\nReceived: in body\r\n")
	if n := countReceived(raw); n != 2 {
		t.Fatalf("count %d want 2 (folded lines and body ignored)", n)
	}
}

// RFC 8314 4.3: a hop received over TLS carries the registered "tls" clause with the IANA cipher suite
// name, after "for" (RFC 5321 4.4: Additional-Registered-Clauses come last).
func TestReceivedFieldTLSClause(t *testing.T) {
	sc, cc := net.Pipe()
	certFile, keyFile := tlstest.WritePEM(t, t.TempDir(), []string{"mx.example.net"})
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	server := tls.Server(sc, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
	client := tls.Client(cc, &tls.Config{InsecureSkipVerify: true})
	defer server.Close()
	defer client.Close()
	go func() { _ = client.Handshake() }()
	if err := server.Handshake(); err != nil {
		t.Fatal(err)
	}
	s := &session{conn: server, hostname: "mx.example.net", heloDomain: "web01.example.org", secure: true,
		pipelining: true, rcpt: []rcptTarget{{address: "info@example.net"}}, filterTxnID: "abc123"}
	got := s.receivedField(time.Date(2026, 10, 20, 12, 0, 2, 0, time.UTC))
	cipher := tls.CipherSuiteName(server.ConnectionState().CipherSuite)
	want := "\r\n\tfor <info@example.net>\r\n\ttls " + cipher + " (TLS 1.3); Tue, 20 Oct 2026"
	if !strings.HasPrefix(cipher, "TLS_") || !strings.Contains(got, want) {
		t.Fatalf("got %q\nwant it to contain %q", got, want)
	}
}

// RFC 2034 / 3463: the enhanced code of a reply, only when its class matches the reply code.
func TestResponseErrorEnhancedStatus(t *testing.T) {
	for line, want := range map[string]string{
		"550 5.1.1 User unknown":         "5.1.1",
		"452 4.2.2 Mailbox full":         "4.2.2",
		"550 Mailbox unavailable":        "",
		"550 4.1.1 mismatched class":     "",
		"550 5.1 short":                  "",
		"550 5.1.1234 detail too long":   "",
		"550-5.1.1 continuation joined?": "",
		// CVE-2026-43964 (Postfix over-read): a code with no text after its third number.
		"550 5.1.1": "5.1.1",
		"550 5.1.":  "",
		"550 5.":    "",
	} {
		if got := (&ResponseError{Line: line}).EnhancedStatus(); got != want {
			t.Errorf("%q: %q, want %q", line, got, want)
		}
	}
}
