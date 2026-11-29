package smtp

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/BeaverMail/beavermaild/internal/mail"
)

// replyServer sends greeting, ehlo to EHLO, and replies[verb] to each command ("250 OK" when unset).
// "DATA" is the reply to the DATA command (354 reads the body), "END" the one after the body.
func replyServer(t *testing.T, greeting, ehlo string, replies map[string]string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		r := bufio.NewReader(conn)
		_, _ = io.WriteString(conn, greeting)
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			f := strings.Fields(line)
			if len(f) == 0 {
				continue
			}
			verb := strings.ToUpper(f[0])
			out, ok := replies[verb]
			if !ok {
				out = "250 OK\r\n"
			}
			switch verb {
			case "EHLO":
				out = ehlo
			case "BDAT":
				var n int
				_, _ = fmt.Sscanf(line, "BDAT %d", &n)
				if _, err := io.ReadFull(r, make([]byte, n)); err != nil {
					return
				}
			case "DATA":
				if !ok {
					out = "354 go\r\n"
				}
				if strings.HasPrefix(out, "354") {
					_, _ = io.WriteString(conn, out)
					for {
						l, err := r.ReadString('\n')
						if err != nil {
							return
						}
						if l == ".\r\n" {
							break
						}
					}
					if out, ok = replies["END"]; !ok {
						out = "250 OK\r\n"
					}
				}
			}
			_, _ = io.WriteString(conn, out)
		}
	}()
	return ln.Addr().String()
}

// Every refusal names the server and the command it answered, never more of the command than its
// verb (AUTH carries the credentials).
func TestRefusalNamesHostAndCommand(t *testing.T) {
	t.Parallel()
	const ehlo = "250-mx.test\r\n250 OK\r\n"
	cases := []struct {
		name, greeting, ehlo string
		replies              map[string]string
		opts                 ClientOptions
		want                 string
	}{
		{name: "greeting", greeting: "554 go away\r\n", ehlo: ehlo,
			want: "smtp: [127.0.0.1]: 554 go away"},
		{name: "auth", ehlo: "250-mx.test\r\n250 AUTH PLAIN\r\n",
			replies: map[string]string{"AUTH": "535 5.7.8 bad credentials\r\n"},
			opts:    ClientOptions{User: "alice", Password: "secret", AllowPlainAuth: true},
			want:    "smtp: [127.0.0.1]: AUTH: 535 5.7.8 bad credentials"},
		{name: "end of data", ehlo: ehlo,
			replies: map[string]string{"END": "554 5.7.1 rejected\r\n"},
			want:    "smtp: [127.0.0.1]: DATA: 554 5.7.1 rejected"},
		{name: "bdat", ehlo: "250-mx.test\r\n250 CHUNKING\r\n",
			replies: map[string]string{"BDAT": "552 5.3.4 too big\r\n"},
			want:    "smtp: [127.0.0.1]: BDAT: 552 5.3.4 too big"},
		// Wrapped (tlsFailure): the host is still recorded.
		{name: "starttls required", ehlo: "250-mx.test\r\n250 STARTTLS\r\n",
			replies: map[string]string{"STARTTLS": "454 4.7.0 TLS not available\r\n"},
			opts:    ClientOptions{RequireTLS: true},
			want:    "smtp: [127.0.0.1]: STARTTLS: 454 4.7.0 TLS not available"},
	}
	for _, tc := range cases {
		greeting := tc.greeting
		if greeting == "" {
			greeting = "220 mx.test ESMTP\r\n"
		}
		addr := replyServer(t, greeting, tc.ehlo, tc.replies)
		_, err := SendMessage(context.Background(), addr, "a@example.org", "b@example.net", mail.OutboundBytes([]byte("hi\r\n")), tc.opts)
		if err == nil || err.Error() != tc.want {
			t.Errorf("%s: got %v, want %q", tc.name, err, tc.want)
		}
		if err != nil && strings.Contains(err.Error(), "AGFsaWNl") { // base64 of "\x00alice"
			t.Errorf("%s: credentials in the error: %v", tc.name, err)
		}
	}
}

func TestHostOf(t *testing.T) {
	t.Parallel()
	for addr, want := range map[string]string{
		"mx.example.net:25": "mx.example.net",
		"mx.example.net":    "mx.example.net",
		"192.0.2.1:587":     "[192.0.2.1]",
		"[2001:db8::1]:25":  "[IPv6:2001:db8::1]",
	} {
		if got := hostOf(addr); got != want {
			t.Errorf("hostOf(%q) = %q, want %q", addr, got, want)
		}
	}
}
