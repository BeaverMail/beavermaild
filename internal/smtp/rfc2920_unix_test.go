//go:build unix

package smtp_test

import (
	"errors"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/BeaverMail/beavermaild/internal/smtp"
)

// A client that pipelines commands and never reads the replies is cut off by the write deadline
// (smtp.read_timeout bounds writes too, as Postfix's smtpd_timeout): before, the session stayed
// blocked in Write forever.
func TestPipelinedClientNotReadingIsCutOff(t *testing.T) {
	t.Parallel()
	// A small client receive buffer, set before connect so the TCP window is small from the start
	// (set later it does not shrink): with the server's small send buffer, the server blocks in
	// Write after a few KiB of replies, long before the client starts reading (also under -race).
	d := &net.Dialer{Control: func(_, _ string, c syscall.RawConn) error {
		return c.Control(func(fd uintptr) { _ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, 4096) })
	}}
	conn, read := startPipeServer(t, time.Second, d)
	// MAIL and RCPT, which the non-mail command limit does not count: 1000 replies, about 25 KiB.
	var b strings.Builder
	b.WriteString("MAIL FROM:<sender@example.com>\r\n")
	for range smtp.MaxRecipients {
		b.WriteString("RCPT TO:<alice@localhost>\r\n")
	}
	cmds := 1 + smtp.MaxRecipients
	_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write([]byte(b.String())); err != nil {
		t.Fatal(err)
	}
	time.Sleep(3 * time.Second) // past the server's write deadline
	// The server must have closed the connection: the client reads what was already in flight,
	// then EOF or a reset. A client deadline instead means the session was still alive.
	replies := 0
	_ = conn.SetReadDeadline(time.Now().Add(20 * time.Second))
	for {
		line, err := read.ReadString('\n')
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				t.Fatalf("session still open after %d replies to %d commands: never cut off", replies, cmds)
			}
			break
		}
		if strings.HasPrefix(line, "250 ") {
			replies++
		}
	}
	if replies >= cmds {
		t.Fatalf("got %d replies to %d commands: the stalled session was never cut off", replies, cmds)
	}
}
