package smtp

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

// A shutdown leaves a moment to a server that has the message and is about to accept it: cut there, it
// would get the message again after the restart. Before that point the connection closes at once.
func TestClientShutdownWaitsForVerdict(t *testing.T) {
	t.Parallel()
	for _, stopAt := range []string{"RCPT", "."} {
		ctx, stop := context.WithCancel(context.Background())
		defer stop()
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
			r := bufio.NewReader(c)
			reply := "220 mx.example ESMTP"
			for body := false; ; {
				if _, err := fmt.Fprintf(c, "%s\r\n", reply); err != nil {
					return
				}
				var line string
				for {
					l, err := r.ReadString('\n')
					if err != nil {
						return
					}
					if line = strings.TrimSpace(l); !body || line == "." {
						break
					}
				}
				verb, _, _ := strings.Cut(line, " ")
				if verb == stopAt {
					stop()
					time.Sleep(200 * time.Millisecond)
				}
				body = verb == "DATA"
				if reply = "250 ok"; body {
					reply = "354 go"
				}
			}
		}()
		reply, err := SendReply(ctx, ln.Addr().String(), "a@example.net", "b@example.org", []byte("Subject: s\r\n\r\nx\r\n"), ClientOptions{})
		if accepted := err == nil && reply != ""; accepted != (stopAt == ".") {
			t.Errorf("stop at %s: reply %q, %v", stopAt, reply, err)
		}
	}
}
